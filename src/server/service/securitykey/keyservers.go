// Package securitykey manages durable OpenPGP keyserver publication attempts.
package securitykey

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/caslink/src/common/httpretry"
)

const (
	maxAttempts = 8
	maxBackoff  = 6 * time.Hour
	stateName   = "keyservers.state"
)

type publishState struct {
	Fingerprint string    `json:"fingerprint"`
	Host        string    `json:"host"`
	Attempts    int       `json:"attempts"`
	NextAttempt time.Time `json:"next_attempt,omitempty"`
	PublishedAt time.Time `json:"published_at,omitempty"`
	Final       bool      `json:"final,omitempty"`
}

// Publication records a successful upload and the time the keyserver accepted it.
type Publication struct {
	Host        string    `json:"host"`
	PublishedAt time.Time `json:"published_at"`
}

// KeyserverPublisher persists per-host publication state under configDir.
type KeyserverPublisher struct {
	mu      sync.Mutex
	path    string
	hosts   []string
	client  *http.Client
	entries map[string]publishState
}

// NewKeyserverPublisher opens config/security/keyservers.state. Empty host
// lists are valid and keep all network publication disabled.
func NewKeyserverPublisher(configDir string, hosts []string) (*KeyserverPublisher, error) {
	if strings.TrimSpace(configDir) == "" {
		return nil, errors.New("security keyserver state directory is required")
	}
	dir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create security key directory: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, fmt.Errorf("secure security key directory: %w", err)
	}
	p := &KeyserverPublisher{
		path:  filepath.Join(dir, stateName),
		hosts: normalizeHosts(hosts),
		client: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		entries: make(map[string]publishState),
	}
	if err := p.load(); err != nil {
		return nil, err
	}
	return p, nil
}

// Publish submits a public key to configured keyservers unless this exact
// fingerprint has already succeeded there. Retryable failures are persisted.
func (p *KeyserverPublisher) Publish(ctx context.Context, fingerprint, publicKey string) error {
	fingerprint = strings.ToUpper(strings.TrimSpace(fingerprint))
	if fingerprint == "" || strings.TrimSpace(publicKey) == "" {
		return errors.New("fingerprint and armored public key are required")
	}
	var failures []error
	for _, host := range p.hosts {
		key := stateKey(fingerprint, host)
		p.mu.Lock()
		state := p.entries[key]
		p.mu.Unlock()
		if state.PublishedAt.IsZero() && !state.Final {
			if err := p.submit(ctx, fingerprint, host, publicKey); err != nil {
				failures = append(failures, fmt.Errorf("keyserver %s: %w", host, err))
			}
		}
	}
	return errors.Join(failures...)
}

// RetryDue retries pending submissions whose persisted backoff has elapsed.
func (p *KeyserverPublisher) RetryDue(ctx context.Context, publicKeyPath string) error {
	pub, err := os.ReadFile(publicKeyPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read public key for keyserver retry: %w", err)
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(pub))
	if err != nil || len(entities) != 1 {
		return errors.New("public key for keyserver retry is invalid")
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint[:]))
	configured := make(map[string]struct{}, len(p.hosts))
	for _, host := range p.hosts {
		configured[host] = struct{}{}
	}
	p.mu.Lock()
	pending := make([]publishState, 0)
	now := time.Now().UTC()
	for _, state := range p.entries {
		_, hostEnabled := configured[state.Host]
		if strings.EqualFold(state.Fingerprint, fingerprint) && hostEnabled && state.PublishedAt.IsZero() && !state.Final && !state.NextAttempt.IsZero() && !state.NextAttempt.After(now) && state.Attempts < maxAttempts {
			pending = append(pending, state)
		}
	}
	p.mu.Unlock()
	if len(pending) == 0 {
		return nil
	}
	var failures []error
	for _, state := range pending {
		if err := p.submit(ctx, state.Fingerprint, state.Host, string(pub)); err != nil {
			failures = append(failures, fmt.Errorf("keyserver %s: %w", state.Host, err))
		}
	}
	return errors.Join(failures...)
}

// PublishedHosts returns the configured hosts that accepted this fingerprint.
func (p *KeyserverPublisher) PublishedHosts(fingerprint string) []string {
	records := p.Publications(fingerprint)
	hosts := make([]string, 0, len(records))
	for _, record := range records {
		hosts = append(hosts, record.Host)
	}
	return hosts
}

// Publications returns successful submissions with their durable timestamps.
func (p *KeyserverPublisher) Publications(fingerprint string) []Publication {
	p.mu.Lock()
	defer p.mu.Unlock()
	var records []Publication
	for _, state := range p.entries {
		if strings.EqualFold(state.Fingerprint, fingerprint) && !state.PublishedAt.IsZero() {
			records = append(records, Publication{Host: state.Host, PublishedAt: state.PublishedAt.UTC()})
		}
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Host < records[j].Host })
	return records
}

func (p *KeyserverPublisher) submit(ctx context.Context, fingerprint, host, publicKey string) error {
	target, contentType, body, err := submission(host, publicKey)
	if err != nil {
		return p.recordFailure(fingerprint, host, false, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return p.recordFailure(fingerprint, host, false, err)
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := httpretry.DoRequest(p.client, req, 3, time.Second)
	if err != nil {
		return p.recordFailure(fingerprint, host, true, err)
	}
	defer func() { _ = resp.Body.Close() }()
	responseBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if readErr != nil {
		return p.recordFailure(fingerprint, host, true, readErr)
	}
	if resp.StatusCode == http.StatusOK {
		if host == "keys.openpgp.org" {
			var ack struct {
				KeyFingerprint string `json:"key_fpr"`
				Status         string `json:"status"`
			}
			if json.Unmarshal(responseBody, &ack) != nil || !strings.EqualFold(ack.KeyFingerprint, fingerprint) || strings.TrimSpace(ack.Status) == "" {
				return p.recordFailure(fingerprint, host, false, errors.New("keyserver returned an invalid upload acknowledgment"))
			}
		}
		p.mu.Lock()
		p.entries[stateKey(fingerprint, host)] = publishState{Fingerprint: fingerprint, Host: host, PublishedAt: time.Now().UTC()}
		err = p.saveLocked()
		p.mu.Unlock()
		if err != nil {
			return err
		}
		return nil
	}
	retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
	return p.recordFailure(fingerprint, host, retryable, fmt.Errorf("HTTP status %d", resp.StatusCode))
}

func (p *KeyserverPublisher) recordFailure(fingerprint, host string, retryable bool, cause error) error {
	p.mu.Lock()
	key := stateKey(fingerprint, host)
	state := p.entries[key]
	state.Fingerprint, state.Host = fingerprint, host
	state.Attempts++
	if !retryable || state.Attempts >= maxAttempts {
		state.Final = true
		state.NextAttempt = time.Time{}
	} else {
		delay := time.Minute << (state.Attempts - 1)
		if delay > maxBackoff {
			delay = maxBackoff
		}
		state.NextAttempt = time.Now().UTC().Add(delay)
	}
	p.entries[key] = state
	if err := p.saveLocked(); err != nil {
		p.mu.Unlock()
		return errors.Join(cause, err)
	}
	p.mu.Unlock()
	log.Printf("security.keyserver_publish_failed host=%s fingerprint=%s retryable=%t attempt=%d", host, maskFingerprint(fingerprint), retryable && state.Attempts < maxAttempts, state.Attempts)
	return cause
}

func submission(host, armored string) (string, string, []byte, error) {
	if host == "keys.openpgp.org" {
		body, err := json.Marshal(map[string]string{"keytext": armored})
		return "https://keys.openpgp.org/vks/v1/upload", "application/json", body, err
	}
	form := url.Values{"keytext": []string{armored}}
	return "https://" + host + "/pks/add", "application/x-www-form-urlencoded", []byte(form.Encode()), nil
}

func normalizeHosts(hosts []string) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if !validHost(host) {
			continue
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	return out
}

func validHost(host string) bool {
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil || strings.HasSuffix(host, ".") || strings.ContainsAny(host, "/:@?#\\% ") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

func stateKey(fingerprint, host string) string {
	return strings.ToUpper(fingerprint) + "|" + strings.ToLower(host)
}

func (p *KeyserverPublisher) load() error {
	data, err := os.ReadFile(p.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read keyserver state: %w", err)
	}
	var entries []publishState
	if err := json.Unmarshal(data, &entries); err != nil {
		return fmt.Errorf("parse keyserver state: %w", err)
	}
	for _, entry := range entries {
		if entry.Fingerprint != "" && validHost(entry.Host) {
			p.entries[stateKey(entry.Fingerprint, entry.Host)] = entry
		}
	}
	return nil
}

func (p *KeyserverPublisher) saveLocked() error {
	entries := make([]publishState, 0, len(p.entries))
	for _, entry := range p.entries {
		entries = append(entries, entry)
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	tmp := p.path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0600); err != nil {
		return fmt.Errorf("write keyserver state: %w", err)
	}
	if err := os.Chmod(tmp, 0600); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("secure keyserver state: %w", err)
	}
	if err := os.Rename(tmp, p.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace keyserver state: %w", err)
	}
	return nil
}

func maskFingerprint(fingerprint string) string {
	if len(fingerprint) > 8 {
		return fingerprint[:8]
	}
	return fingerprint
}
