package service

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/config"
)

var nodeIDPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

var ErrInvalidNodeIdentity = errors.New("invalid node identity")
var ErrNodeIdentityJoined = errors.New("node identity cannot change after cluster join")
var ErrNodeIdentityExists = errors.New("node identity already exists")

// ValidNodeIdentityID reports whether value matches the cluster node-ID syntax.
func ValidNodeIdentityID(value string) bool { return nodeIDPattern.MatchString(value) }

// NodeIdentity is the node-local identity configured in server.yml.
type NodeIdentity struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	PublicURL   string `json:"public_url"`
}

// LocalIdentity returns the identity loaded for this process.
func (s *ClusterService) LocalIdentity() NodeIdentity {
	if s == nil {
		return NodeIdentity{}
	}
	s.driftMu.Lock()
	defer s.driftMu.Unlock()
	return s.identity
}

// SetLocalIdentity applies an already-persisted identity to this process.
func (s *ClusterService) SetLocalIdentity(identity NodeIdentity) {
	if s == nil {
		return
	}
	s.driftMu.Lock()
	s.identity = identity
	s.driftMu.Unlock()
}

// NodeIdentityJoined reports whether this node has completed its first join.
func (s *ClusterService) NodeIdentityJoined() bool {
	if s == nil || s.configDir == "" {
		return false
	}
	value, found, err := config.GetSecretValue(s.configDir, "server.cluster.joined")
	return err != nil || found && strings.EqualFold(strings.TrimSpace(value), "true")
}

// SaveLocalIdentity writes the complete identity object atomically to this
// node's server.yml and updates the runtime value only after the write succeeds.
func (s *ClusterService) SaveLocalIdentity(identity NodeIdentity) error {
	if err := s.PersistLocalIdentity(identity); err != nil {
		return err
	}
	s.SetLocalIdentity(identity)
	return nil
}

// PersistLocalIdentity atomically writes identity without changing live state.
func (s *ClusterService) PersistLocalIdentity(identity NodeIdentity) error {
	if s == nil || s.configDir == "" {
		return errors.New("node configuration directory is unavailable")
	}
	if err := config.SetServerValues(s.configDir, map[string]any{
		"cluster.node_id": identity.ID, "cluster.display_name": identity.DisplayName,
		"cluster.public_url": identity.PublicURL,
	}); err != nil {
		return err
	}
	return nil
}

func defaultNodeIdentity(fqdn string) NodeIdentity {
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "node"
	}
	label := strings.ToLower(strings.Split(strings.TrimSuffix(hostname, "."), ".")[0])
	if !nodeIDPattern.MatchString(label) {
		random := make([]byte, 4)
		if _, err := rand.Read(random); err == nil {
			label = "node-" + hex.EncodeToString(random)
		} else {
			label = "node-00000000"
		}
	}
	if fqdn == "" {
		fqdn = hostname
	}
	publicURL := ""
	if strings.Contains(fqdn, ".") {
		publicURL = "https://" + strings.TrimSuffix(strings.ToLower(fqdn), ".")
	}
	return NodeIdentity{ID: label, DisplayName: hostname, PublicURL: publicURL}
}

// ValidateNodePublicURL resolves and pins a public address for a direct HTTPS
// health check while preserving the original host for TLS SNI and Host.
func ValidateNodePublicURL(ctx context.Context, raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed == nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("%w: public URL must be an HTTPS origin", ErrInvalidNodeIdentity)
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") || strings.Contains(host, "..") || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return fmt.Errorf("%w: public URL must use a public DNS name", ErrInvalidNodeIdentity)
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".lan", ".home", ".test", ".example", ".invalid", ".onion", ".i2p"} {
		if host == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(host, suffix) {
			return fmt.Errorf("%w: public URL host is not publicly routable", ErrInvalidNodeIdentity)
		}
	}
	port := parsed.Port()
	if port != "" && port != "443" {
		return fmt.Errorf("%w: public URL must use HTTPS port 443", ErrInvalidNodeIdentity)
	}
	resolver := net.DefaultResolver
	addresses, err := resolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return fmt.Errorf("%w: public URL host does not resolve", ErrInvalidNodeIdentity)
	}
	for _, address := range addresses {
		if !publicUnicast(address.IP) {
			return fmt.Errorf("%w: public URL resolves to a non-public address", ErrInvalidNodeIdentity)
		}
	}
	pinned := addresses[0].IP.String()
	checkURL := "https://" + net.JoinHostPort(host, "443") + "/server/healthz"
	if strings.Contains(host, ":") {
		checkURL = "https://[" + host + "]/server/healthz"
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(pinned, "443"))
		},
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer transport.CloseIdleConnections()
	var payload struct {
		Status string `json:"status"`
		Data   struct {
			Status string `json:"status"`
		} `json:"data"`
	}
	err = httpretry.DoWithResponse(ctx, client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, checkURL, nil)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid public URL", ErrInvalidNodeIdentity)
		}
		request.Host = host
		request.Header.Set("Accept", "application/json")
		return request, nil
	}, func(response *http.Response) error {
		if response.StatusCode != http.StatusOK {
			return httpretry.StatusError(response)
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		if err != nil {
			return err
		}
		if len(body) > 1<<20 {
			return errors.New("health response exceeds size limit")
		}
		payload = struct {
			Status string `json:"status"`
			Data   struct {
				Status string `json:"status"`
			} `json:"data"`
		}{}
		return json.Unmarshal(body, &payload)
	})
	if err != nil {
		return fmt.Errorf("%w: health check failed", ErrInvalidNodeIdentity)
	}
	status := payload.Status
	if status == "" {
		status = payload.Data.Status
	}
	if status != "healthy" {
		return fmt.Errorf("%w: health check did not report healthy", ErrInvalidNodeIdentity)
	}
	return nil
}

func publicUnicast(raw net.IP) bool {
	ip, ok := netip.AddrFromSlice(raw)
	if !ok {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if ip.Is6() {
		globalV6, _ := netip.ParsePrefix("2000::/3")
		if !globalV6.Contains(ip) {
			return false
		}
	}
	blocked := []string{
		"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"2001::/23", "2001:db8::/32",
	}
	for _, prefix := range blocked {
		if ipnet, err := netip.ParsePrefix(prefix); err == nil && ipnet.Contains(ip) {
			return false
		}
	}
	return true
}

// UpdateLocalNodeIdentity applies the local node's registry identity in one DB
// transaction. A missing row is expected before the first cluster heartbeat.
func (s *ClusterService) UpdateLocalNodeIdentity(ctx context.Context, oldID, newID, displayName, publicURL string) error {
	if s == nil || s.store == nil || s.store.ServerDB == nil || !s.store.ClusterEnabled() {
		return nil
	}
	return s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		var exists int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM srv_nodes WHERE id=?`, newID).Scan(&exists)
		if err == nil && newID != oldID {
			return ErrNodeIdentityExists
		}
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE srv_nodes SET id=?,display_name=?,public_url=? WHERE id=?`, newID, displayName, publicURL, oldID)
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "duplicate") {
				return ErrNodeIdentityExists
			}
			return err
		}
		_, err = result.RowsAffected()
		return err
	})
}
