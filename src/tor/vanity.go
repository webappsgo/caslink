package tor

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"filippo.io/edwards25519"
)

const (
	torSecretKeyHeader = "== ed25519v1-secret: type0 ==\x00\x00\x00"
	torPublicKeyHeader = "== ed25519v1-public: type0 ==\x00\x00\x00"
)

// VanityStatus describes a running search and the candidates already on disk.
type VanityStatus struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	Attempts       uint64   `json:"attempts"`
	Rate           uint64   `json:"rate"`
	ElapsedSeconds int64    `json:"elapsed_seconds"`
	Candidates     []string `json:"candidates"`
}

// VanitySearch manages one cancellable, in-process v3 onion vanity search.
type VanitySearch struct {
	mu        sync.Mutex
	cancel    context.CancelFunc
	prefix    string
	workers   int
	startedAt time.Time
	attempts  atomic.Uint64
	rate      atomic.Uint64
	state     string
	dataDir   string
	onFound   func(string)
}

func NewVanitySearch(dataDir string) *VanitySearch {
	return &VanitySearch{dataDir: dataDir, state: "idle"}
}

// Start launches a search without changing the currently active hidden service.
func (v *VanitySearch) Start(prefix string, workers int, onFound ...func(string)) error {
	if len(prefix) < 1 || len(prefix) > 6 {
		return errors.New("prefix must contain 1 to 6 characters")
	}
	for _, char := range prefix {
		if (char < 'a' || char > 'z') && (char < '2' || char > '7') {
			return errors.New("prefix must use the onion base32 characters a-z and 2-7")
		}
	}
	if workers < 1 || workers > runtimeCPUCount() {
		return fmt.Errorf("workers must be between 1 and %d", runtimeCPUCount())
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.state == "running" {
		return fmt.Errorf("vanity search for prefix %q is already running", v.prefix)
	}
	ctx, cancel := context.WithCancel(context.Background())
	v.cancel, v.prefix, v.workers = cancel, prefix, workers
	v.onFound = nil
	if len(onFound) > 0 {
		v.onFound = onFound[0]
	}
	v.startedAt, v.state = time.Now(), "running"
	v.attempts.Store(0)
	v.rate.Store(0)
	go v.search(ctx, prefix, workers)
	return nil
}

func runtimeCPUCount() int { return runtime.NumCPU() }

func (v *VanitySearch) search(ctx context.Context, prefix string, workers int) {
	var wg sync.WaitGroup
	found := make(chan generatedTorKey, 1)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				default:
				}
				key, err := generateTorKey()
				if err != nil {
					continue
				}
				v.attempts.Add(1)
				if strings.HasPrefix(key.address, prefix) {
					select {
					case found <- key:
						return
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}
	start := time.Now()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case key := <-found:
			cancelSearch(v)
			if writeErr := v.writeCandidate(key); writeErr == nil {
				v.mu.Lock()
				v.state = "found"
				onFound := v.onFound
				v.onFound = nil
				v.cancel = nil
				v.mu.Unlock()
				if onFound != nil {
					onFound(key.address)
				}
			} else {
				v.mu.Lock()
				v.state, v.cancel = "idle", nil
				v.mu.Unlock()
			}
			wg.Wait()
			return
		case <-ctx.Done():
			wg.Wait()
			v.mu.Lock()
			if v.state == "running" {
				v.state, v.cancel = "idle", nil
			}
			v.mu.Unlock()
			return
		case <-ticker.C:
			v.rate.Store(v.attempts.Load() / uint64(maxInt(1, int(time.Since(start).Seconds()))))
		}
	}
}

func cancelSearch(v *VanitySearch) {
	v.mu.Lock()
	cancel := v.cancel
	v.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (v *VanitySearch) Cancel() {
	v.mu.Lock()
	if v.cancel != nil {
		v.cancel()
	}
	v.mu.Unlock()
}

func (v *VanitySearch) Status() VanityStatus {
	v.mu.Lock()
	state, prefix, workers, started := v.state, v.prefix, v.workers, v.startedAt
	v.mu.Unlock()
	status := VanityStatus{State: state, Prefix: prefix, Workers: workers, Attempts: v.attempts.Load(), Rate: v.rate.Load(), Candidates: listVanityCandidates(v.dataDir)}
	if !started.IsZero() {
		status.ElapsedSeconds = int64(time.Since(started).Seconds())
	}
	return status
}

type generatedTorKey struct {
	address string
	secret  []byte
	public  []byte
}

func generateTorKey() (generatedTorKey, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return generatedTorKey{}, err
	}
	expandedHash := sha512.Sum512(private[:ed25519.SeedSize])
	expandedHash[0] &= 248
	expandedHash[31] &= 63
	expandedHash[31] |= 64
	checksumInput := append([]byte(".onion checksum"), public...)
	checksumInput = append(checksumInput, 3)
	checksumHash := sha3.New256()
	if _, err := checksumHash.Write(checksumInput); err != nil {
		return generatedTorKey{}, err
	}
	checksum := checksumHash.Sum(nil)
	addressBytes := append(append(append([]byte{}, public...), checksum[:2]...), 3)
	address := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(addressBytes)) + ".onion"
	expanded := append([]byte(nil), expandedHash[:]...)
	secret := append([]byte(torSecretKeyHeader), expanded...)
	pub := append([]byte(torPublicKeyHeader), public...)
	return generatedTorKey{address: address, secret: secret, public: pub}, nil
}

func (v *VanitySearch) writeCandidate(key generatedTorKey) error {
	root := filepath.Join(v.dataDir, "tor", "vanity")
	if err := os.MkdirAll(root, 0700); err != nil {
		return err
	}
	if err := ensurePrivatePath(root, 0700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(root, ".candidate-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	files := map[string][]byte{"hs_ed25519_secret_key": key.secret, "hs_ed25519_public_key": key.public, "hostname": []byte(key.address + "\n")}
	for name, data := range files {
		path := filepath.Join(tmp, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			return err
		}
		if err := ensurePrivatePath(path, 0600); err != nil {
			return err
		}
	}
	if err := os.Chmod(tmp, 0700); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return os.Rename(tmp, filepath.Join(root, key.address))
}

func listVanityCandidates(dataDir string) []string {
	root := filepath.Join(dataDir, "tor", "vanity")
	entries, err := os.ReadDir(root)
	if err != nil {
		return []string{}
	}
	addresses := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || !onionHostRe.MatchString(entry.Name()) {
			continue
		}
		if key, err := readCandidate(filepath.Join(root, entry.Name())); err == nil && key.address == entry.Name() {
			addresses = append(addresses, entry.Name())
		}
	}
	sort.Strings(addresses)
	return addresses
}

// ImportKeyArchive accepts either a Tor secret-key file or a zip containing all
// three mkp224o files. It returns a validated candidate directory and address.
func ImportKeyArchive(dataDir string, input io.Reader, filename string) (string, string, error) {
	data, err := io.ReadAll(io.LimitReader(input, 8<<20))
	if err != nil {
		return "", "", err
	}
	var secret, suppliedPublic, suppliedHostname []byte
	if strings.EqualFold(filepath.Ext(filename), ".zip") {
		archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return "", "", errors.New("invalid key archive")
		}
		for _, file := range archive.File {
			name := filepath.Base(file.Name)
			if name != "hs_ed25519_secret_key" && name != "hs_ed25519_public_key" && name != "hostname" {
				continue
			}
			reader, err := file.Open()
			if err != nil {
				return "", "", err
			}
			contents, readErr := io.ReadAll(io.LimitReader(reader, 4096))
			_ = reader.Close()
			err = readErr
			if err != nil {
				return "", "", err
			}
			switch name {
			case "hs_ed25519_secret_key":
				secret = contents
			case "hs_ed25519_public_key":
				suppliedPublic = contents
			case "hostname":
				suppliedHostname = contents
			}
		}
		if len(secret) == 0 || len(suppliedPublic) == 0 || len(suppliedHostname) == 0 {
			return "", "", errors.New("key archive must contain secret key, public key, and hostname")
		}
	} else {
		secret = data
	}
	key, err := validateTorSecret(secret)
	if err != nil {
		return "", "", err
	}
	if suppliedPublic != nil && !bytes.Equal(suppliedPublic, key.public) {
		return "", "", errors.New("imported public key does not match the secret key")
	}
	if suppliedHostname != nil && strings.TrimSpace(string(suppliedHostname)) != key.address {
		return "", "", errors.New("imported hostname does not match the secret key")
	}
	search := NewVanitySearch(dataDir)
	if err := search.writeCandidate(key); err != nil {
		return "", "", err
	}
	return key.address, filepath.Join(dataDir, "tor", "vanity", key.address), nil
}

func validateTorSecret(secret []byte) (generatedTorKey, error) {
	if len(secret) != len(torSecretKeyHeader)+ed25519.PrivateKeySize || string(secret[:len(torSecretKeyHeader)]) != torSecretKeyHeader {
		return generatedTorKey{}, errors.New("invalid Tor v3 secret key")
	}
	expanded := secret[len(torSecretKeyHeader):]
	scalar, err := new(edwards25519.Scalar).SetBytesWithClamping(expanded[:32])
	if err != nil {
		return generatedTorKey{}, errors.New("invalid expanded Tor secret key")
	}
	public := new(edwards25519.Point).ScalarBaseMult(scalar).Bytes()
	digestInput := append([]byte(".onion checksum"), public...)
	digestInput = append(digestInput, 3)
	digestHash := sha3.New256()
	if _, err := digestHash.Write(digestInput); err != nil {
		return generatedTorKey{}, err
	}
	digest := digestHash.Sum(nil)
	addressBytes := append(append(append([]byte{}, public...), digest[:2]...), 3)
	address := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(addressBytes)) + ".onion"
	return generatedTorKey{address: address, secret: secret, public: append([]byte(torPublicKeyHeader), public...)}, nil
}

// ApplyCandidate activates a previously validated vanity or imported key set.
// The current identity is retained until the candidate files are in place.
func (tm *TorManager) ApplyCandidate(address string) (string, error) {
	if !onionHostRe.MatchString(address) {
		return "", errors.New("invalid onion address")
	}
	candidate := filepath.Join(tm.dataDir, "tor", "vanity", address)
	key, err := readCandidate(candidate)
	if err != nil {
		return "", err
	}
	if key.address != address {
		return "", errors.New("candidate hostname does not match its keys")
	}
	if err := tm.Stop(); err != nil {
		return "", err
	}
	site := filepath.Join(tm.dataDir, "tor", "site")
	backup := filepath.Join(tm.dataDir, "tor", ".site-previous")
	_ = os.RemoveAll(backup)
	if err := os.Rename(site, backup); err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("preserve current hidden-service keys: %w", err)
	}
	if err := os.Rename(candidate, site); err != nil {
		_ = os.Rename(backup, site)
		return "", fmt.Errorf("activate candidate hidden-service keys: %w", err)
	}
	if err := tm.Start(); err != nil {
		_ = os.RemoveAll(site)
		_ = os.Rename(backup, site)
		return "", err
	}
	active, err := tm.waitForAddress(5 * time.Minute)
	if err != nil || active != address {
		_ = tm.Stop()
		_ = os.RemoveAll(site)
		_ = os.Rename(backup, site)
		_ = tm.Start()
		if err != nil {
			return "", err
		}
		return "", errors.New("tor published hostname does not match the selected candidate")
	}
	_ = os.RemoveAll(backup)
	return active, nil
}

func readCandidate(dir string) (generatedTorKey, error) {
	secret, err := os.ReadFile(filepath.Join(dir, "hs_ed25519_secret_key"))
	if err != nil {
		return generatedTorKey{}, fmt.Errorf("read candidate secret key: %w", err)
	}
	key, err := validateTorSecret(secret)
	if err != nil {
		return generatedTorKey{}, err
	}
	public, err := os.ReadFile(filepath.Join(dir, "hs_ed25519_public_key"))
	if err != nil || !bytes.Equal(public, key.public) {
		return generatedTorKey{}, errors.New("candidate public key does not match its secret key")
	}
	hostname, err := os.ReadFile(filepath.Join(dir, "hostname"))
	if err != nil || strings.TrimSpace(string(hostname)) != key.address {
		return generatedTorKey{}, errors.New("candidate hostname does not match its keys")
	}
	return key, nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
