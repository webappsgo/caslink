// Package binaries publishes operator-provisioned CLI releases.
package binaries

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

var (
	versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	platforms      = []string{
		"linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64",
		"windows-amd64", "windows-arm64", "freebsd-amd64", "freebsd-arm64",
	}
)

type Release struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Name    string `json:"-"`
}

// Catalog reads a single operator-provisioned release directory. It never
// builds, fetches, or modifies release files.
type Catalog struct {
	dir     string
	prefix  string
	warnLog func(string)
	mu      sync.Mutex
}

func NewCatalog(dir, binaryPrefix string, warnLog func(string)) (*Catalog, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("release directory is required")
	}
	if binaryPrefix == "" || filepath.Base(binaryPrefix) != binaryPrefix || strings.ContainsAny(binaryPrefix, `/\\`) {
		return nil, errors.New("binary prefix must be a filename")
	}
	return &Catalog{dir: dir, prefix: binaryPrefix, warnLog: warnLog}, nil
}

func (c *Catalog) Directory() string { return c.dir }

// Snapshot re-reads the catalog so changed provisioned releases become
// visible immediately. Only regular files with a matching sha256sum entry
// are published.
func (c *Catalog) Snapshot() map[string]Release {
	c.mu.Lock()
	defer c.mu.Unlock()

	releases, err := c.read()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		c.warn("release catalog could not be read")
	}
	copy := make(map[string]Release, len(releases))
	for platform, release := range releases {
		copy[platform] = release
	}
	return copy
}

func (c *Catalog) read() (map[string]Release, error) {
	out := make(map[string]Release)
	versionBytes, err := os.ReadFile(filepath.Join(c.dir, "version.txt"))
	if err != nil {
		return out, err
	}
	version := strings.TrimSpace(string(versionBytes))
	if !versionPattern.MatchString(version) {
		c.warn("invalid version.txt")
		return out, nil
	}
	manifest, err := readManifest(filepath.Join(c.dir, "sha256.txt"))
	if err != nil {
		c.warn("sha256.txt could not be read")
		return out, nil
	}
	for _, platform := range platforms {
		name := c.prefix + "-" + platform
		if strings.HasPrefix(platform, "windows-") {
			name += ".exe"
		}
		path := filepath.Join(c.dir, name)
		info, err := os.Lstat(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				c.warn(name)
			}
			continue
		}
		if !info.Mode().IsRegular() {
			c.warn(name)
			continue
		}
		want, ok := manifest[name]
		if !ok {
			c.warn(name)
			continue
		}
		got, err := digest(path)
		if err != nil || !strings.EqualFold(got, want) {
			c.warn(name)
			continue
		}
		out[platform] = Release{Version: version, SHA256: got, Name: name}
	}
	return out, nil
}

func readManifest(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	entries := make(map[string]string)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 || len(fields[0]) != sha256.Size*2 {
			continue
		}
		if _, err := hex.DecodeString(fields[0]); err != nil {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
			continue
		}
		entries[name] = strings.ToLower(fields[0])
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func digest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close release metadata file: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (c *Catalog) warn(name string) {
	if c.warnLog == nil {
		return
	}
	if name == "" {
		c.warnLog("invalid binary release metadata")
		return
	}
	c.warnLog("invalid or unavailable binary release file " + filepath.Base(name))
}

func (r Release) String() string { return fmt.Sprintf("%s (%s)", r.Version, r.SHA256) }

// VerifyOpen reopens and hashes the binary immediately before serving it,
// preventing a replacement between catalog discovery and download.
func (c *Catalog) VerifyOpen(platform string) (*os.File, Release, error) {
	if !validPlatform(platform) {
		return nil, Release{}, os.ErrNotExist
	}
	current := c.Snapshot()[platform]
	if current.Name == "" {
		return nil, Release{}, os.ErrNotExist
	}
	path := filepath.Join(c.dir, current.Name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, Release{}, os.ErrNotExist
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, Release{}, os.ErrNotExist
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		_ = f.Close()
		return nil, Release{}, os.ErrNotExist
	}
	if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), current.SHA256) {
		_ = f.Close()
		c.warn(current.Name)
		return nil, Release{}, os.ErrNotExist
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, Release{}, os.ErrNotExist
	}
	return f, current, nil
}

func validPlatform(platform string) bool {
	for _, allowed := range platforms {
		if platform == allowed {
			return true
		}
	}
	return false
}
