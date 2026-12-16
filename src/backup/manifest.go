package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// FileEntry describes one archived file. Paths are rooted at config/ or data/.
type FileEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"`
	SHA256 string `json:"sha256"`
}

// Manifest is embedded as manifest.json in every backup archive.
type Manifest struct {
	Version          string      `json:"version"`
	CreatedAt        string      `json:"created_at"`
	CreatedBy        string      `json:"created_by"`
	AppVersion       string      `json:"app_version"`
	Contents         []string    `json:"contents,omitempty"`
	Encrypted        bool        `json:"encrypted,omitempty"`
	EncryptionMethod string      `json:"encryption_method,omitempty"`
	Type             string      `json:"type"`
	SnapshotAt       string      `json:"snapshot_at"`
	Files            []FileEntry `json:"files"`
	SHA256           string      `json:"sha256"`
	BaseBackup       string      `json:"base_backup,omitempty"`
	BaseSHA256       string      `json:"base_sha256,omitempty"`
	Deleted          []string    `json:"deleted,omitempty"`
}

func encodeManifest(m Manifest) ([]byte, error) {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal manifest: %w", err)
	}
	return append(b, '\n'), nil
}

func readManifestFromTar(tr *tar.Reader) (Manifest, error) {
	var m Manifest
	h, err := tr.Next()
	if err != nil {
		return m, fmt.Errorf("manifest missing: %w", err)
	}
	if h.Name != "manifest.json" || h.Typeflag != tar.TypeReg {
		return m, fmt.Errorf("manifest.json must be the first regular archive entry")
	}
	if h.Size < 0 || h.Size > 1<<20 {
		return m, fmt.Errorf("manifest.json exceeds size limit")
	}
	b, err := io.ReadAll(io.LimitReader(tr, h.Size+1))
	if err != nil {
		return m, fmt.Errorf("read manifest: %w", err)
	}
	if int64(len(b)) != h.Size {
		return m, fmt.Errorf("manifest size mismatch")
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("parse manifest: %w", err)
	}
	return m, nil
}

func readManifest(path string) (Manifest, error) {
	var m Manifest
	raw, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	if len(path) >= 4 && path[len(path)-4:] == ".enc" {
		return m, fmt.Errorf("encrypted manifest requires decryption before parsing")
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return m, err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	return readManifestFromTar(tr)
}

func archiveManifest(path, password string) (Manifest, error) {
	var m Manifest
	raw, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	if strings.HasSuffix(path, ".enc") {
		raw, err = decryptArchive(raw, password)
		if err != nil {
			return m, err
		}
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return m, err
	}
	defer func() { _ = gz.Close() }()
	return readManifestFromTar(tar.NewReader(gz))
}

// ReadManifest returns the authenticated manifest embedded in an archive.
func ReadManifest(path, password string) (Manifest, error) {
	return archiveManifest(path, password)
}

// ReadAppSecrets returns the app_secrets.json records from a full or
// incremental backup, resolving the full base when the incremental is unchanged.
func ReadAppSecrets(path, password string) (map[string]AppSecret, error) {
	manifest, err := archiveManifest(path, password)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(path, ".enc") {
		raw, err = decryptArchive(raw, password)
		if err != nil {
			return nil, err
		}
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read backup application secrets: %w", err)
		}
		if header.Name != "app_secrets.json" {
			continue
		}
		if header.Typeflag != tar.TypeReg || header.Size < 0 || header.Size > 16<<20 {
			return nil, fmt.Errorf("backup application secrets file is invalid")
		}
		data, err := io.ReadAll(io.LimitReader(tr, header.Size+1))
		if err != nil || int64(len(data)) != header.Size {
			return nil, fmt.Errorf("read backup application secrets file")
		}
		var secrets map[string]AppSecret
		if err := json.Unmarshal(data, &secrets); err != nil || secrets == nil {
			return nil, fmt.Errorf("parse backup application secrets file")
		}
		for name, secret := range secrets {
			if name == "" || secret.Value == "" || secret.Version < 1 || secret.UpdatedAt == "" {
				return nil, fmt.Errorf("backup contains invalid application secret metadata")
			}
		}
		for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
			if _, ok := secrets[name]; !ok {
				return nil, fmt.Errorf("backup application secret %q is missing", name)
			}
		}
		return secrets, nil
	}
	if manifest.Type == "incremental" {
		if manifest.BaseBackup == "" || filepath.Base(manifest.BaseBackup) != manifest.BaseBackup {
			return nil, fmt.Errorf("backup incremental base name is invalid")
		}
		return ReadAppSecrets(filepath.Join(filepath.Dir(path), manifest.BaseBackup), password)
	}
	return nil, fmt.Errorf("backup application secrets are missing")
}
