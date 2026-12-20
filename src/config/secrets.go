package config

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"gopkg.in/yaml.v3"
)

const tokenAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
const secretValueEncryptionPrefix = "enc:v1:"

// SecretsFileStatus reports whether secrets.yml can be parsed without changing
// its permissions or contents. A missing file is a readable empty store.
func SecretsFileStatus(configDir string) error {
	if configDir == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return fmt.Errorf("parse secrets file: %w", err)
	}
	return nil
}

// ValidOperatorToken reports whether token has the canonical server.token form.
func ValidOperatorToken(token string) bool {
	if len(token) != len("adm_")+32 || !strings.HasPrefix(token, "adm_") {
		return false
	}
	for _, char := range token[len("adm_"):] {
		if !strings.ContainsRune(tokenAlphabet, char) {
			return false
		}
	}
	return true
}

// GenerateOperatorToken creates a canonical operator credential without
// persisting or disclosing it.
func GenerateOperatorToken() (string, error) {
	return randomToken("adm_", 32)
}

// EncryptSecretValue encrypts a reversible secret with the canonical at-rest
// AES-256-GCM key before it is written to secrets.yml.
func EncryptSecretValue(key []byte, value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if strings.HasPrefix(value, secretValueEncryptionPrefix) {
		return value, nil
	}
	ciphertext, err := appcrypto.EncryptGCM(key, []byte(value))
	if err != nil {
		return "", err
	}
	return secretValueEncryptionPrefix + ciphertext, nil
}

// DecryptSecretValue opens an enc:v1: secret. Plaintext values remain readable
// so startup migration can re-encrypt secrets written by earlier versions.
func DecryptSecretValue(key []byte, value string) (string, error) {
	if !strings.HasPrefix(value, secretValueEncryptionPrefix) {
		return value, nil
	}
	plaintext, err := appcrypto.DecryptGCM(key, strings.TrimPrefix(value, secretValueEncryptionPrefix))
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

// EnsureOperatorToken loads or generates the built-in operator credential.
// The plaintext is returned only when this invocation created it for first disclosure.
func EnsureOperatorToken(configDir string) (string, bool, error) {
	path := filepath.Join(configDir, "secrets.yml")
	data, err := os.ReadFile(path)
	root := map[string]any{}
	if err == nil {
		if err := os.Chmod(path, 0600); err != nil {
			return "", false, err
		}
		if err := yaml.Unmarshal(data, &root); err != nil {
			return "", false, fmt.Errorf("parse secrets file: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, fmt.Errorf("read secrets file: %w", err)
	}
	server, _ := root["server"].(map[string]any)
	if server == nil {
		server = map[string]any{}
		root["server"] = server
	}
	if rawToken, exists := server["token"]; exists && rawToken != nil {
		token, isString := rawToken.(string)
		if !isString {
			return "", false, nil
		}
		if strings.TrimSpace(token) != "" {
			return token, false, nil
		}
	}
	token, err := randomToken("adm_", 32)
	if err != nil {
		return "", false, err
	}
	server["token"] = token
	if err := writePrivateYAML(path, root); err != nil {
		return "", false, err
	}
	return token, true, nil
}

// EnsureMetricsServiceTokens loads or creates the independent credentials used
// by the Prometheus, Grafana, and Loki metrics services.
func EnsureMetricsServiceTokens(configDir string) (MetricsServiceTokens, []string, error) {
	path := filepath.Join(configDir, "secrets.yml")
	data, err := os.ReadFile(path)
	root := map[string]any{}
	if err == nil {
		if err := os.Chmod(path, 0600); err != nil {
			return MetricsServiceTokens{}, nil, err
		}
		if err := yaml.Unmarshal(data, &root); err != nil {
			return MetricsServiceTokens{}, nil, fmt.Errorf("parse secrets file: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return MetricsServiceTokens{}, nil, fmt.Errorf("read secrets file: %w", err)
	}
	metrics, _ := root["metrics"].(map[string]any)
	if metrics == nil {
		metrics = map[string]any{}
		root["metrics"] = metrics
	}

	values := map[string]*string{
		"prometheus": nil,
		"grafana":    nil,
		"loki":       nil,
	}
	result := MetricsServiceTokens{}
	values["prometheus"] = &result.Prometheus
	values["grafana"] = &result.Grafana
	values["loki"] = &result.Loki
	generated := make([]string, 0, len(values))
	changed := false
	legacyServer, _ := nestedValue(root, []string{"server", "metrics", "auth", "tokens"}).(map[string]any)
	legacyRootMetrics, _ := root["metrics"].(map[string]any)
	legacyRootTokens, _ := nestedValue(root, []string{"metrics", "auth", "tokens"}).(map[string]any)
	for _, service := range []string{"prometheus", "grafana", "loki"} {
		key := service
		if service == "loki" {
			key = "loki"
		}
		serviceConfig, _ := metrics[service].(map[string]any)
		if serviceConfig == nil {
			serviceConfig = map[string]any{}
			metrics[service] = serviceConfig
		}
		tokenKey := "token"
		tokenConfig := serviceConfig
		if service == "loki" {
			tokenConfig, _ = serviceConfig["token"].(map[string]any)
			if tokenConfig == nil {
				tokenConfig = map[string]any{}
				serviceConfig["token"] = tokenConfig
			}
			tokenKey = "pull"
		}
		value, _ := tokenConfig[tokenKey].(string)
		if strings.TrimSpace(value) == "" && legacyServer != nil {
			value, _ = legacyServer[key].(string)
			if strings.TrimSpace(value) != "" {
				tokenConfig[tokenKey] = value
				changed = true
			}
		}
		if strings.TrimSpace(value) == "" && legacyRootTokens != nil {
			value, _ = legacyRootTokens[key].(string)
			if strings.TrimSpace(value) != "" {
				tokenConfig[tokenKey] = value
				changed = true
			}
		}
		if strings.TrimSpace(value) == "" {
			value, err = randomToken("mtr_", 32)
			if err != nil {
				return MetricsServiceTokens{}, nil, err
			}
			tokenConfig[tokenKey] = value
			generatedKey := "metrics." + service + ".token"
			if service == "loki" {
				generatedKey = "metrics.loki.token.pull"
			}
			generated = append(generated, generatedKey)
			changed = true
		}
		*values[service] = value
	}
	if legacyServer != nil {
		for _, service := range []string{"prometheus", "grafana", "loki"} {
			if _, exists := legacyServer[service]; exists {
				changed = true
				delete(legacyServer, service)
			}
		}
		if len(legacyServer) == 0 {
			if auth, ok := nestedValue(root, []string{"server", "metrics", "auth"}).(map[string]any); ok {
				delete(auth, "tokens")
				if len(auth) == 0 {
					if legacyMetrics, ok := nestedValue(root, []string{"server", "metrics"}).(map[string]any); ok {
						delete(legacyMetrics, "auth")
						if len(legacyMetrics) == 0 {
							if server, ok := root["server"].(map[string]any); ok {
								delete(server, "metrics")
							}
						}
					}
				}
			}
		}
	}
	if legacyRootTokens != nil {
		for _, service := range []string{"prometheus", "grafana", "loki"} {
			if _, exists := legacyRootTokens[service]; exists {
				changed = true
				delete(legacyRootTokens, service)
			}
		}
		if len(legacyRootTokens) == 0 {
			if auth, ok := nestedValue(root, []string{"metrics", "auth"}).(map[string]any); ok {
				delete(auth, "tokens")
				if len(auth) == 0 {
					delete(legacyRootMetrics, "auth")
				}
			}
		}
	}
	if changed || len(data) == 0 {
		if err := writePrivateYAML(path, root); err != nil {
			return MetricsServiceTokens{}, nil, err
		}
	}
	return result, generated, nil
}

// GenerateMetricsServiceToken returns a new per-service metrics credential.
func GenerateMetricsServiceToken() (string, error) {
	return randomToken("mtr_", 32)
}

// EnsureSetupToken creates a one-time setup token hash when setup is needed.
// Existing hashes are retained and never disclosed again.
func EnsureSetupToken(configDir string, needed bool) (string, error) {
	path := filepath.Join(configDir, "setup_token.txt")
	if !needed {
		if recovery, err := IsSetupRecoveryPending(configDir); err != nil {
			return "", err
		} else if recovery {
			return "", nil
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		return "", nil
	}
	if _, err := os.Stat(path); err == nil {
		return "", nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	digest := sha256.Sum256([]byte(token))
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	_, writeErr := io.WriteString(f, hex.EncodeToString(digest[:])+"\n")
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(path)
		return "", writeErr
	}
	if syncErr != nil {
		_ = os.Remove(path)
		return "", syncErr
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return "", closeErr
	}
	return token, nil
}

// IsSetupRecoveryPending reports whether the setup token file marks an
// installed-server recovery. It never changes the file.
func IsSetupRecoveryPending(configDir string) (bool, error) {
	_, pending, err := ReadSetupRecoveryMarker(configDir)
	return pending, err
}

// SetupRecoveryMarker describes the recovery scope persisted with a setup token.
type SetupRecoveryMarker struct {
	Scope           string
	Hash            string
	ReplacesRestore bool
}

// ReadSetupRecoveryMarker reads the recovery scope without exposing token data.
func ReadSetupRecoveryMarker(configDir string) (SetupRecoveryMarker, bool, error) {
	if strings.TrimSpace(configDir) == "" {
		return SetupRecoveryMarker{}, false, errors.New("configuration directory is required")
	}
	path := filepath.Join(configDir, "setup_token.txt")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return SetupRecoveryMarker{}, false, nil
	}
	if err != nil {
		return SetupRecoveryMarker{}, false, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return SetupRecoveryMarker{}, false, errors.New("setup token is not a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return SetupRecoveryMarker{}, false, err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "recovery:") {
		return SetupRecoveryMarker{}, false, nil
	}
	marker := SetupRecoveryMarker{Scope: "restore"}
	fields := strings.SplitN(lines[0], ":", 3)
	switch {
	case len(fields) == 3 && fields[0] == "recovery" && (fields[1] == "restore" || fields[1] == "credentials"):
		marker.Scope, marker.Hash = fields[1], fields[2]
	case len(fields) == 2 && fields[0] == "recovery" && fields[1] == "":
		if len(lines) < 2 {
			return SetupRecoveryMarker{}, false, errors.New("recovery setup token is malformed")
		}
		marker.Hash = lines[1]
	case len(fields) == 2 && fields[0] == "recovery":
		marker.Hash = fields[1]
	default:
		return SetupRecoveryMarker{}, false, errors.New("recovery setup token is malformed")
	}
	if len(lines) > 1 {
		if lines[1] != "replaces:restore" || len(lines) > 2 {
			return SetupRecoveryMarker{}, false, errors.New("recovery setup token has an invalid marker")
		}
		marker.ReplacesRestore = true
	}
	if len(marker.Hash) != sha256.Size*2 {
		return SetupRecoveryMarker{}, false, errors.New("recovery setup token hash is malformed")
	}
	if _, err := hex.DecodeString(marker.Hash); err != nil {
		return SetupRecoveryMarker{}, false, errors.New("recovery setup token hash is malformed")
	}
	return marker, true, nil
}

// CreateSetupRecoveryToken replaces the pending setup-token hash with a
// recovery-marked hash and returns its plaintext once to the authorized caller.
func CreateSetupRecoveryToken(configDir string) (string, error) {
	return CreateSetupRecoveryTokenForScope(configDir, "restore")
}

// CreateSetupRecoveryTokenForScope replaces the pending setup token and persists its recovery scope.
func CreateSetupRecoveryTokenForScope(configDir, scope string) (string, error) {
	if strings.TrimSpace(configDir) == "" {
		return "", errors.New("configuration directory is required")
	}
	if scope != "restore" && scope != "credentials" {
		return "", errors.New("invalid setup recovery scope")
	}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return "", err
	}
	path := filepath.Join(configDir, "setup_token.txt")
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	digest := sha256.Sum256([]byte(token))
	replacesRestore := false
	if existing, pending, readErr := ReadSetupRecoveryMarker(configDir); readErr != nil {
		return "", readErr
	} else if pending && existing.Scope == "restore" && scope == "credentials" {
		replacesRestore = true
	}
	contents := []byte("recovery:" + scope + ":" + hex.EncodeToString(digest[:]) + "\n")
	if replacesRestore {
		contents = append(contents, []byte("replaces:restore\n")...)
	}
	owner, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		file, createErr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if errors.Is(createErr, os.ErrExist) {
			owner, err = os.Lstat(path)
			if err != nil {
				return "", err
			} else if err = writePrivateFile(path, contents, owner); err != nil {
				return "", err
			}
		} else if createErr != nil {
			return "", createErr
		} else {
			_, writeErr := file.Write(contents)
			syncErr := file.Sync()
			closeErr := file.Close()
			if writeErr != nil || syncErr != nil || closeErr != nil {
				_ = os.Remove(path)
				return "", errors.Join(writeErr, syncErr, closeErr)
			}
		}
		return token, nil
	}
	if err != nil {
		return "", err
	}
	if !owner.Mode().IsRegular() || owner.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("setup token is not a regular file")
	}
	if err := writePrivateFile(path, contents, owner); err != nil {
		return "", err
	}
	return token, nil
}

// RotateSetupToken replaces a pending setup-token hash before disclosing the
// replacement to an authorized interactive operator.
func RotateSetupToken(configDir string) (string, error) {
	if strings.TrimSpace(configDir) == "" {
		return "", errors.New("configuration directory is required")
	}
	path := filepath.Join(configDir, "setup_token.txt")
	owner, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", errors.New("no pending setup token")
		}
		return "", err
	}
	if !owner.Mode().IsRegular() || owner.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("pending setup token is not a regular file")
	}
	if _, err := os.ReadFile(path); err != nil {
		return "", err
	}
	marker, recovery, markerErr := ReadSetupRecoveryMarker(configDir)
	if markerErr != nil {
		return "", markerErr
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	digest := sha256.Sum256([]byte(token))
	contents := hex.EncodeToString(digest[:]) + "\n"
	if recovery {
		contents = "recovery:" + marker.Scope + ":" + hex.EncodeToString(digest[:]) + "\n"
		if marker.ReplacesRestore {
			contents += "replaces:restore\n"
		}
	}
	if err := writePrivateFile(path, []byte(contents), owner); err != nil {
		return "", err
	}
	return token, nil
}

func writePrivateFile(path string, data []byte, owner os.FileInfo) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".secret-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := preservePrivateFileOwner(tmpName, owner); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

// ValidateSetupToken compares the supplied value to the hash on disk.
func ValidateSetupToken(configDir, supplied string) bool {
	if len(supplied) != 32 {
		return false
	}
	for _, r := range supplied {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	data, err := os.ReadFile(filepath.Join(configDir, "setup_token.txt"))
	if err != nil {
		return false
	}
	stored := strings.TrimSpace(string(data))
	if strings.HasPrefix(stored, "recovery:") {
		marker, pending, markerErr := ReadSetupRecoveryMarker(configDir)
		if markerErr != nil || !pending {
			return false
		}
		stored = marker.Hash
	} else if strings.Contains(stored, "\n") {
		return false
	}
	return ValidateSetupTokenHash(stored, supplied)
}

// ValidateSetupTokenHash compares a token with its persisted SHA-256 digest.
func ValidateSetupTokenHash(stored, supplied string) bool {
	if len(supplied) != 32 {
		return false
	}
	for _, r := range supplied {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	got := sha256.Sum256([]byte(supplied))
	want, err := hex.DecodeString(strings.TrimSpace(stored))
	return err == nil && len(want) == len(got) && subtle.ConstantTimeCompare(got[:], want) == 1
}

// RemoveSetupRecoveryToken atomically removes the persisted recovery credential.
func RemoveSetupRecoveryToken(configDir string) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	path := filepath.Join(configDir, "setup_token.txt")
	if err := os.Remove(path); err != nil {
		return err
	}
	directory, err := os.Open(configDir)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

// SetSecretValue stores database secrets in db.* and other secrets in their configured section.
func SetSecretValue(configDir, key, value string) error {
	if strings.TrimSpace(key) == "" || strings.Contains(key, "..") {
		return errors.New("invalid secret key")
	}
	path := filepath.Join(configDir, "secrets.yml")
	root := map[string]any{}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(data) != 0 {
		if err := yaml.Unmarshal(data, &root); err != nil {
			return err
		}
	}
	parts := strings.Split(key, ".")
	rootKey := parts[0]
	parts = parts[1:]
	if len(parts) == 0 {
		return errors.New("invalid secret key")
	}
	current, _ := root[rootKey].(map[string]any)
	if current == nil {
		current = map[string]any{}
		root[rootKey] = current
	}
	for _, part := range parts[:len(parts)-1] {
		next, _ := current[part].(map[string]any)
		if next == nil {
			next = map[string]any{}
			current[part] = next
		}
		current = next
	}
	current[parts[len(parts)-1]] = value
	return writePrivateYAML(path, root)
}

// SetSecretConfigValues stores typed server configuration values in secrets.yml.
func SetSecretConfigValues(configDir string, values map[string]any) error {
	if len(values) == 0 {
		return errors.New("secret configuration values are empty")
	}
	secretValues := make(map[string]any, len(values))
	for key, value := range values {
		if strings.TrimSpace(key) == "" || strings.ContainsAny(key, "/\\") || strings.Contains(key, "..") {
			return errors.New("invalid secret configuration key")
		}
		secretValues[key] = value
	}
	return writeConfigValues(filepath.Join(configDir, "secrets.yml"), secretValues)
}

// SetAuthProviderSecrets stores only named external-auth provider credentials.
func SetAuthProviderSecrets(configDir string, auth AuthConfig) error {
	values := make(map[string]any, 3)
	providerValues := func(items []map[string]any) any {
		if len(items) == 0 {
			return nil
		}
		return items
	}
	var oidc, ldap, saml []map[string]any
	for _, provider := range auth.OIDC.Providers {
		if provider.ClientSecret != "" {
			oidc = append(oidc, map[string]any{"name": provider.Name, "client_secret": provider.ClientSecret})
		}
	}
	for _, provider := range auth.LDAP.Providers {
		if provider.BindPassword != "" {
			ldap = append(ldap, map[string]any{"name": provider.Name, "bind_password": provider.BindPassword})
		}
	}
	for _, provider := range auth.SAML.Providers {
		saml = append(saml, map[string]any{
			"name":                    provider.Name,
			"sp_private_key_pem":      provider.SPPrivateKey,
			"sp_private_key_pem_next": provider.SPPrivateKeyNext,
		})
	}
	for path, providers := range map[string][]map[string]any{
		"auth.oidc.providers": oidc,
		"auth.ldap.providers": ldap,
		"auth.saml.providers": saml,
	} {
		if len(providers) == 0 {
			if err := DeleteSecretConfigValue(configDir, path); err != nil {
				return err
			}
			continue
		}
		values[path] = providerValues(providers)
	}
	if len(values) == 0 {
		return nil
	}
	return SetSecretConfigValues(configDir, values)
}

// DeleteSecretConfigValue removes one secret configuration key from secrets.yml.
func DeleteSecretConfigValue(configDir, key string) error {
	if strings.TrimSpace(key) == "" || strings.ContainsAny(key, "/\\") || strings.Contains(key, "..") {
		return errors.New("invalid secret configuration key")
	}
	return RemoveSecretValue(configDir, key)
}

func DNSCredentialSecrets(configDir string) (map[string]string, error) {
	data, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	root := map[string]any{}
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse secrets file")
	}
	value := nestedValue(root, []string{"ssl", "letsencrypt", "dns_credentials"})
	entries, _ := value.(map[string]any)
	credentials := make(map[string]string, len(entries))
	for name, raw := range entries {
		value, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("invalid DNS credential entry")
		}
		credentials[name] = value
	}
	return credentials, nil
}

func SetDNSCredentialSecrets(configDir string, values map[string]string) error {
	path := filepath.Join(configDir, "secrets.yml")
	root := map[string]any{}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(data) != 0 {
		if err := yaml.Unmarshal(data, &root); err != nil {
			return fmt.Errorf("parse secrets file")
		}
	}
	for name, value := range values {
		if !validDNSCredentialName(name) || value == "" {
			return fmt.Errorf("invalid DNS credential entry")
		}
	}
	pathParts := []string{"ssl", "letsencrypt", "dns_credentials"}
	if len(values) == 0 {
		return removeNestedValue(path, root, pathParts)
	}
	entries := make(map[string]any, len(values))
	for name, value := range values {
		entries[name] = value
	}
	setNested(root, pathParts, entries)
	return writePrivateYAML(path, root)
}

func validDNSCredentialName(name string) bool {
	if len(name) == 0 || len(name) > 64 || name[0] < 'A' || name[0] > 'Z' {
		return false
	}
	for _, char := range name[1:] {
		if (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '_' {
			return false
		}
	}
	return true
}

func removeNestedValue(path string, root map[string]any, parts []string) error {
	parents := make([]map[string]any, 0, len(parts)-1)
	current := root
	for _, part := range parts[:len(parts)-1] {
		parents = append(parents, current)
		next, ok := current[part].(map[string]any)
		if !ok {
			return nil
		}
		current = next
	}
	delete(current, parts[len(parts)-1])
	for i := len(parts) - 2; i >= 0; i-- {
		child, ok := parents[i][parts[i]].(map[string]any)
		if !ok || len(child) != 0 {
			break
		}
		delete(parents[i], parts[i])
	}
	if len(root) == 0 {
		if err := os.Remove(path); errors.Is(err, os.ErrNotExist) {
			return nil
		} else {
			return err
		}
	}
	return writePrivateYAML(path, root)
}

func nestedValue(root map[string]any, parts []string) any {
	var value any = root
	for _, part := range parts {
		mapping, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = mapping[part]
	}
	return value
}

// RemoveSecretValue deletes a secret leaf from secrets.yml and prunes empty
// parent mappings while preserving unrelated secret values.
func RemoveSecretValue(configDir, key string) error {
	if strings.TrimSpace(key) == "" || strings.Contains(key, "..") {
		return errors.New("invalid secret key")
	}
	path := filepath.Join(configDir, "secrets.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	root := map[string]any{}
	if err := yaml.Unmarshal(data, &root); err != nil {
		return err
	}
	parts := strings.Split(key, ".")
	rootKey := parts[0]
	parts = parts[1:]
	parent, ok := root[rootKey].(map[string]any)
	if !ok || len(parts) == 0 {
		return nil
	}
	parents := make([]map[string]any, 0, len(parts))
	current := parent
	for _, part := range parts[:len(parts)-1] {
		parents = append(parents, current)
		next, ok := current[part].(map[string]any)
		if !ok {
			return nil
		}
		current = next
	}
	delete(current, parts[len(parts)-1])
	for index := len(parts) - 2; index >= 0; index-- {
		if len(current) != 0 {
			break
		}
		parent := parents[index]
		delete(parent, parts[index])
		current = parent
	}
	return writePrivateYAML(path, root)
}

// SetBackupEncryptionPassword persists a scheduled-backup password encrypted
// under the configured at-rest key and enables scheduled backup encryption.
func SetBackupEncryptionPassword(configDir string, cfg *ServerConfig, password string) error {
	if cfg == nil || password == "" {
		return errors.New("backup encryption password is required")
	}
	key, err := appcrypto.DecodeKey(cfg.Server.Security.EncryptionKey)
	if err != nil {
		return fmt.Errorf("decode at-rest encryption key: %w", err)
	}
	encrypted, err := EncryptSecretValue(key, password)
	if err != nil {
		return fmt.Errorf("encrypt scheduled-backup password: %w", err)
	}
	if err := SetSecretValue(configDir, "backup.encryption.password", encrypted); err != nil {
		return fmt.Errorf("save scheduled-backup password: %w", err)
	}
	cfg.Server.Backup.Encryption.Enabled = true
	if err := SetConfigValues(configDir, map[string]any{"server.backup.encryption.enabled": true}); err != nil {
		return fmt.Errorf("save scheduled-backup encryption setting: %w", err)
	}
	return nil
}

// GetSecretValue reads a secret under server.<key> without exposing the full
// secrets document to callers.
func GetSecretValue(configDir, key string) (string, bool, error) {
	if strings.TrimSpace(key) == "" || strings.Contains(key, "..") {
		return "", false, errors.New("invalid secret key")
	}
	data, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return "", false, err
	}
	parts := strings.Split(key, ".")
	rootKey := parts[0]
	parts = parts[1:]
	current, _ := root[rootKey].(map[string]any)
	for _, part := range parts {
		if current == nil {
			return "", false, nil
		}
		value, exists := current[part]
		if !exists {
			return "", false, nil
		}
		if next, ok := value.(map[string]any); ok {
			current = next
			continue
		}
		secret, ok := value.(string)
		if !ok {
			switch value.(type) {
			case int, int64, uint, uint64:
				secret, ok = fmt.Sprint(value), true
			}
		}
		if !ok {
			return "", false, fmt.Errorf("secret %q is not a string", key)
		}
		return secret, true, nil
	}
	return "", false, nil
}

func randomToken(prefix string, length int) (string, error) {
	const alphabet = tokenAlphabet
	out := make([]byte, length)
	buf := make([]byte, length*2)
	for n := 0; n < length; {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if int(b) >= 256-(256%len(alphabet)) {
				continue
			}
			out[n] = alphabet[int(b)%len(alphabet)]
			n++
			if n == length {
				break
			}
		}
	}
	return prefix + string(out), nil
}

func writePrivateYAML(path string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := yaml.Marshal(value)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".secrets-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

// ApplyClusterConfiguration atomically writes a joining node's shared
// database/cache settings, private secrets and connection TLS files.
func ApplyClusterConfiguration(configDir string, database, cache map[string]any, sharedSecrets map[string]any, tlsFiles map[string][]byte) error {
	return ApplyClusterConfigurationWithFiles(configDir, database, cache, sharedSecrets, tlsFiles, nil)
}

// ApplyClusterConfigurationWithFiles atomically writes a joining node's
// shared connection settings, secrets, TLS files, area files and assets.
func ApplyClusterConfigurationWithFiles(configDir string, database, cache map[string]any, sharedSecrets map[string]any, tlsFiles, sharedFiles map[string][]byte) error {
	if strings.TrimSpace(configDir) == "" {
		return fmt.Errorf("configuration directory is required")
	}
	configPath := filepath.Join(configDir, "server.yml")
	configData, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("read local server configuration: %w", err)
	}
	configRoot := map[string]any{}
	if err := yaml.Unmarshal(configData, &configRoot); err != nil {
		return fmt.Errorf("parse local server configuration")
	}
	server, _ := configRoot["server"].(map[string]any)
	if server == nil {
		server = map[string]any{}
		configRoot["server"] = server
	}
	server["database"] = cloneMap(database)
	server["cache"] = cloneMap(cache)
	databaseYAML, err := yaml.Marshal(configRoot)
	if err != nil {
		return err
	}

	secretPath := filepath.Join(configDir, "secrets.yml")
	secretRoot := map[string]any{}
	if data, readErr := os.ReadFile(secretPath); readErr == nil {
		if err := yaml.Unmarshal(data, &secretRoot); err != nil {
			return fmt.Errorf("parse local secrets file")
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return fmt.Errorf("read local secrets file: %w", readErr)
	}
	mergeMap(secretRoot, sharedSecrets)
	setNested(secretRoot, []string{"server", "cluster", "joined"}, "true")
	secretYAML, err := yaml.Marshal(secretRoot)
	if err != nil {
		return err
	}

	files := []clusterFileUpdate{
		{path: configPath, data: databaseYAML},
		{path: secretPath, data: secretYAML},
		{path: filepath.Join(configDir, "cluster-state"), data: []byte("joined\n")},
	}
	sslDir := filepath.Join(configDir, "ssl")
	if len(tlsFiles) > 0 {
		if err := os.MkdirAll(sslDir, 0700); err != nil {
			return err
		}
		if err := os.Chmod(sslDir, 0700); err != nil {
			return err
		}
		for name, content := range tlsFiles {
			clean := filepath.Clean(name)
			if clean == "." || clean == ".." || filepath.IsAbs(name) || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
				return fmt.Errorf("invalid connection TLS filename")
			}
			path := filepath.Join(sslDir, clean)
			if !pathWithin(sslDir, path) {
				return fmt.Errorf("connection TLS filename escapes ssl directory")
			}
			files = append(files, clusterFileUpdate{path: path, data: append([]byte(nil), content...)})
		}
	}
	sharedUpdates, err := clusterSharedFileUpdates(configDir, sharedFiles)
	if err != nil {
		return err
	}
	files = append(files, sharedUpdates...)
	return commitClusterFiles(files)
}

func clusterSharedFileUpdates(configDir string, sharedFiles map[string][]byte) ([]clusterFileUpdate, error) {
	updates := make([]clusterFileUpdate, 0, len(sharedFiles))
	total := 0
	for name, content := range sharedFiles {
		if total > 24<<20-len(content) {
			return nil, errors.New("cluster shared files exceed the size limit")
		}
		if strings.ContainsAny(name, "\\\x00") {
			return nil, errors.New("invalid cluster shared filename")
		}
		clean := filepath.Clean(filepath.FromSlash(name))
		rootName := ""
		for _, allowed := range []string{"server.d", "assets"} {
			if strings.HasPrefix(clean, allowed+string(filepath.Separator)) {
				rootName = allowed
				break
			}
		}
		if rootName == "" || filepath.IsAbs(name) || clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return nil, errors.New("invalid cluster shared filename")
		}
		if rootName == "server.d" && len(content) > maxAreaFileSize {
			return nil, errors.New("cluster area file exceeds the size limit")
		}
		total += len(content)
		root := filepath.Join(configDir, rootName)
		path := filepath.Join(configDir, clean)
		if !pathWithin(root, path) {
			return nil, errors.New("cluster shared filename escapes its directory")
		}
		for current := filepath.Dir(path); current != configDir && pathWithin(configDir, current); current = filepath.Dir(current) {
			if info, err := os.Lstat(current); err == nil {
				if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
					return nil, errors.New("cluster shared directory is not a regular directory")
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		if info, err := os.Lstat(path); err == nil {
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return nil, errors.New("cluster shared target is not a safe regular file")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		updates = append(updates, clusterFileUpdate{path: path, data: append([]byte(nil), content...)})
	}
	return updates, nil
}

// ApplyStandaloneConfiguration removes the node's remote DB/cache connection
// and returns it to the local SQLite and in-process cache defaults.
func ApplyStandaloneConfiguration(configDir string) error {
	if err := commitClusterFiles([]clusterFileUpdate{{path: filepath.Join(configDir, "cluster-state"), data: []byte("removed\n")}}); err != nil {
		return fmt.Errorf("mark removed cluster node: %w", err)
	}
	configPath := filepath.Join(configDir, "server.yml")
	data, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("read local server configuration: %w", err)
	}
	root := map[string]any{}
	if err := yaml.Unmarshal(data, &root); err != nil {
		return fmt.Errorf("parse local server configuration")
	}
	server, _ := root["server"].(map[string]any)
	if server == nil {
		server = map[string]any{}
		root["server"] = server
	}
	delete(server, "cluster")
	server["database"] = map[string]any{"driver": "sqlite"}
	server["cache"] = map[string]any{"type": "memory"}
	configData, err := yaml.Marshal(root)
	if err != nil {
		return err
	}
	secretPath := filepath.Join(configDir, "secrets.yml")
	secretData := []byte("{}\n")
	if err := commitClusterFiles([]clusterFileUpdate{{path: configPath, data: configData}, {path: secretPath, data: secretData}}); err != nil {
		return fmt.Errorf("clear removed node configuration and secrets: %w", err)
	}
	return nil
}

// ClusterRemovalPending reports whether this node must finish rejoining before serving app traffic.
func ClusterRemovalPending(configDir string) bool {
	state, err := os.ReadFile(filepath.Join(configDir, "cluster-state"))
	return err == nil && strings.TrimSpace(string(state)) == "removed"
}

type clusterFileUpdate struct {
	path string
	data []byte
}
type clusterFileState struct {
	clusterFileUpdate
	temp    string
	old     []byte
	oldMode os.FileMode
	existed bool
}

func commitClusterFiles(updates []clusterFileUpdate) error {
	states := make([]clusterFileState, 0, len(updates))
	cleanup := func() {
		for _, state := range states {
			if state.temp != "" {
				_ = os.Remove(state.temp)
			}
		}
	}
	for _, update := range updates {
		if err := os.MkdirAll(filepath.Dir(update.path), 0700); err != nil {
			cleanup()
			return err
		}
		state := clusterFileState{clusterFileUpdate: update}
		if info, err := os.Stat(update.path); err == nil {
			state.oldMode = info.Mode().Perm()
			state.old, err = os.ReadFile(update.path)
			if err != nil {
				cleanup()
				return err
			}
			state.existed = true
		} else if !errors.Is(err, os.ErrNotExist) {
			cleanup()
			return err
		}
		file, err := os.CreateTemp(filepath.Dir(update.path), ".cluster-join-*.tmp")
		if err != nil {
			cleanup()
			return err
		}
		state.temp = file.Name()
		if err = file.Chmod(0600); err == nil {
			_, err = file.Write(update.data)
		}
		if err == nil {
			err = file.Sync()
		}
		closeErr := file.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			states = append(states, state)
			cleanup()
			return err
		}
		states = append(states, state)
	}
	committed := 0
	for index := range states {
		if err := os.Rename(states[index].temp, states[index].path); err != nil {
			for rollback := committed - 1; rollback >= 0; rollback-- {
				restoreClusterFile(states[rollback])
			}
			cleanup()
			return fmt.Errorf("commit cluster configuration: %w", err)
		}
		states[index].temp = ""
		committed++
	}
	for _, state := range states {
		dir, err := os.Open(filepath.Dir(state.path))
		if err != nil {
			return err
		}
		err = dir.Sync()
		_ = dir.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func restoreClusterFile(state clusterFileState) {
	if !state.existed {
		_ = os.Remove(state.path)
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(state.path), ".cluster-rollback-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	_ = tmp.Chmod(state.oldMode)
	_, err = tmp.Write(state.old)
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmpName, state.path)
	}
	if err != nil {
		_ = os.Remove(tmpName)
	}
	if state.oldMode != 0 {
		_ = os.Chmod(state.path, state.oldMode)
	}
}

func cloneMap(input map[string]any) map[string]any {
	copy := make(map[string]any, len(input))
	for key, value := range input {
		copy[key] = value
	}
	return copy
}

func mergeMap(dst, src map[string]any) {
	for key, value := range src {
		incoming, incomingMap := value.(map[string]any)
		if current, ok := dst[key].(map[string]any); ok && incomingMap {
			mergeMap(current, incoming)
			continue
		}
		dst[key] = value
	}
}

func setNested(root map[string]any, path []string, value any) {
	current := root
	for _, part := range path[:len(path)-1] {
		next, ok := current[part].(map[string]any)
		if !ok {
			next = map[string]any{}
			current[part] = next
		}
		current = next
	}
	current[path[len(path)-1]] = value
}

func pathWithin(base, candidate string) bool {
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return false
	}
	candidateAbs, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(baseAbs, candidateAbs)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// IsConnectionURLSecret reports whether a connection URL carries credentials.
func IsConnectionURLSecret(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.User != nil {
		return true
	}
	for key := range u.Query() {
		switch strings.ToLower(key) {
		case "password", "pwd", "token", "authtoken":
			return true
		}
	}
	return false
}

// DecodeClusterTLSFile decodes one encrypted-payload TLS file value.
func DecodeClusterTLSFile(encoded string) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid connection TLS file encoding")
	}
	return data, nil
}
