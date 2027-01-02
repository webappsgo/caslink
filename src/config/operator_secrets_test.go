package config

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestMoveOperatorSetSecrets(t *testing.T) {
	configDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	serverData := []byte("# retained comment\nserver:\n  operator_token: hand-written\ndb:\n  url: postgres://user:password@db.example.test/app\n") // trufflehog:ignore
	if err := os.WriteFile(serverPath, serverData, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  operator_token: existing\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := moveOperatorSetSecrets(configDir); err != nil {
		t.Fatalf("moveOperatorSetSecrets: %v", err)
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var secrets map[string]any
	if err := yaml.Unmarshal(secretData, &secrets); err != nil {
		t.Fatal(err)
	}
	if got := nestedValue(secrets, []string{"server", "operator_token"}); got != "existing" {
		t.Fatalf("existing destination secret was replaced: %v", got)
	}
	if got := nestedValue(secrets, []string{"db", "url"}); got != "postgres://user:password@db.example.test/app" {
		t.Fatalf("database URL credential was not moved: %v", got)
	}
	updated, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(updated), "hand-written") || strings.Contains(string(updated), "password@") {
		t.Fatalf("moved secret remains in source: %s", updated)
	}
	if !strings.Contains(string(updated), "# retained comment") {
		t.Fatalf("source comment was not retained: %s", updated)
	}
	backup, err := os.ReadFile(serverPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != string(serverData) {
		t.Fatal("source backup does not contain the original bytes")
	}
}

func TestMoveOperatorSetSecretsSkipsSymlinkedDropIn(t *testing.T) {
	configDir := t.TempDir()
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "operator.yml")
	original := []byte("db:\n  url: 'postgres://user:url-secret@db.example.test/app'\nauth:\n  oidc:\n    providers:\n      - name: corp\n        client_secret: provider-secret\n") // trufflehog:ignore
	if err := os.WriteFile(target, original, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dropInDir, "10-operator.yml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	readPipe, writePipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previousStderr := os.Stderr
	os.Stderr = writePipe
	moveErr := moveOperatorSetSecrets(configDir)
	_ = writePipe.Close()
	os.Stderr = previousStderr
	warnings, readErr := io.ReadAll(readPipe)
	_ = readPipe.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if moveErr != nil {
		t.Fatalf("moveOperatorSetSecrets: %v", moveErr)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("symlink target changed: %s", got)
	}
	for _, keyName := range []string{"db.url", "auth.oidc.providers[corp].client_secret", link} {
		if !strings.Contains(string(warnings), keyName) {
			t.Errorf("warning did not identify %q: %s", keyName, warnings)
		}
	}
	if strings.Contains(string(warnings), "url-secret") || strings.Contains(string(warnings), "provider-secret") {
		t.Fatalf("warning exposed a secret value: %s", warnings)
	}
	if _, err := os.Stat(filepath.Join(configDir, "secrets.yml")); !os.IsNotExist(err) {
		t.Fatalf("symlinked drop-in secret was copied: %v", err)
	}
}

func TestMoveOperatorSetSecretsWritesThroughBaseConfigSymlink(t *testing.T) {
	configDir := t.TempDir()
	target := filepath.Join(t.TempDir(), "base.yml")
	original := []byte("server:\n  operator_token: hand-written\n")
	if err := os.WriteFile(target, original, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(configDir, "server.yml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := moveOperatorSetSecrets(configDir); err != nil {
		t.Fatalf("moveOperatorSetSecrets: %v", err)
	}
	linkInfo, err := os.Lstat(link)
	if err != nil || linkInfo.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("server.yml link was replaced: info=%v err=%v", linkInfo, err)
	}
	updated, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(updated), "hand-written") {
		t.Fatalf("credential remains in base target: %s", updated)
	}
	if backup, err := os.ReadFile(target + ".bak"); err != nil || string(backup) != string(original) {
		t.Fatalf("resolved source backup = %q, err=%v", backup, err)
	}
}

func TestMoveOperatorSetSecretsSkipsMalformedSecretsFile(t *testing.T) {
	configDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	original := []byte("server:\n  operator_token: hand-written\n")
	if err := os.WriteFile(serverPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server: [unparseable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := moveOperatorSetSecrets(configDir); err != nil {
		t.Fatalf("moveOperatorSetSecrets: %v", err)
	}
	got, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("source changed while secrets.yml was malformed: %s", got)
	}
	got, err = os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "server: [unparseable\n" {
		t.Fatalf("malformed secrets.yml was replaced: %s", got)
	}
}

func TestMoveOperatorSetSecretsRejectsUnencryptableDNSValue(t *testing.T) {
	configDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	original := []byte("ssl:\n  letsencrypt:\n    dns:\n      credentials:\n        CF_DNS_API_TOKEN: operator-value\n")
	if err := os.WriteFile(serverPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := moveOperatorSetSecrets(configDir); err == nil || !strings.Contains(err.Error(), "stored encryption key is unavailable") {
		t.Fatalf("moveOperatorSetSecrets error = %v, want unavailable-key error", err)
	}
	got, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("source changed after DNS encryption failure: %s", got)
	}
}

func TestLibSQLURLTokenNormalization(t *testing.T) {
	var root yaml.Node
	if err := yaml.Unmarshal([]byte("db:\n  driver: libsql\n  url: 'libsql://db.example.test?authToken=url-token&keep=value'\n  token: file-token\n"), &root); err != nil {
		t.Fatal(err)
	}
	secretRoot := map[string]any{"db": map[string]any{"token": "saved-token"}}
	changed, secretChanged, err := normalizeLibSQLURLToken(root.Content[0], secretRoot)
	if err != nil {
		t.Fatalf("normalizeLibSQLURLToken: %v", err)
	}
	if !changed || secretChanged {
		t.Fatalf("normalization flags = (%v, %v), want (true, false)", changed, secretChanged)
	}
	if got := yamlPathNode(root.Content[0], []string{"db", "url"}).Value; got != "libsql://db.example.test?keep=value" {
		t.Fatalf("normalized URL = %q", got)
	}
	if got := nestedValue(secretRoot, []string{"db", "token"}); got != "saved-token" {
		t.Fatalf("saved token was replaced: %v", got)
	}
}

func TestLibSQLURLTokenMovesWhenNoSeparateTokenExists(t *testing.T) {
	var root yaml.Node
	if err := yaml.Unmarshal([]byte("db:\n  driver: libsql\n  url: 'libsql://db.example.test?authToken=url-token'\n"), &root); err != nil {
		t.Fatal(err)
	}
	secretRoot := map[string]any{}
	changed, secretChanged, err := normalizeLibSQLURLToken(root.Content[0], secretRoot)
	if err != nil {
		t.Fatalf("normalizeLibSQLURLToken: %v", err)
	}
	if !changed || !secretChanged {
		t.Fatalf("normalization flags = (%v, %v), want (true, true)", changed, secretChanged)
	}
	if got := yamlPathNode(root.Content[0], []string{"db", "url"}).Value; got != "libsql://db.example.test" {
		t.Fatalf("normalized URL = %q", got)
	}
	if got := nestedValue(secretRoot, []string{"db", "token"}); got != "url-token" {
		t.Fatalf("moved token = %v", got)
	}
}

func TestLibSQLURLTokenEmptyParameterIsRemovedWithoutBecomingCredential(t *testing.T) {
	var root yaml.Node
	if err := yaml.Unmarshal([]byte("db:\n  driver: libsql\n  url: 'libsql://db.example.test?authToken='\n"), &root); err != nil {
		t.Fatal(err)
	}
	secretRoot := map[string]any{}
	changed, secretChanged, err := normalizeLibSQLURLToken(root.Content[0], secretRoot)
	if err != nil {
		t.Fatalf("normalizeLibSQLURLToken: %v", err)
	}
	if !changed || secretChanged {
		t.Fatalf("normalization flags = (%v, %v), want (true, false)", changed, secretChanged)
	}
	if got := nestedValue(secretRoot, []string{"db", "token"}); got != nil {
		t.Fatalf("empty token became credential: %v", got)
	}
	if got := yamlPathNode(root.Content[0], []string{"db", "url"}).Value; got != "libsql://db.example.test" {
		t.Fatalf("normalized URL = %q", got)
	}
}

func TestOperatorURLRequiresNonEmptyCredential(t *testing.T) {
	for _, value := range []string{
		"postgres://db.example.test/app?token=",
		"postgres://db.example.test/app?password=",
		"Server=db.example.test;Password=",
	} {
		if operatorURL(&yaml.Node{Kind: yaml.ScalarNode, Value: value}) {
			t.Errorf("operatorURL(%q) = true, want false", value)
		}
	}
}
