//go:build linux

package svcmgr

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestPrepareSAMLProviderPathsRepairsPrivateKey(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("service-owned key repair requires root inside the isolated Go test container")
	}
	account, err := user.Lookup("caslink")
	if err != nil {
		t.Skipf("caslink service user unavailable: %v", err)
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.MkdirAll(sslDir, 0755); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(sslDir, "sp.key")
	if err := os.WriteFile(keyPath, []byte("private key"), 0644); err != nil {
		t.Fatal(err)
	}
	PrepareSAMLProviderPaths(configDir, []config.SAMLProvider{{Name: "test", SPKeyPath: "sp.key"}})
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("private key mode = %04o, want 0600", info.Mode().Perm())
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != uid {
		t.Fatalf("private key owner = %v, want service UID %d", info.Sys(), uid)
	}
}

func TestPrepareRuntimePathsCreatesAndProtectsServicePaths(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned runtime path preparation requires root inside the isolated Go test container")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(root, "etc", "caslink")
	dataDir := filepath.Join(root, "var", "lib", "caslink")
	cacheDir := filepath.Join(root, "var", "cache", "caslink")
	logDir := filepath.Join(root, "var", "log", "caslink")
	backupDir := filepath.Join(root, "var", "backup", "caslink")
	pidFile := filepath.Join(root, "run", "caslink", "caslink.pid")
	databaseDir := filepath.Join(root, "database", "sqlite")
	if err := os.MkdirAll(configDir, 0755); err != nil {
		t.Fatal(err)
	}
	serverConfig := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverConfig, []byte("server: {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "private.yml"), []byte("secret: value\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := PrepareRuntimePaths(configDir, dataDir, cacheDir, logDir, backupDir, pidFile, databaseDir); err != nil {
		t.Fatalf("PrepareRuntimePaths() error = %v", err)
	}
	account, err := user.Lookup("caslink")
	if err != nil {
		t.Fatal(err)
	}
	wantUID, err := strconv.Atoi(account.Uid)
	if err != nil {
		t.Fatal(err)
	}
	wantGID, err := strconv.Atoi(account.Gid)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{
		configDir: 0755, filepath.Join(configDir, "server.d"): 0700,
		filepath.Join(configDir, "assets"): 0700, filepath.Join(configDir, "ssl"): 0700,
		filepath.Join(configDir, "tor"): 0700, filepath.Join(configDir, "i2p"): 0700,
		filepath.Join(dataDir, "assets"): 0700, filepath.Join(dataDir, "security"): 0700, filepath.Join(dataDir, "tor"): 0700,
		filepath.Join(dataDir, "tor", "site"): 0700,
		filepath.Join(dataDir, "i2p"):         0700, databaseDir: 0700,
		serverConfig: 0600, filepath.Join(configDir, "server.d", "private.yml"): 0600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode(%s) = %04o, want %04o", path, got, want)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatalf("stat(%s) has no Unix ownership", path)
		}
		if int(stat.Uid) != wantUID || int(stat.Gid) != wantGID {
			t.Errorf("owner(%s) = %d:%d, want %d:%d", path, stat.Uid, stat.Gid, wantUID, wantGID)
		}
	}
	databaseParentInfo, err := os.Stat(filepath.Dir(databaseDir))
	if err != nil {
		t.Fatalf("stat database parent directory: %v", err)
	}
	if got := databaseParentInfo.Mode().Perm(); got&0111 != 0111 {
		t.Errorf("database parent directory mode = %04o, want all execute bits set", got)
	}
}

func TestPrepareRuntimePathsAppliesConfiguredAuditGroup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("system audit permissions require root inside the isolated Go test container")
	}
	group, err := user.LookupGroup("root")
	if err != nil {
		t.Skipf("root group lookup unavailable: %v", err)
	}
	wantGID, err := strconv.Atoi(group.Gid)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	configDir := filepath.Join(root, "etc", "caslink")
	dataDir := filepath.Join(root, "var", "lib", "caslink")
	cacheDir := filepath.Join(root, "var", "cache", "caslink")
	logDir := filepath.Join(root, "var", "log", "caslink")
	backupDir := filepath.Join(root, "var", "backup", "caslink")
	pidFile := filepath.Join(root, "run", "caslink", "caslink.pid")
	if err := os.MkdirAll(filepath.Join(logDir), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "audit.log"), []byte(""), 0600); err != nil {
		t.Fatal(err)
	}
	applied, err := PrepareRuntimePathsWithAuditGroup(configDir, dataDir, cacheDir, logDir, backupDir, pidFile, "", "root")
	if err != nil {
		t.Fatalf("PrepareRuntimePathsWithAuditGroup(): %v", err)
	}
	if !applied {
		t.Fatal("audit group permissions were not applied")
	}
	for path, wantMode := range map[string]os.FileMode{logDir: 02750, filepath.Join(logDir, "audit.log"): 0640} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != wantMode.Perm() {
			t.Errorf("mode(%s) = %04o, want %04o", path, got.Perm(), wantMode.Perm())
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatalf("stat(%s) has no Unix ownership", path)
		}
		if int(stat.Gid) != wantGID {
			t.Errorf("group(%s) = %d, want %d", path, stat.Gid, wantGID)
		}
	}
	info, err := os.Stat(logDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSetgid == 0 {
		t.Errorf("audit log directory mode %s does not have the setgid bit", info.Mode())
	}
}

func TestPrepareRuntimePathsKeepsUnconfiguredAuditLogPrivate(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned runtime path preparation requires root inside the isolated Go test container")
	}
	root := t.TempDir()
	configDir := filepath.Join(root, "etc", "caslink")
	dataDir := filepath.Join(root, "var", "lib", "caslink")
	cacheDir := filepath.Join(root, "var", "cache", "caslink")
	logDir := filepath.Join(root, "var", "log", "caslink")
	backupDir := filepath.Join(root, "var", "backup", "caslink")
	pidFile := filepath.Join(root, "run", "caslink", "caslink.pid")
	if err := os.MkdirAll(logDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "audit.log"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareRuntimePathsWithAuditGroup(configDir, dataDir, cacheDir, logDir, backupDir, pidFile, "", ""); err != nil {
		t.Fatalf("PrepareRuntimePathsWithAuditGroup(): %v", err)
	}
	info, err := os.Stat(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Errorf("audit.log mode = %04o, want 0600", got)
	}
}

func TestPrepareRuntimePathsAppliesGroupOnlyToConfiguredAuditFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned runtime path preparation requires root inside the isolated Go test container")
	}
	group, err := user.LookupGroup("root")
	if err != nil {
		t.Skipf("root group lookup unavailable: %v", err)
	}
	wantGID, err := strconv.Atoi(group.Gid)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	configDir := filepath.Join(root, "etc", "caslink")
	dataDir := filepath.Join(root, "var", "lib", "caslink")
	cacheDir := filepath.Join(root, "var", "cache", "caslink")
	logDir := filepath.Join(root, "var", "log", "caslink")
	backupDir := filepath.Join(root, "var", "backup", "caslink")
	pidFile := filepath.Join(root, "run", "caslink", "caslink.pid")
	for name := range map[string]bool{"custom-audit.log": true, "audit.log": true} {
		if err := os.MkdirAll(logDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(logDir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	applied, err := PrepareRuntimePathsWithAuditGroup(configDir, dataDir, cacheDir, logDir, backupDir, pidFile, "", "root", "custom-audit.log")
	if err != nil {
		t.Fatalf("PrepareRuntimePathsWithAuditGroup(): %v", err)
	}
	if !applied {
		t.Fatal("audit group permissions were not applied")
	}
	for name, wantMode := range map[string]os.FileMode{"custom-audit.log": 0640, "audit.log": 0644} {
		info, err := os.Stat(filepath.Join(logDir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if got := info.Mode().Perm(); got != wantMode {
			t.Errorf("mode(%s) = %04o, want %04o", name, got, wantMode)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatalf("stat(%s) has no Unix ownership", name)
		}
		if name == "custom-audit.log" && int(stat.Gid) != wantGID {
			t.Errorf("group(%s) = %d, want %d", name, stat.Gid, wantGID)
		}
	}
}
