package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	serverconfig "github.com/webappsgo/caslink/src/config"
)

func setClientRuntimeRoots(t *testing.T, base string) {
	t.Helper()
	t.Setenv("HOME", base)
	t.Setenv("XDG_DATA_HOME", filepath.Join(base, "data-home"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(base, "cache-home"))
	t.Setenv("APPDATA", filepath.Join(base, "appdata"))
	t.Setenv("LOCALAPPDATA", filepath.Join(base, "localappdata"))
}

func TestLoadCLIConfigWritesSpecVersionOnFirstRun(t *testing.T) {
	base := withConfigHome(t)
	setClientRuntimeRoots(t, base)
	cfg, err := LoadCLIConfig()
	if err != nil {
		t.Fatalf("load first-run client config: %v", err)
	}
	if cfg.AppSpecVersion != serverconfig.RecordedSpecVersion() {
		t.Fatalf("first-run app.spec_version = %q, want %q", cfg.AppSpecVersion, serverconfig.RecordedSpecVersion())
	}
	data, err := os.ReadFile(cfg.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "spec_version: \""+serverconfig.RecordedSpecVersion()+"\"") {
		t.Fatalf("first-run client config does not record its spec version: %s", data)
	}
}

func TestBeginWorkPreservesHandWrittenFirstRunConfig(t *testing.T) {
	base := withConfigHome(t)
	setClientRuntimeRoots(t, base)
	configDir, err := GetConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(configDir, "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  url: https://operator.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	unlock, err := BeginWork("")
	if err != nil {
		t.Fatalf("begin work with hand-written first-run config: %v", err)
	}
	unlock()
	cfg, err := LoadCLIConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "https://operator.example" || cfg.AppSpecVersion != "" {
		t.Fatalf("hand-written config changed: server=%q spec_version=%q", cfg.Server, cfg.AppSpecVersion)
	}
}

func TestBeginWorkResetsStaleClientOwnedState(t *testing.T) {
	base := withConfigHome(t)
	setClientRuntimeRoots(t, base)
	configDir, err := GetConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	cacheDir, err := GetCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	logDir, err := GetLogDir()
	if err != nil {
		t.Fatal(err)
	}
	dataDir, err := GetDataDir()
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]string{
		"cli.yml":                               filepath.Join(configDir, "cli.yml"),
		"staging.yml":                           filepath.Join(configDir, "staging.yml"),
		"token":                                 filepath.Join(configDir, "token"),
		"cache/http/" + strings.Repeat("a", 64): filepath.Join(cacheDir, "http", strings.Repeat("a", 64)),
		"log/cli.log":                           filepath.Join(logDir, "cli.log"),
		"log/server.log":                        filepath.Join(logDir, "server.log"),
		"data/cli/version.txt":                  filepath.Join(dataDir, "cli", "version.txt"),
	}
	for _, path := range paths {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(paths["cli.yml"], []byte("server:\n  url: https://old.example\napp:\n  spec_version: 202612010000\nauth:\n  token: old-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, path := range paths {
		if name == "cli.yml" {
			continue
		}
		if err := os.WriteFile(path, []byte("state"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	unlock, err := BeginWork("")
	if err != nil {
		t.Fatalf("begin work with stale client state: %v", err)
	}
	unlock()
	cfg, err := LoadCLIConfig()
	if err != nil {
		t.Fatalf("load reset client config: %v", err)
	}
	if cfg.Server != "" || cfg.Token != "" || cfg.AppSpecVersion != serverconfig.RecordedSpecVersion() {
		t.Fatalf("client configuration after reset = server %q token set %t spec %q", cfg.Server, cfg.Token != "", cfg.AppSpecVersion)
	}
	for _, name := range []string{"staging.yml", "token", "log/cli.log", "cache/http/" + strings.Repeat("a", 64)} {
		if _, err := os.Lstat(paths[name]); !os.IsNotExist(err) {
			t.Errorf("stale client path %q remains: %v", name, err)
		}
	}
	for _, name := range []string{"log/server.log", "data/cli/version.txt"} {
		if _, err := os.Stat(paths[name]); err != nil {
			t.Errorf("other component path %q was removed: %v", name, err)
		}
	}
}

func TestSaveCLIConfigPreservesConfigFileSymlink(t *testing.T) {
	base := withConfigHome(t)
	setClientRuntimeRoots(t, base)
	configDir, err := GetConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	targetDir := filepath.Join(base, "external-config")
	if err := os.MkdirAll(targetDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(targetDir, "cli.yml")
	if err := os.WriteFile(target, []byte("server:\n  url: https://before.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(configDir, "cli.yml")
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("create config symlink: %v", err)
		}
		t.Fatal(err)
	}
	cfg, err := LoadCLIConfig()
	if err != nil {
		t.Fatalf("load symlinked client config: %v", err)
	}
	cfg.Server = "https://after.example"
	if err := SaveCLIConfig(cfg); err != nil {
		t.Fatalf("save symlinked client config: %v", err)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("config symlink was replaced: info=%v err=%v", info, err)
	}
	updated, err := os.ReadFile(target)
	if err != nil || !strings.Contains(string(updated), "after.example") {
		t.Fatalf("symlink target not updated: %s err=%v", updated, err)
	}
}
