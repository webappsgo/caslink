package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// projectTempDir creates an isolated temp directory under the project's
// required OS temp namespace.
func projectTempDir(t *testing.T) string {
	t.Helper()
	parent := filepath.Join(os.TempDir(), "webappsgo")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatalf("create temp parent: %v", err)
	}
	dir, err := os.MkdirTemp(parent, "caslink-")
	if err != nil {
		t.Fatalf("create project temp dir: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("secure project temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// withConfigHome points XDG_CONFIG_HOME (or APPDATA on Windows) at a fresh
// project-scoped temp directory for the duration of the test, restoring the
// previous value on cleanup.
func withConfigHome(t *testing.T) string {
	t.Helper()
	dir := projectTempDir(t)
	envVar := "XDG_CONFIG_HOME"
	if runtime.GOOS == "windows" {
		envVar = "APPDATA"
	}
	old, had := os.LookupEnv(envVar)
	if err := os.Setenv(envVar, dir); err != nil {
		t.Fatalf("setenv %s: %v", envVar, err)
	}
	t.Cleanup(func() {
		if had {
			_ = os.Setenv(envVar, old)
		} else {
			_ = os.Unsetenv(envVar)
		}
	})
	return dir
}

func TestGetConfigDir(t *testing.T) {
	dir := withConfigHome(t)

	got, err := GetConfigDir()
	if err != nil {
		t.Fatalf("GetConfigDir() error = %v", err)
	}

	want := filepath.Join(dir, "webappsgo", "caslink")
	if runtime.GOOS == "windows" {
		want = filepath.Join(dir, "webappsgo", "caslink")
	}
	if got != want {
		t.Errorf("GetConfigDir() = %q, want %q", got, want)
	}
}

func TestRetryPolicyDefaultsAndConfiguredValues(t *testing.T) {
	tests := []struct {
		name       string
		config     *CLIConfig
		wantCount  int
		wantPeriod time.Duration
	}{
		{name: "nil config", wantCount: 3, wantPeriod: time.Second},
		{name: "defaults", config: &CLIConfig{}, wantCount: 3, wantPeriod: time.Second},
		{name: "configured", config: &CLIConfig{Retry: 4, RetryDelay: "250ms"}, wantCount: 4, wantPeriod: 250 * time.Millisecond},
		{name: "invalid delay", config: &CLIConfig{Retry: 2, RetryDelay: "invalid"}, wantCount: 2, wantPeriod: time.Second},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			count, period := test.config.RetryPolicy()
			if count != test.wantCount || period != test.wantPeriod {
				t.Fatalf("RetryPolicy() = (%d, %s), want (%d, %s)", count, period, test.wantCount, test.wantPeriod)
			}
		})
	}
}

func TestEnsureDirsCreatesPrivateClientDirectories(t *testing.T) {
	base := projectTempDir(t)
	t.Setenv("HOME", base)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(base, "data"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(base, "cache"))
	t.Setenv("APPDATA", filepath.Join(base, "appdata"))
	t.Setenv("LOCALAPPDATA", filepath.Join(base, "localappdata"))
	if err := EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	if err := InitializeLogging(nil); err != nil {
		t.Fatal(err)
	}
	configDir, err := GetConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	dataDir, err := GetDataDir()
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
	for _, dir := range []string{configDir, dataDir, cacheDir, logDir} {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			t.Fatalf("runtime directory %q unavailable: %v", dir, err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0700 {
			t.Errorf("directory %q permissions = %04o, want 0700", dir, info.Mode().Perm())
		}
	}
	logFile, err := GetLogFile()
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Errorf("log permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestGetConfigDir_MissingHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("APPDATA-based lookup tested separately on windows")
	}

	// No XDG_CONFIG_HOME and no HOME should fail cleanly rather than panic.
	oldXDG, hadXDG := os.LookupEnv("XDG_CONFIG_HOME")
	oldHome, hadHome := os.LookupEnv("HOME")
	_ = os.Unsetenv("XDG_CONFIG_HOME")
	_ = os.Unsetenv("HOME")
	t.Cleanup(func() {
		if hadXDG {
			_ = os.Setenv("XDG_CONFIG_HOME", oldXDG)
		}
		if hadHome {
			_ = os.Setenv("HOME", oldHome)
		}
	})

	_, err := GetConfigDir()
	if err == nil {
		t.Error("GetConfigDir() with no XDG_CONFIG_HOME/HOME expected an error, got nil")
	}
}

func TestGetTokenFile(t *testing.T) {
	dir := withConfigHome(t)

	got, err := GetTokenFile()
	if err != nil {
		t.Fatalf("GetTokenFile() error = %v", err)
	}
	want := filepath.Join(dir, "webappsgo", "caslink", "token")
	if got != want {
		t.Errorf("GetTokenFile() = %q, want %q", got, want)
	}
}

func TestLoadCLIConfig_MissingFileReturnsDefaults(t *testing.T) {
	withConfigHome(t)

	cfg, err := LoadCLIConfig()
	if err != nil {
		t.Fatalf("LoadCLIConfig() error = %v", err)
	}
	if cfg.Display.Mode != "auto" {
		t.Errorf("Display.Mode = %q, want %q", cfg.Display.Mode, "auto")
	}
	if cfg.Update.Auto != false {
		t.Errorf("Update.Auto = %v, want false", cfg.Update.Auto)
	}
	if cfg.Lang != "auto" {
		t.Errorf("Lang = %q, want %q", cfg.Lang, "auto")
	}
	if cfg.Color != "auto" {
		t.Errorf("Color = %q, want %q", cfg.Color, "auto")
	}
	if cfg.Server != "" {
		t.Errorf("Server = %q, want empty", cfg.Server)
	}
	path, err := configFilePath()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("default config was not created: %v", err)
	}
}

func TestCLIConfigProfilesResolveAndPersistSelectedPath(t *testing.T) {
	configHome := withConfigHome(t)
	profile, err := ResolveConfigPath("dev")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(configHome, "webappsgo", "caslink", "dev.yml"); profile != want {
		t.Fatalf("profile path = %q, want %q", profile, want)
	}
	cfg, err := LoadCLIConfig("dev")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ConfigPath != profile {
		t.Fatalf("selected config path = %q, want %q", cfg.ConfigPath, profile)
	}
	cfg.Update.Auto = true
	if err := SaveCLIConfig(cfg); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadCLIConfig("dev")
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.Update.Auto {
		t.Fatal("profile update preference was not persisted")
	}
}

func TestLoadCLIConfigUsesNestedPART33Schema(t *testing.T) {
	dir := withConfigHome(t)
	path := filepath.Join(dir, "webappsgo", "caslink", "cli.yml")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	data := "server:\n  url: https://primary.example.test\n  cluster: [https://node.example.test]\n  api_version: v2\nauth:\n  token: usr_secret\n  token_file: /tmp/token\noutput:\n  format: json\nterminal:\n  color: no\ntui:\n  enabled: false\nupdate:\n  auto_install: true\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadCLIConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "https://primary.example.test" || cfg.APIVersion != "v2" || cfg.Token != "usr_secret" || cfg.TokenFile != "/tmp/token" {
		t.Fatalf("nested connection/auth fields decoded incorrectly: %+v", cfg)
	}
	if len(cfg.Cluster) != 1 || cfg.Cluster[0] != "https://node.example.test" || cfg.OutputFormat != "json" || cfg.Color != "no" || cfg.TUIEnabled || !cfg.Update.Auto {
		t.Fatalf("nested preference fields decoded incorrectly: %+v", cfg)
	}
}

func TestLoadCLIConfigRemovesUnknownKeysWithSecureBackup(t *testing.T) {
	dir := withConfigHome(t)
	path := filepath.Join(dir, "webappsgo", "caslink", "cli.yml")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	original := "# client settings\nserver:\n  url: https://primary.example.test\n  obsolete_option: remove-me\napp:\n  spec_version: 202701010244\nfuture_section:\n  value: remove-me\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCLIConfig(); err != nil {
		t.Fatalf("LoadCLIConfig: %v", err)
	}
	cleaned, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cleaned), "obsolete_option") || strings.Contains(string(cleaned), "future_section") {
		t.Fatalf("unknown client settings remained on disk: %s", cleaned)
	}
	if !strings.Contains(string(cleaned), "# client settings") {
		t.Fatalf("client config comment was not preserved: %s", cleaned)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read client config backup: %v", err)
	}
	if string(backup) != original {
		t.Fatalf("backup = %q, want original bytes %q", backup, original)
	}
	info, err := os.Stat(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("backup permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestLoadCLIConfigPreservesExplicitOutputPreferences(t *testing.T) {
	dir := withConfigHome(t)
	path := filepath.Join(dir, "webappsgo", "caslink", "cli.yml")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	data := "terminal:\n  color: yes\n  emoji: false\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadCLIConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Color != "yes" || !cfg.ColorSet || cfg.Emoji == nil || *cfg.Emoji {
		t.Fatalf("explicit output preferences were not preserved: color=%q set=%t emoji=%v", cfg.Color, cfg.ColorSet, cfg.Emoji)
	}

	if err := SaveCLIConfig(cfg); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadCLIConfig()
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Emoji == nil || *reloaded.Emoji {
		t.Fatalf("explicit emoji preference did not survive save: %v", reloaded.Emoji)
	}
}

func TestResolveConfigPathExpandsHomeAndExistingYAMLExtension(t *testing.T) {
	home := projectTempDir(t)
	t.Setenv("HOME", home)
	path := filepath.Join(home, "client.yaml")
	if err := os.WriteFile(path, []byte("server: https://example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := ResolveConfigPath("~/client")
	if err != nil {
		t.Fatal(err)
	}
	if got != path {
		t.Fatalf("resolved path = %q, want %q", got, path)
	}
}

func TestLoadCLIConfigPersistsCanonicalUpdateSettings(t *testing.T) {
	withConfigHome(t)
	path, err := configFilePath()
	if err != nil {
		t.Fatalf("configFilePath(): %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("create CLI config directory: %v", err)
	}
	if err := os.WriteFile(path, []byte("update:\n  auto_install: true\n"), 0o600); err != nil {
		t.Fatalf("write CLI config: %v", err)
	}
	cfg, err := LoadCLIConfig()
	if err != nil {
		t.Fatalf("LoadCLIConfig(): %v", err)
	}
	if !cfg.Update.Auto {
		t.Fatal("canonical update.auto_install was not loaded")
	}
	if err := SaveCLIConfig(cfg); err != nil {
		t.Fatalf("SaveCLIConfig(): %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved CLI config: %v", err)
	}
	if !strings.Contains(string(data), "auto_install: true") {
		t.Fatalf("saved config does not use canonical update settings: %s", data)
	}
}

func TestSaveThenLoadCLIConfig_RoundTrip(t *testing.T) {
	withConfigHome(t)

	cfg := &CLIConfig{
		Server: "https://link.caslink.test",
		Token:  "adm_supersecret",
		Lang:   "fr",
		Color:  "yes",
	}
	cfg.Display.Mode = "tui"
	cfg.TUIEnabled = true
	cfg.Update.Auto = true
	cfg.Cluster = []string{"https://a.caslink.test", "https://b.caslink.test"}
	cfg.ClusterRefreshedAt = 123456

	if err := SaveCLIConfig(cfg); err != nil {
		t.Fatalf("SaveCLIConfig() error = %v", err)
	}

	got, err := LoadCLIConfig()
	if err != nil {
		t.Fatalf("LoadCLIConfig() error = %v", err)
	}

	if got.Server != cfg.Server {
		t.Errorf("Server = %q, want %q", got.Server, cfg.Server)
	}
	if got.Token != cfg.Token {
		t.Errorf("Token = %q, want %q", got.Token, cfg.Token)
	}
	if got.CachedToken != cfg.Token {
		t.Errorf("CachedToken = %q, want loaded token", got.CachedToken)
	}
	if got.Lang != cfg.Lang {
		t.Errorf("Lang = %q, want %q", got.Lang, cfg.Lang)
	}
	if got.Color != cfg.Color {
		t.Errorf("Color = %q, want %q", got.Color, cfg.Color)
	}
	if got.Display.Mode != cfg.Display.Mode {
		t.Errorf("Display.Mode = %q, want %q", got.Display.Mode, cfg.Display.Mode)
	}
	if got.Update.Auto != cfg.Update.Auto {
		t.Errorf("Update.Auto = %v, want %v", got.Update.Auto, cfg.Update.Auto)
	}
	if len(got.Cluster) != 2 || got.Cluster[0] != cfg.Cluster[0] || got.Cluster[1] != cfg.Cluster[1] {
		t.Errorf("Cluster = %v, want %v", got.Cluster, cfg.Cluster)
	}
	if got.ClusterRefreshedAt != 0 {
		t.Errorf("ClusterRefreshedAt = %d, want 0 because refresh time is session-local", got.ClusterRefreshedAt)
	}
	path, err := configFilePath()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "server:\n    url:") || !strings.Contains(string(data), "auth:\n    token:") || strings.Contains(string(data), "cluster_refreshed_at:") {
		t.Fatalf("config does not use the PART 33 nested schema: %s", data)
	}
}

func TestSaveCLIConfig_FilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits not applicable on windows")
	}
	dir := withConfigHome(t)

	cfg := &CLIConfig{Server: "https://link.caslink.test"}
	if err := SaveCLIConfig(cfg); err != nil {
		t.Fatalf("SaveCLIConfig() error = %v", err)
	}

	path := filepath.Join(dir, "webappsgo", "caslink", "cli.yml")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("cli.yml perm = %04o, want 0600", perm)
	}
}

func TestLoadCLIConfig_RejectsInsecurePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits not applicable on windows")
	}
	dir := withConfigHome(t)

	cfgDir := filepath.Join(dir, "webappsgo", "caslink")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	path := filepath.Join(cfgDir, "cli.yml")
	if err := os.WriteFile(path, []byte("server: https://link.caslink.test\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	_, err := LoadCLIConfig()
	if err == nil {
		t.Fatal("LoadCLIConfig() with world-readable file expected an error, got nil")
	}
}

func TestReadTokenFileRejectsInsecurePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not applicable on Windows")
	}
	path := filepath.Join(projectTempDir(t), "token")
	if err := os.WriteFile(path, []byte("secret-token\n"), 0o644); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	if _, err := ReadTokenFile(path); err == nil {
		t.Fatal("ReadTokenFile() accepted a group/world-readable token file")
	}
}

func TestLoadCLIConfig_RejectsMalformedYAML(t *testing.T) {
	dir := withConfigHome(t)

	cfgDir := filepath.Join(dir, "webappsgo", "caslink")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	path := filepath.Join(cfgDir, "cli.yml")
	if err := os.WriteFile(path, []byte("server: [this is not valid: yaml"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	_, err := LoadCLIConfig()
	if err == nil {
		t.Fatal("LoadCLIConfig() with malformed YAML expected an error, got nil")
	}
}

func TestSaveCLIConfig_CreatesConfigDir(t *testing.T) {
	dir := withConfigHome(t)

	cfgDir := filepath.Join(dir, "webappsgo", "caslink")
	if _, err := os.Stat(cfgDir); !os.IsNotExist(err) {
		t.Fatalf("expected config dir to not exist yet, stat err = %v", err)
	}

	if err := SaveCLIConfig(&CLIConfig{Server: "https://link.caslink.test"}); err != nil {
		t.Fatalf("SaveCLIConfig() error = %v", err)
	}

	info, err := os.Stat(cfgDir)
	if err != nil {
		t.Fatalf("expected config dir to exist: %v", err)
	}
	if !info.IsDir() {
		t.Errorf("%s is not a directory", cfgDir)
	}
}

func TestSaveCLIConfig_NoLeftoverTempFile(t *testing.T) {
	dir := withConfigHome(t)

	if err := SaveCLIConfig(&CLIConfig{Server: "https://link.caslink.test"}); err != nil {
		t.Fatalf("SaveCLIConfig() error = %v", err)
	}

	tmp := filepath.Join(dir, "webappsgo", "caslink", "cli.yml.tmp")
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Errorf("expected temp file %s to be renamed away, stat err = %v", tmp, err)
	}
}
