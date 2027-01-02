package paths

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestGetProjectTempRootUsesExplicitOverride(t *testing.T) {
	root := filepath.Join(t.TempDir(), "project-temp")
	t.Setenv("PROJECT_TMP_DIR", root)
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "ignored-tmp"))
	got, err := GetProjectTempRoot()
	if err != nil {
		t.Fatal(err)
	}
	if got != root {
		t.Fatalf("GetProjectTempRoot() = %q, want %q", got, root)
	}
	info, err := os.Stat(root)
	if err != nil {
		t.Fatalf("stat project temp root: %v", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("project temp root mode = %04o, want private permissions", info.Mode().Perm())
	}
}

func TestGetProjectTempRootUsesTMPDIRAndProjectNames(t *testing.T) {
	base := t.TempDir()
	t.Setenv("PROJECT_TMP_DIR", "")
	t.Setenv("TMPDIR", base)
	got, err := GetProjectTempRoot()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(base, projectOrg, projectName)
	if got != want {
		t.Fatalf("GetProjectTempRoot() = %q, want %q", got, want)
	}
}

func TestGetDatabaseDirResolvesOverrideAndDefaults(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("DATABASE_DIR", "~/custom-db")
	if got, want := GetDatabaseDir(dataDir), filepath.Join(os.Getenv("HOME"), "custom-db"); got != want {
		t.Fatalf("GetDatabaseDir() with override = %q, want %q", got, want)
	}
	t.Setenv("DATABASE_DIR", "")
	want := filepath.Join(dataDir, "db")
	if got := GetDatabaseDir(dataDir); got != want {
		t.Fatalf("GetDatabaseDir() default = %q, want %q", got, want)
	}
}

// TestGetUnixPathsRoot verifies the system-wide (privileged) path layout per
// AI.md PART 4: config under /etc, data under /var/lib, cache under
// /var/cache, backups under /mnt/Backups, logs under /var/log, and a
// dedicated PID path under /var/run.
func TestGetUnixPathsRoot(t *testing.T) {
	p := getUnixPaths("webappsgo", "caslink", true)

	want := &Paths{
		Config: "/etc/webappsgo/caslink",
		Data:   "/var/lib/webappsgo/caslink",
		Cache:  "/var/cache/webappsgo/caslink",
		Backup: "/mnt/Backups/webappsgo/caslink",
		Log:    "/var/log/webappsgo/caslink",
		PID:    "/var/run/webappsgo/caslink/caslink.pid",
	}

	assertPathsEqual(t, p, want)
}

// TestGetUnixPathsUserDefaults verifies XDG Base Directory defaults are used
// when none of XDG_CONFIG_HOME/XDG_DATA_HOME/XDG_CACHE_HOME are set.
func TestGetUnixPathsUserDefaults(t *testing.T) {
	home := testTempDir(t)
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")

	p := getUnixPaths("webappsgo", "caslink", false)

	base := filepath.Join(home, ".local", "share", "webappsgo", "caslink")
	want := &Paths{
		Config: filepath.Join(home, ".config", "webappsgo", "caslink"),
		Data:   base,
		Cache:  filepath.Join(home, ".cache", "webappsgo", "caslink"),
		Backup: filepath.Join(home, ".local", "share", "Backups", "webappsgo", "caslink"),
		Log:    filepath.Join(home, ".local", "log", "webappsgo", "caslink"),
		PID:    filepath.Join(base, "caslink.pid"),
	}

	assertPathsEqual(t, p, want)
}

// TestGetBSDPaths verifies privileged and user BSD paths follow AI.md PART 4.
func TestGetBSDPaths(t *testing.T) {
	t.Run("root", func(t *testing.T) {
		p := getBSDPaths("webappsgo", "caslink", true)
		want := &Paths{
			Config: "/usr/local/etc/webappsgo/caslink",
			Data:   "/var/db/webappsgo/caslink",
			Cache:  "/var/cache/webappsgo/caslink",
			Backup: "/var/backups/webappsgo/caslink",
			Log:    "/var/log/webappsgo/caslink",
			PID:    "/var/run/webappsgo/caslink/caslink.pid",
		}
		assertPathsEqual(t, p, want)
	})

	t.Run("user", func(t *testing.T) {
		home := testTempDir(t)
		t.Setenv("HOME", home)
		t.Setenv("XDG_CONFIG_HOME", "")
		t.Setenv("XDG_DATA_HOME", "")
		t.Setenv("XDG_CACHE_HOME", "")
		base := filepath.Join(home, ".local", "share", "webappsgo", "caslink")
		want := &Paths{
			Config: filepath.Join(home, ".config", "webappsgo", "caslink"),
			Data:   base,
			Cache:  filepath.Join(home, ".cache", "webappsgo", "caslink"),
			Backup: filepath.Join(home, ".local", "share", "Backups", "webappsgo", "caslink"),
			Log:    filepath.Join(home, ".local", "log", "webappsgo", "caslink"),
			PID:    filepath.Join(base, "caslink.pid"),
		}
		assertPathsEqual(t, getBSDPaths("webappsgo", "caslink", false), want)
	})
}

// TestGetUnixPathsUserRespectsXDGOverrides verifies explicit
// XDG_CONFIG_HOME/XDG_DATA_HOME/XDG_CACHE_HOME environment variables take
// priority over the ~/.config, ~/.local/share, ~/.cache defaults.
func TestGetUnixPathsUserRespectsXDGOverrides(t *testing.T) {
	home := testTempDir(t)
	xdgConfig := filepath.Join(home, "custom-config")
	xdgData := filepath.Join(home, "custom-data")
	xdgCache := filepath.Join(home, "custom-cache")

	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", xdgConfig)
	t.Setenv("XDG_DATA_HOME", xdgData)
	t.Setenv("XDG_CACHE_HOME", xdgCache)

	p := getUnixPaths("webappsgo", "caslink", false)

	base := filepath.Join(xdgData, "webappsgo", "caslink")
	if p.Config != filepath.Join(xdgConfig, "webappsgo", "caslink") {
		t.Errorf("Config = %q, want XDG_CONFIG_HOME-based path", p.Config)
	}
	if p.Data != base {
		t.Errorf("Data = %q, want %q", p.Data, base)
	}
	if p.Cache != filepath.Join(xdgCache, "webappsgo", "caslink") {
		t.Errorf("Cache = %q, want XDG_CACHE_HOME-based path", p.Cache)
	}
}

// TestGetDarwinPaths verifies both privileged and user macOS layouts.
func TestGetDarwinPaths(t *testing.T) {
	t.Run("root", func(t *testing.T) {
		p := getDarwinPaths("webappsgo", "caslink", true)
		base := "/Library/Application Support/webappsgo/caslink"
		want := &Paths{
			Config: base,
			Data:   filepath.Join(base, "data"),
			Cache:  "/Library/Caches/webappsgo/caslink",
			Backup: "/Library/Backups/webappsgo/caslink",
			Log:    "/Library/Logs/webappsgo/caslink",
			PID:    "/var/run/webappsgo/caslink/caslink.pid",
		}
		assertPathsEqual(t, p, want)
	})

	t.Run("user", func(t *testing.T) {
		home := testTempDir(t)
		t.Setenv("HOME", home)

		p := getDarwinPaths("webappsgo", "caslink", false)
		base := filepath.Join(home, "Library/Application Support", "webappsgo", "caslink")
		want := &Paths{
			Config: base,
			Data:   base,
			Cache:  filepath.Join(home, "Library/Caches", "webappsgo", "caslink"),
			Backup: filepath.Join(home, "Library/Backups", "webappsgo", "caslink"),
			Log:    filepath.Join(home, "Library/Logs", "webappsgo", "caslink"),
			PID:    filepath.Join(base, "caslink.pid"),
		}
		assertPathsEqual(t, p, want)
	})
}

// TestGetWindowsPaths verifies both privileged (ProgramData) and user
// (%APPDATA%/%LOCALAPPDATA%) Windows layouts.
func TestGetWindowsPaths(t *testing.T) {
	t.Run("root uses ProgramData", func(t *testing.T) {
		programData := filepath.Join(testTempDir(t), "ProgramData")
		t.Setenv("ProgramData", programData)

		p := getWindowsPaths("webappsgo", "caslink", true)
		base := filepath.Join(programData, "webappsgo", "caslink")
		want := &Paths{
			Config: base,
			Data:   filepath.Join(base, "data"),
			Cache:  filepath.Join(base, "cache"),
			Backup: filepath.Join(programData, "Backups", "webappsgo", "caslink"),
			Log:    filepath.Join(base, "logs"),
			PID:    filepath.Join(base, "caslink.pid"),
		}
		assertPathsEqual(t, p, want)
	})

	t.Run("root falls back when ProgramData unset", func(t *testing.T) {
		t.Setenv("ProgramData", "")
		p := getWindowsPaths("webappsgo", "caslink", true)
		want := filepath.Join("C:\\ProgramData", "webappsgo", "caslink")
		if p.Config != want {
			t.Errorf("Config = %q, want %q", p.Config, want)
		}
	})

	t.Run("user uses APPDATA/LOCALAPPDATA", func(t *testing.T) {
		appData := filepath.Join(testTempDir(t), "Roaming")
		localAppData := filepath.Join(testTempDir(t), "Local")
		t.Setenv("APPDATA", appData)
		t.Setenv("LOCALAPPDATA", localAppData)

		p := getWindowsPaths("webappsgo", "caslink", false)
		base := filepath.Join(appData, "webappsgo", "caslink")
		want := &Paths{
			Config: base,
			Data:   filepath.Join(localAppData, "webappsgo", "caslink"),
			Cache:  filepath.Join(localAppData, "webappsgo", "caslink", "cache"),
			Backup: filepath.Join(localAppData, "Backups", "webappsgo", "caslink"),
			Log:    filepath.Join(localAppData, "webappsgo", "caslink", "logs"),
			PID:    filepath.Join(localAppData, "webappsgo", "caslink", "caslink.pid"),
		}
		assertPathsEqual(t, p, want)
	})
}

// TestIsRunningAsRoot cross-checks against os.Geteuid on non-Windows, which
// is what the actual test runner's GOOS resolves to in this repo's Docker
// toolchain.
func TestIsRunningAsRoot(t *testing.T) {
	want := os.Geteuid() == 0
	if runtime.GOOS == "windows" {
		want = isWindowsElevated()
	}
	if got := isRunningAsRoot(); got != want {
		t.Errorf("isRunningAsRoot() = %v, want %v", got, want)
	}
}

// TestGetHomeDir verifies the $HOME environment variable takes priority.
func TestGetHomeDir(t *testing.T) {
	custom := "/custom/home/dir"
	t.Setenv("HOME", custom)
	if got := getHomeDir(); got != custom {
		t.Errorf("getHomeDir() = %q, want %q", got, custom)
	}
}

// TestGetHomeDirFallsBackWhenHOMEUnset verifies a non-empty value is still
// produced (via os/user.Current() or the /tmp last resort) when $HOME is
// empty, so downstream path construction never operates on an empty base.
func TestGetHomeDirFallsBackWhenHOMEUnset(t *testing.T) {
	t.Setenv("HOME", "")
	if got := getHomeDir(); got == "" {
		t.Errorf("getHomeDir() = %q, want a non-empty fallback", got)
	}
}

// TestGetEnvOrDefault covers both the set and unset/empty branches.
func TestGetEnvOrDefault(t *testing.T) {
	t.Run("set value wins", func(t *testing.T) {
		t.Setenv("CASLINK_TEST_VAR", "explicit-value")
		if got := getEnvOrDefault("CASLINK_TEST_VAR", "fallback"); got != "explicit-value" {
			t.Errorf("getEnvOrDefault() = %q, want %q", got, "explicit-value")
		}
	})

	t.Run("unset uses default", func(t *testing.T) {
		t.Setenv("CASLINK_TEST_VAR", "")
		if got := getEnvOrDefault("CASLINK_TEST_VAR", "fallback"); got != "fallback" {
			t.Errorf("getEnvOrDefault() = %q, want %q", got, "fallback")
		}
	})
}

// TestExpandPath covers tilde expansion (bare "~", "~/sub"), environment
// variable expansion, and plain paths left untouched.
func TestExpandPath(t *testing.T) {
	home := "/home/testuser"
	t.Setenv("HOME", home)
	t.Setenv("CASLINK_TEST_EXPAND", "expanded")

	tests := []struct {
		name string
		in   string
		want string
	}{
		{"bare tilde", "~", home},
		{"tilde with subpath", "~/config/server.yml", filepath.Join(home, "config/server.yml")},
		{"env var expansion", "/data/$CASLINK_TEST_EXPAND/dir", "/data/expanded/dir"},
		{"plain path untouched", "/etc/webappsgo/caslink", "/etc/webappsgo/caslink"},
		{"empty path", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ExpandPath(tt.in); got != tt.want {
				t.Errorf("ExpandPath(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestEnsureDirCreatesAndIsIdempotent verifies EnsureDir creates a directory
// that is writable, and that calling it again on an already-existing
// directory does not error (called on every startup, per PART 7).
func TestEnsureDirCreatesAndIsIdempotent(t *testing.T) {
	dir := filepath.Join(testTempDir(t), "nested", "sub", "dir")

	if err := EnsureDir(dir); err != nil {
		t.Fatalf("EnsureDir (create): %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("expected %s to exist: %v", dir, err)
	}
	if !info.IsDir() {
		t.Errorf("%s is not a directory", dir)
	}

	if err := EnsureDir(dir); err != nil {
		t.Errorf("EnsureDir (idempotent second call): %v", err)
	}
}

// TestEnsureDirFailsWhenPathComponentIsAFile verifies EnsureDir surfaces the
// underlying error rather than silently succeeding when a path component
// that must be a directory is actually a regular file.
func TestEnsureDirFailsWhenPathComponentIsAFile(t *testing.T) {
	base := testTempDir(t)
	blocker := filepath.Join(base, "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0644); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	if err := EnsureDir(filepath.Join(blocker, "subdir")); err == nil {
		t.Errorf("EnsureDir() under a file path component: expected an error, got nil")
	}
}

// TestEnsurePIDFileCreatesParentDir verifies EnsurePIDFile creates the
// directory portion of a PID file path, not the PID file itself.
func TestEnsurePIDFileCreatesParentDir(t *testing.T) {
	dir := filepath.Join(testTempDir(t), "rundir")
	pidPath := filepath.Join(dir, "caslink.pid")

	if err := EnsurePIDFile(pidPath); err != nil {
		t.Fatalf("EnsurePIDFile: %v", err)
	}

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("expected parent dir %s to exist: %v", dir, err)
	}
	if !info.IsDir() {
		t.Errorf("%s is not a directory", dir)
	}
	if _, err := os.Stat(pidPath); err == nil {
		t.Errorf("EnsurePIDFile should not create the PID file itself, but %s exists", pidPath)
	}
}

// TestGetDefaultPaths is a smoke test for the OS dispatch switch — the
// per-OS/per-privilege logic is covered exhaustively above via the
// unexported getUnixPaths/getDarwinPaths/getWindowsPaths helpers, which take
// isRoot explicitly and so are deterministic regardless of how the test
// binary itself is invoked.
func TestGetDefaultPaths(t *testing.T) {
	p := GetDefaultPaths("webappsgo", "caslink")
	if p == nil {
		t.Fatal("GetDefaultPaths() returned nil")
	}
	if p.Config == "" || p.Data == "" || p.Cache == "" || p.Backup == "" || p.Log == "" || p.PID == "" {
		t.Errorf("GetDefaultPaths() has an empty field: %+v", p)
	}
}

func TestGetBackupDirPrefersWritableSystemDirectory(t *testing.T) {
	parent := testTempDir(t)
	systemDir := filepath.Join(parent, "Backups", "webappsgo", "caslink")
	if err := os.MkdirAll(filepath.Dir(systemDir), 0700); err != nil {
		t.Fatal(err)
	}
	if got := getBackupDir(filepath.Join(parent, "data"), true, systemDir); got != systemDir {
		t.Fatalf("getBackupDir() = %q, want writable system directory %q", got, systemDir)
	}
}

func TestGetBackupDirUsesModeSpecificFallback(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "data")
	tests := []struct {
		name     string
		elevated bool
		want     string
	}{
		{"system mode", true, filepath.Join(dataDir, "backup")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := getBackupDir(dataDir, tt.elevated, filepath.Join(testTempDir(t), "missing", "backup")); got != tt.want {
				t.Fatalf("getBackupDir() = %q, want %q", got, tt.want)
			}
		})
	}

	home := testTempDir(t)
	t.Setenv("HOME", home)
	if got, want := getBackupDir(dataDir, false, filepath.Join(testTempDir(t), "missing", "backup")), filepath.Join(home, ".local", "share", "Backups", projectOrg, projectName); got != want {
		t.Fatalf("user-mode getBackupDir() = %q, want %q", got, want)
	}
}

func TestGetBackupDirFlagAndEnvironmentPrecedence(t *testing.T) {
	t.Setenv("BACKUP_DIR", "/environment/backup")
	if got := GetBackupDir("/flag/backup", "/data"); got != "/flag/backup" {
		t.Fatalf("GetBackupDir() with flag = %q, want flag value", got)
	}
	if got := GetBackupDir("", "/data"); got != "/environment/backup" {
		t.Fatalf("GetBackupDir() with environment = %q, want environment value", got)
	}
}

func assertPathsEqual(t *testing.T, got, want *Paths) {
	t.Helper()
	if got.Config != want.Config {
		t.Errorf("Config = %q, want %q", got.Config, want.Config)
	}
	if got.Data != want.Data {
		t.Errorf("Data = %q, want %q", got.Data, want.Data)
	}
	if got.Cache != want.Cache {
		t.Errorf("Cache = %q, want %q", got.Cache, want.Cache)
	}
	if got.Backup != want.Backup {
		t.Errorf("Backup = %q, want %q", got.Backup, want.Backup)
	}
	if got.Log != want.Log {
		t.Errorf("Log = %q, want %q", got.Log, want.Log)
	}
	if got.PID != want.PID {
		t.Errorf("PID = %q, want %q", got.PID, want.PID)
	}
}

func testTempDir(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

func TestCleanupApplicationTempFilesRemovesOnlyOldOwnedRegularFiles(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cache", "tmp")
	now := time.Now().UTC()
	oldAppFile := filepath.Join(root, "nested", "caslink-backup-stage-old")
	newAppFile := filepath.Join(root, "caslink-backup-stage-new")
	oldOtherFile := filepath.Join(root, "other-tool-file")
	for _, path := range []string{oldAppFile, newAppFile, oldOtherFile} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("temp"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := now.Add(-25 * time.Hour)
	if err := os.Chtimes(oldAppFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(oldOtherFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	linkTarget := filepath.Join(t.TempDir(), "caslink-external-target")
	if err := os.WriteFile(linkTarget, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(root, "caslink-external-link")
	if err := os.Symlink(linkTarget, linkPath); err == nil {
		t.Cleanup(func() { _ = os.Remove(linkPath) })
	}

	removed, err := CleanupApplicationTempFiles(root, now)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("removed %d files, want 1", removed)
	}
	for _, path := range []string{oldAppFile} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("stale app file remains at %s: %v", path, err)
		}
	}
	for _, path := range []string{newAppFile, oldOtherFile, linkTarget} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("file was removed or changed at %s: %v", path, err)
		}
	}
}
