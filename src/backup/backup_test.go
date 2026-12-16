package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// setupDirs creates config/data/backup dirs with a couple of files so
// createArchive has something real to pack.
func setupDirs(t *testing.T) (configDir, dataDir, backupDir string) {
	t.Helper()
	root := t.TempDir()
	configDir = filepath.Join(root, "config")
	dataDir = filepath.Join(root, "data")
	backupDir = filepath.Join(root, "backups")

	if err := os.MkdirAll(configDir, 0o750); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {}\n"), 0o640); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "server.db"), []byte("fake-sqlite-data"), 0o640); err != nil {
		t.Fatalf("write server.db: %v", err)
	}
	return configDir, dataDir, backupDir
}

func TestRestoreLimitsFromValuesParsesSizesAndDefaultsInvalidValues(t *testing.T) {
	limits := RestoreLimitsFromValues("2GB", "512MB", 20, 1024)
	if limits.MaxArchiveSize != 2<<30 || limits.MaxExpandedSize != 512<<20 || limits.MaxFiles != 20 || limits.MaxPathLength != 1024 {
		t.Fatalf("parsed restore limits = %+v", limits)
	}
	limits = RestoreLimitsFromValues("bad", "0", 0, -1)
	if limits.MaxArchiveSize != 20<<30 || limits.MaxExpandedSize != 50<<30 || limits.MaxFiles != 1000000 || limits.MaxPathLength != 4096 {
		t.Fatalf("invalid restore settings did not use defaults: %+v", limits)
	}
}

func writeRawArchive(t *testing.T, path string, files map[string][]byte) {
	t.Helper()
	writeTestArchive(t, path, nil, files)
}

func rewriteArchiveManifest(t *testing.T, path string, manifest Manifest) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	files := make(map[string][]byte)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if header.Name == "manifest.json" {
			continue
		}
		files[header.Name], err = io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := encodeManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	writeTestArchive(t, path, manifestBytes, files)
}

func writeTestArchive(t *testing.T, path string, manifest []byte, files map[string][]byte) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(file)
	tw := tar.NewWriter(gz)
	writeEntry := func(name string, data []byte) {
		t.Helper()
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if manifest != nil {
		writeEntry("manifest.json", manifest)
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		writeEntry(name, files[name])
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRunBackupUnencrypted(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)

	if err := RunBackup(configDir, dataDir, backupDir, "", Options{}); err != nil {
		t.Fatalf("RunBackup failed: %v", err)
	}

	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatalf("read backup dir: %v", err)
	}
	var archives int
	for _, e := range entries {
		switch {
		case filepath.Ext(e.Name()) == ".enc":
			t.Fatalf("expected unencrypted output, found %q", e.Name())
		default:
			archives++
		}
	}
	if archives != 1 {
		t.Fatalf("expected 1 embedded-manifest archive, got %d archives", archives)
	}
	archive := filepath.Join(backupDir, entries[0].Name())
	manifest, err := readManifest(archive)
	if err != nil || manifest.Type != "full" || manifest.SHA256 == "" {
		t.Fatalf("embedded manifest = %+v, err=%v", manifest, err)
	}
	if err := Verify(archive, ""); err != nil {
		t.Fatalf("Verify embedded manifest: %v", err)
	}
}

func TestBackupIncludesAndResolvesApplicationSecrets(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	baseSecrets := map[string]AppSecret{
		"installation_secret":         {Value: "installation", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		"cookie_signing_key":          {Value: "cookie-key", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		"csrf_token_secret":           {Value: "csrf-key", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		"cookie_signing_key_previous": {Value: "previous", Version: 2, UpdatedAt: "2026-11-30T00:00:00Z"},
	}
	options := Options{AppSecrets: baseSecrets, DiskThreshold: 100}
	if err := RunBackup(configDir, dataDir, backupDir, "", options); err != nil {
		t.Fatalf("create full backup: %v", err)
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("list full backup: entries=%d err=%v", len(entries), err)
	}
	basePath := filepath.Join(backupDir, entries[0].Name())
	got, err := ReadAppSecrets(basePath, "")
	if err != nil || !reflect.DeepEqual(got, baseSecrets) {
		t.Fatalf("full backup secrets = %#v, err=%v", got, err)
	}
	options.AppSecrets = baseSecrets
	if err := RunHourlyBackup(configDir, dataDir, backupDir, options); err != nil {
		t.Fatalf("create unchanged incremental: %v", err)
	}
	got, err = ReadAppSecrets(filepath.Join(backupDir, "caslink-hourly.tar.gz"), "")
	if err != nil || !reflect.DeepEqual(got, baseSecrets) {
		t.Fatalf("unchanged incremental secrets = %#v, err=%v", got, err)
	}
	changed := map[string]AppSecret{
		"installation_secret":         {Value: "installation-rotated", Version: 2, UpdatedAt: "2026-12-01T01:00:00Z"},
		"cookie_signing_key":          baseSecrets["cookie_signing_key"],
		"csrf_token_secret":           baseSecrets["csrf_token_secret"],
		"cookie_signing_key_previous": baseSecrets["cookie_signing_key_previous"],
	}
	options.AppSecrets = changed
	if err := RunHourlyBackup(configDir, dataDir, backupDir, options); err != nil {
		t.Fatalf("create changed incremental: %v", err)
	}
	got, err = ReadAppSecrets(filepath.Join(backupDir, "caslink-hourly.tar.gz"), "")
	if err != nil || !reflect.DeepEqual(got, changed) {
		t.Fatalf("changed incremental secrets = %#v, err=%v", got, err)
	}
}

func TestReadAppSecretsRejectsPartialRequiredSet(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	secrets := map[string]AppSecret{
		"installation_secret": {Value: "installation", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		"cookie_signing_key":  {Value: "cookie", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
	}
	archive := filepath.Join(backupDir, "partial.tar.gz")
	if err := RunBackup(configDir, dataDir, backupDir, archive, Options{AppSecrets: secrets, DiskThreshold: 100}); err != nil {
		t.Fatalf("create partial backup fixture: %v", err)
	}
	if _, err := ReadAppSecrets(archive, ""); err == nil {
		t.Fatal("partial application secret set was accepted")
	}
}

func TestRunBackupEncryptedRoundTrip(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	dst := filepath.Join(backupDir, "test_backup.tar.gz")

	opts := Options{Password: "correct horse battery staple"}
	if err := RunBackup(configDir, dataDir, backupDir, dst, opts); err != nil {
		t.Fatalf("RunBackup failed: %v", err)
	}

	encPath := dst + ".enc"
	if _, err := os.Stat(encPath); err != nil {
		t.Fatalf("expected encrypted archive at %q: %v", encPath, err)
	}

	// Wrong password must fail verification.
	if err := Verify(encPath, "wrong password"); err == nil {
		t.Fatal("expected Verify to fail with wrong password")
	}

	// Right password must pass.
	if err := Verify(encPath, opts.Password); err != nil {
		t.Fatalf("Verify with correct password failed: %v", err)
	}

	// Restore must reproduce the original files.
	restoreConfig := filepath.Join(t.TempDir(), "config")
	restoreData := filepath.Join(t.TempDir(), "data")
	if err := RunRestore(encPath, restoreConfig, restoreData, opts.Password); err != nil {
		t.Fatalf("RunRestore failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(restoreConfig, "server.yml"))
	if err != nil {
		t.Fatalf("read restored server.yml: %v", err)
	}
	if string(got) != "server: {}\n" {
		t.Fatalf("restored server.yml mismatch: %q", got)
	}

	// Restore without a password on an encrypted file must fail, not silently
	// produce garbage output.
	if err := RunRestore(encPath, filepath.Join(t.TempDir(), "c2"), filepath.Join(t.TempDir(), "d2"), ""); err == nil {
		t.Fatal("expected RunRestore to fail without a password for an encrypted backup")
	}
}

func TestRunBackupComplianceBlocksWithoutPassword(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)

	err := RunBackup(configDir, dataDir, backupDir, "", Options{ComplianceRequired: true})
	if err == nil {
		t.Fatal("expected compliance mode to block an unencrypted backup")
	}
	if err != ErrCompliancePasswordRequired {
		t.Fatalf("expected ErrCompliancePasswordRequired, got: %v", err)
	}

	entries, _ := os.ReadDir(backupDir)
	if len(entries) != 0 {
		t.Fatalf("expected no files written when compliance blocks the backup, found %d", len(entries))
	}
}

func TestRunDailyBackupEncrypted(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	// The test verifies encrypted daily-backup behavior; a 100% threshold keeps
	// unrelated host filesystem usage from changing that result.
	opts := Options{Password: "daily-secret", DiskThreshold: 100}

	if err := RunDailyBackup(configDir, dataDir, backupDir, opts); err != nil {
		t.Fatalf("RunDailyBackup failed: %v", err)
	}

	dailyPath := filepath.Join(backupDir, "caslink-daily.tar.gz.enc")
	if _, err := os.Stat(dailyPath); !os.IsNotExist(err) {
		t.Fatalf("first run should skip the incremental, stat error=%v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "server.db"), []byte("updated-sqlite-data"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := RunDailyBackup(configDir, dataDir, backupDir, opts); err != nil {
		t.Fatalf("second RunDailyBackup failed: %v", err)
	}
	if err := Verify(dailyPath, opts.Password); err != nil {
		t.Fatalf("Verify daily incremental failed: %v", err)
	}
}

func TestIncrementalRestoreReplacesBothTargetsFromStagedSnapshot(t *testing.T) {
	configDir, dataDir, backupDir := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("version: one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "state.db"), []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := Options{DiskThreshold: 100}
	if err := RunDailyBackup(configDir, dataDir, backupDir, opts); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("version: two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "state.db"), []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RunDailyBackup(configDir, dataDir, backupDir, opts); err != nil {
		t.Fatal(err)
	}

	restoreConfig, restoreData := filepath.Join(t.TempDir(), "config"), filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(restoreConfig, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(restoreData, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restoreConfig, "stale.txt"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	incremental := filepath.Join(backupDir, "caslink-daily.tar.gz")
	if err := RunRestore(incremental, restoreConfig, restoreData, ""); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		filepath.Join(restoreConfig, "server.yml"): "version: two\n",
		filepath.Join(restoreData, "state.db"):     "two",
	} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("restored %s = %q, err=%v; want %q", path, got, err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(restoreConfig, "stale.txt")); !os.IsNotExist(err) {
		t.Fatalf("restore retained stale target content: err=%v", err)
	}
}

func TestRunDailyBackupNoChangesCreatesValidIncremental(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	for range 2 {
		if err := RunDailyBackup(configDir, dataDir, backupDir, Options{DiskThreshold: 100}); err != nil {
			t.Fatalf("RunDailyBackup: %v", err)
		}
	}
	dailyPath := filepath.Join(backupDir, "caslink-daily.tar.gz")
	manifest, err := readManifest(dailyPath)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Type != "incremental" || len(manifest.Files) != 0 || len(manifest.Deleted) != 0 {
		t.Fatalf("no-change incremental manifest = %+v", manifest)
	}
	if err := Verify(dailyPath, ""); err != nil {
		t.Fatalf("verify no-change incremental: %v", err)
	}
}

func TestRestoreChecksCombinedIncrementalExpansionBeforeWriting(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	if err := RunDailyBackup(configDir, dataDir, backupDir, Options{DiskThreshold: 100}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "server.db"), []byte("updated database snapshot"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := RunDailyBackup(configDir, dataDir, backupDir, Options{DiskThreshold: 100}); err != nil {
		t.Fatal(err)
	}
	incrementalPath := filepath.Join(backupDir, "caslink-daily.tar.gz")
	manifest, err := readManifest(incrementalPath)
	if err != nil {
		t.Fatal(err)
	}
	basePath := filepath.Join(backupDir, manifest.BaseBackup)
	baseRaw, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	incrementalRaw, err := os.ReadFile(incrementalPath)
	if err != nil {
		t.Fatal(err)
	}
	baseStats, err := inspectRestoreArchive(baseRaw, RestoreLimits{MaxExpandedSize: 1 << 20, MaxFiles: 100, MaxPathLength: 4096})
	if err != nil {
		t.Fatal(err)
	}
	incrementalStats, err := inspectRestoreArchive(incrementalRaw, RestoreLimits{MaxExpandedSize: 1 << 20, MaxFiles: 100, MaxPathLength: 4096})
	if err != nil {
		t.Fatal(err)
	}
	maxSingleExpansion := max(baseStats.expanded, incrementalStats.expanded)
	restoreConfig := filepath.Join(t.TempDir(), "restore-config")
	restoreData := filepath.Join(t.TempDir(), "restore-data")
	err = RunRestoreWithLimits(incrementalPath, restoreConfig, restoreData, "", RestoreLimits{
		MaxArchiveSize:  max(int64(len(baseRaw)), int64(len(incrementalRaw))),
		MaxExpandedSize: maxSingleExpansion,
		MaxFiles:        100,
		MaxPathLength:   4096,
	})
	if err == nil || !strings.Contains(err.Error(), "combined expanded size exceeded") {
		t.Fatalf("expected combined expanded-size rejection, got %v", err)
	}
	for _, path := range []string{restoreConfig, restoreData} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("restore modified %s before rejecting limits: err=%v", path, err)
		}
	}
	maxSingleFileCount := max(baseStats.files, incrementalStats.files)
	restoreConfig = filepath.Join(t.TempDir(), "restore-config")
	restoreData = filepath.Join(t.TempDir(), "restore-data")
	err = RunRestoreWithLimits(incrementalPath, restoreConfig, restoreData, "", RestoreLimits{
		MaxArchiveSize:  max(int64(len(baseRaw)), int64(len(incrementalRaw))),
		MaxExpandedSize: baseStats.expanded + incrementalStats.expanded,
		MaxFiles:        maxSingleFileCount,
		MaxPathLength:   4096,
	})
	if err == nil || !strings.Contains(err.Error(), "combined file count exceeded") {
		t.Fatalf("expected combined file-count rejection, got %v", err)
	}
	for _, path := range []string{restoreConfig, restoreData} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("restore modified %s before rejecting file-count limit: err=%v", path, err)
		}
	}
}

func TestRunHourlyBackupReplacesOneCumulativeIncremental(t *testing.T) {
	configDir, dataDir, backupDir := t.TempDir(), t.TempDir(), t.TempDir()
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("version: one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RunBackup(configDir, dataDir, backupDir, "", Options{DiskThreshold: 100}); err != nil {
		t.Fatal(err)
	}
	opts := Options{DiskThreshold: 100}
	if err := RunHourlyBackup(configDir, dataDir, backupDir, opts); err != nil {
		t.Fatal(err)
	}
	hourlyPath := filepath.Join(backupDir, "caslink-hourly.tar.gz")
	first, err := os.ReadFile(hourlyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, []byte("version: two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RunHourlyBackup(configDir, dataDir, backupDir, opts); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(hourlyPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("second hourly run did not replace the cumulative incremental")
	}
	if err := Verify(hourlyPath, ""); err != nil {
		t.Fatalf("replacement hourly incremental is invalid: %v", err)
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".caslink-incremental-") {
			count++
		}
	}
	if count != 0 {
		t.Fatalf("temporary incremental artifacts remain: %d", count)
	}
}

// TestVerifyMissingFile covers the "file exists" check: a path that was
// never written must fail with a not-found error, not panic or pass.
func TestVerifyMissingFile(t *testing.T) {
	dir := t.TempDir()
	if err := Verify(filepath.Join(dir, "nope.tar.gz"), ""); err == nil {
		t.Fatal("expected Verify to fail for a missing file")
	}
}

// TestVerifyEmptyFile covers the "size > 0" check.
func TestVerifyEmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.tar.gz")
	if err := os.WriteFile(path, nil, 0o640); err != nil {
		t.Fatalf("write empty file: %v", err)
	}
	if err := Verify(path, ""); err == nil {
		t.Fatal("expected Verify to fail for a zero-size archive")
	}
}

func TestVerifyManifestMissing(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "no-manifest.tar.gz")
	writeRawArchive(t, archive, map[string][]byte{"config/server.yml": []byte("server: {}\n")})
	if err := Verify(archive, ""); err == nil {
		t.Fatal("expected Verify to fail when manifest.json is absent")
	}
}

// TestVerifyChecksumMismatch covers the checksum check: corrupting the
// archive bytes without updating the manifest must be detected and must
// fail closed before any content-extraction attempt.
func TestVerifyChecksumMismatch(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	dst := filepath.Join(backupDir, "checksum_test.tar.gz")
	if err := RunBackup(configDir, dataDir, backupDir, dst, Options{}); err != nil {
		t.Fatalf("RunBackup failed: %v", err)
	}

	raw, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}
	// Flip a byte so the gzip/tar stream no longer matches the archive format.
	raw[len(raw)-1] ^= 0xFF
	if err := os.WriteFile(dst, raw, 0o640); err != nil {
		t.Fatalf("rewrite archive: %v", err)
	}

	err = Verify(dst, "")
	if err == nil {
		t.Fatal("expected Verify to fail on checksum mismatch")
	}
	t.Logf("corrupted archive rejected: %v", err)
}

func TestVerifyRejectsManifestChecksumMismatch(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	dst := filepath.Join(backupDir, "checksum_test.tar.gz")
	if err := RunBackup(configDir, dataDir, backupDir, dst, Options{}); err != nil {
		t.Fatalf("RunBackup failed: %v", err)
	}
	m, err := readManifest(dst)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	m.SHA256 = strings.Repeat("0", 64)
	rewriteArchiveManifest(t, dst, m)

	err = Verify(dst, "")
	if err == nil || !strings.Contains(err.Error(), "manifest checksum mismatch") {
		t.Fatalf("expected manifest checksum mismatch, got: %v", err)
	}
}

// TestVerifyEncryptedRequiresPassword covers the decrypt-test check when no
// password is supplied at all (distinct from a wrong password).
func TestVerifyEncryptedRequiresPassword(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	opts := Options{Password: "some-password"}
	if err := RunBackup(configDir, dataDir, backupDir, "", opts); err != nil {
		t.Fatalf("RunBackup failed: %v", err)
	}
	entries, _ := os.ReadDir(backupDir)
	var encPath string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".enc") {
			encPath = filepath.Join(backupDir, e.Name())
		}
	}
	if encPath == "" {
		t.Fatal("no encrypted archive found")
	}
	if err := Verify(encPath, ""); err == nil {
		t.Fatal("expected Verify to fail for an encrypted archive with no password")
	}
}

// Application secrets make an archive meaningful even when its directories
// are absent, because app_secrets.json is required in every backup.
func TestRunBackupAlwaysIncludesApplicationSecrets(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "no-such-config")
	dataDir := filepath.Join(root, "no-such-data")
	backupDir := filepath.Join(root, "backups")

	secrets := map[string]AppSecret{
		"installation_secret": {Value: "installation", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		"cookie_signing_key":  {Value: "cookie-key", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		"csrf_token_secret":   {Value: "csrf-key", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
	}
	if err := RunBackup(configDir, dataDir, backupDir, "", Options{AppSecrets: secrets}); err != nil {
		t.Fatalf("RunBackup with required app_secrets.json: %v", err)
	}

	entries, readErr := os.ReadDir(backupDir)
	if readErr != nil {
		t.Fatalf("read backup dir: %v", readErr)
	}
	if len(entries) != 1 {
		t.Fatalf("expected one backup containing app_secrets.json, found %d entries", len(entries))
	}
	secrets, err := ReadAppSecrets(filepath.Join(backupDir, entries[0].Name()), "")
	if err != nil || len(secrets) != 3 {
		t.Fatalf("empty-source app_secrets = %#v, err=%v", secrets, err)
	}
}

// TestRunBackupFailureDoesNotAffectExistingBackups is the regression test for
// AI.md PART 22's "never delete existing valid backups if the new backup
// fails ANY verification check". A prior valid backup must survive untouched
// when a later, unrelated backup attempt fails verification.
func TestRunBackupFailureDoesNotAffectExistingBackups(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)

	goodDst := filepath.Join(backupDir, "good_backup.tar.gz")
	if err := RunBackup(configDir, dataDir, backupDir, goodDst, Options{}); err != nil {
		t.Fatalf("RunBackup (good) failed: %v", err)
	}
	if err := Verify(goodDst, ""); err != nil {
		t.Fatalf("expected the good backup to verify before the failing attempt: %v", err)
	}

	// A second attempt at the same path must fail without truncating the valid
	// archive already there.
	if err := RunBackup(configDir, dataDir, backupDir, goodDst, Options{}); err == nil {
		t.Fatal("expected RunBackup to reject an existing destination")
	}

	if err := Verify(goodDst, ""); err != nil {
		t.Fatalf("expected the earlier good backup to remain valid, got: %v", err)
	}
}

// buildMaliciousTarGz constructs an in-memory tar.gz whose single entry name
// attempts a path-traversal escape, for RunRestore's traversal-rejection test.
func buildMaliciousTarGz(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	content := []byte("pwned")
	hdr := &tar.Header{
		Name: "config/../../../etc/pwned",
		Mode: 0o640,
		Size: int64(len(content)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatalf("write tar header: %v", err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatalf("write tar content: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}
	return buf.Bytes()
}

// TestRunRestorePathTraversalRejected covers RunRestore's traversal guard:
// an archive entry containing ".." must be rejected outright.
func TestRunRestorePathTraversalRejected(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "malicious.tar.gz")
	if err := os.WriteFile(src, buildMaliciousTarGz(t), 0o640); err != nil {
		t.Fatalf("write malicious archive: %v", err)
	}

	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	err := RunRestore(src, configDir, dataDir, "")
	if err == nil {
		t.Fatal("expected RunRestore to reject a path-traversal entry")
	}
	if !strings.Contains(err.Error(), "traversal") {
		t.Fatalf("expected a traversal-specific error, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, "etc", "pwned")); statErr == nil {
		t.Fatal("traversal entry must not have been written outside the target dirs")
	}
}

// TestRunRestoreWrongPasswordFails covers restore-time decryption failure:
// a wrong password must fail cleanly (AEAD auth failure) with no output
// files written, rather than silently extracting garbage.
func TestRunRestoreWrongPasswordFails(t *testing.T) {
	configDir, dataDir, backupDir := setupDirs(t)
	opts := Options{Password: "correct-password"}
	dst := filepath.Join(backupDir, "restore_wrong_pw.tar.gz")
	if err := RunBackup(configDir, dataDir, backupDir, dst, opts); err != nil {
		t.Fatalf("RunBackup failed: %v", err)
	}
	encPath := dst + ".enc"

	restoreConfig := filepath.Join(t.TempDir(), "config")
	restoreData := filepath.Join(t.TempDir(), "data")
	if err := RunRestore(encPath, restoreConfig, restoreData, "wrong-password"); err == nil {
		t.Fatal("expected RunRestore to fail with a wrong password")
	}
	if _, err := os.Stat(restoreConfig); err == nil {
		t.Fatal("expected no files to be written to configDir on decrypt failure")
	}
}
