// Package backup provides tar.gz backup and restore helpers used by both the
// offline maintenance commands (package app) and the scheduled backup task
// (package scheduler). SQLite databases are stored inside dataDir and are
// included automatically; remote database contents need a provider dump, while
// the shared app_secrets rows are included in every archive.
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/paths"
	"gopkg.in/yaml.v3"
)

// ErrCompliancePasswordRequired is returned when compliance mode is enabled
// but no backup encryption password is available, per AI.md PART 22
// "Compliance Mode Enforcement": backups must not run unencrypted.
var ErrCompliancePasswordRequired = errors.New("backup encryption password required: compliance mode is enabled and no backup is allowed unencrypted")

// ErrSkippedDiskFull is returned when a backup is aborted before creation
// because the target filesystem is too full, per AI.md PART 22: free space
// must be at least twice the most recent backup's size, and overall disk
// usage must stay at or below disk_threshold (default 90%).
var ErrSkippedDiskFull = errors.New("backup skipped: insufficient disk space")

// Options controls how a backup is created per AI.md PART 22.
type Options struct {
	// TempDir is the pre-created application cache temporary directory used to
	// stage backup snapshots before the final same-filesystem rename.
	TempDir string
	// Password encrypts the archive with AES-256-GCM using an Argon2id-derived
	// key when non-empty. It is never persisted anywhere.
	Password string
	// ComplianceRequired blocks the backup entirely when Password is empty.
	ComplianceRequired bool
	// CreatedBy is recorded in manifest.json ("administrator", a username, etc.).
	CreatedBy string
	// AppVersion is recorded in manifest.json.
	AppVersion string
	// DiskThreshold is the maximum disk-usage percentage (0-100) allowed before
	// a backup is skipped. Zero (or out of range) falls back to the PART 22
	// default of 90.
	DiskThreshold        int
	RecordDefaultPrimary bool
	IncludeSSL           bool
	IncludeData          bool
	// AppSecrets carries every app_secrets row, including previous-key grace rows.
	AppSecrets map[string]AppSecret
	backupType string
	baseBackup string
	baseSHA256 string
	deleted    []string
}

// AppSecret is the backup representation of one persisted app_secrets row.
type AppSecret struct {
	Value     string `json:"value"`
	Version   int    `json:"version"`
	UpdatedAt string `json:"updated_at"`
}

func (o Options) validate() error {
	if o.ComplianceRequired && o.Password == "" {
		return ErrCompliancePasswordRequired
	}
	return nil
}

func (o Options) diskThreshold() int {
	if o.DiskThreshold <= 0 || o.DiskThreshold > 100 {
		return 90
	}
	return o.DiskThreshold
}

// precheckDiskSpace aborts a backup before any bytes are written when the
// target filesystem cannot safely hold a new backup (AI.md PART 22): overall
// disk usage must stay at or below the threshold, and free space must be at
// least twice the most recent backup's size. It fails open — an inability to
// stat the filesystem never blocks the backup.
func precheckDiskSpace(backupDir string, threshold int) error {
	if backupDir == "" {
		return nil
	}
	total, free, err := diskCapacity(backupDir)
	if err != nil || total == 0 {
		return nil
	}
	usedPct := float64(total-free) / float64(total) * 100
	if usedPct > float64(threshold) {
		return fmt.Errorf("%w: disk %.1f%% used exceeds %d%% threshold", ErrSkippedDiskFull, usedPct, threshold)
	}
	recent := mostRecentBackupSize(backupDir)
	if recent > 0 && free < 2*recent {
		return fmt.Errorf("%w: free %d bytes < 2x most recent backup (%d bytes)", ErrSkippedDiskFull, free, recent)
	}
	return nil
}

func newestFull(dir, password string) (string, Manifest, error) {
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return "", Manifest{}, err
	}
	var paths []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "caslink_backup_") || (!strings.HasSuffix(e.Name(), ".tar.gz") && !strings.HasSuffix(e.Name(), ".tar.gz.enc")) {
			continue
		}
		paths = append(paths, filepath.Join(dir, e.Name()))
	}
	sort.Slice(paths, func(i, j int) bool {
		a, _ := os.Stat(paths[i])
		b, _ := os.Stat(paths[j])
		if a == nil {
			return false
		}
		if b == nil {
			return true
		}
		return a.ModTime().After(b.ModTime())
	})
	for _, p := range paths {
		m, err := archiveManifest(p, password)
		if err == nil && m.Type == "full" {
			return p, m, nil
		}
	}
	return "", Manifest{}, nil
}

// mostRecentBackupSize returns the byte size of the newest backup archive in
// backupDir, or 0 when none exist or the directory cannot be read.
func mostRecentBackupSize(backupDir string) uint64 {
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return 0
	}
	var newest time.Time
	var size uint64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if !strings.HasSuffix(n, ".tar.gz") && !strings.HasSuffix(n, ".tar.gz.enc") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().After(newest) {
			newest = info.ModTime()
			size = uint64(info.Size())
		}
	}
	return size
}

// RunBackup packs configDir + dataDir into a dated full backup per AI.md PART 22.
//
// When explicitDst is non-empty it is used verbatim (absolute or CWD-relative);
// a ".enc" suffix is appended automatically when opts.Password is set. Otherwise
// the file is named caslink_backup_YYYY-MM-DD.tar.gz[.enc] under backupDir.
func RunBackup(configDir, dataDir, backupDir, explicitDst string, opts Options) error {
	_, err := RunBackupWithTarget(configDir, dataDir, backupDir, explicitDst, opts)
	return err
}

func RunBackupWithTarget(configDir, dataDir, backupDir, explicitDst string, opts Options) (string, error) {
	if err := opts.validate(); err != nil {
		return "", err
	}
	primaryDir := backupDir
	if backupDir != "" {
		resolvedBackupDir, _, err := selectBackupDirectory(primaryDir, dataDir)
		if err != nil {
			return "", err
		}
		if explicitDst != "" {
			explicitParent, parentErr := filepath.Abs(filepath.Dir(explicitDst))
			primaryAbsolute, primaryErr := filepath.Abs(primaryDir)
			if parentErr == nil && primaryErr == nil && filepath.Clean(explicitParent) == filepath.Clean(primaryAbsolute) {
				explicitDst = filepath.Join(resolvedBackupDir, filepath.Base(explicitDst))
			}
		}
		backupDir = resolvedBackupDir
	}
	checkDir := backupDir
	if checkDir == "" && explicitDst != "" {
		checkDir = filepath.Dir(explicitDst)
	}
	if err := precheckDiskSpace(checkDir, opts.diskThreshold()); err != nil {
		return "", err
	}
	dst, err := createArchive(configDir, dataDir, backupDir, explicitDst, opts)
	if err != nil {
		return "", err
	}
	if err := Verify(dst, opts.Password); err != nil {
		_ = os.Remove(dst)
		return "", fmt.Errorf("backup verification failed — deleted corrupt file %s: %w", dst, err)
	}
	if backupDir != "" && filepath.Clean(filepath.Dir(dst)) == filepath.Clean(backupDir) {
		if err := markBackupDirectoryUsed(dataDir, primaryDir, backupDir, opts.RecordDefaultPrimary); err != nil {
			return "", fmt.Errorf("record backup directory: %w", err)
		}
	}
	fmt.Printf("Backup written and verified: %s\n", dst)
	return dst, nil
}

// RunDailyBackup creates the dated full backup AND the fixed-name daily
// incremental file (caslink-daily.tar.gz[.enc]) per AI.md PART 22.
// Both files are verified after creation; a verification failure deletes
// only the failed file and does not touch the other.
func RunDailyBackup(configDir, dataDir, backupDir string, opts Options) error {
	if err := opts.validate(); err != nil {
		return err
	}
	primaryDir := backupDir
	backupDir, _, err := selectBackupDirectory(primaryDir, dataDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(backupDir, 0o750); err != nil {
		return fmt.Errorf("create backup dir: %w", err)
	}
	if err := precheckDiskSpace(backupDir, opts.diskThreshold()); err != nil {
		return err
	}

	basePath, baseManifest, err := newestFull(backupDir, opts.Password)
	if err != nil {
		return fmt.Errorf("inspect incremental base: %w", err)
	}
	dailyPath := filepath.Join(backupDir, "caslink-daily.tar.gz")
	if opts.Password != "" {
		dailyPath += ".enc"
	}
	if basePath != "" && baseManifest.Encrypted == (opts.Password != "") {
		iopts := opts
		iopts.backupType = "incremental"
		iopts.baseBackup = filepath.Base(basePath)
		iopts.baseSHA256 = baseManifest.SHA256
		inc, err := createArchive(configDir, dataDir, backupDir, dailyPath, iopts)
		if err != nil {
			return fmt.Errorf("create daily incremental: %w", err)
		}
		if err := Verify(inc, opts.Password); err != nil {
			_ = os.Remove(inc)
			return fmt.Errorf("daily incremental verification failed: %w", err)
		}
	} else if basePath != "" {
		// A password change makes a cross-password pair unrestorable; retire only
		// the incremental slot before establishing a new full under the new key.
		_ = os.Remove(dailyPath)
	}
	fullPath, err := createArchive(configDir, dataDir, backupDir, "", opts)
	if err != nil {
		return fmt.Errorf("create full backup: %w", err)
	}
	if err := Verify(fullPath, opts.Password); err != nil {
		_ = os.Remove(fullPath)
		return fmt.Errorf("full backup verification failed: %w", err)
	}
	if err := markBackupDirectoryUsed(dataDir, primaryDir, backupDir, opts.RecordDefaultPrimary); err != nil {
		return fmt.Errorf("record backup directory: %w", err)
	}

	fmt.Printf("Backup complete: %s (full) + %s (daily)\n", fullPath, dailyPath)
	return nil
}

// RunHourlyBackup writes the single cumulative hourly incremental against the
// newest full. It skips cleanly until a full exists or when passwords differ.
func RunHourlyBackup(configDir, dataDir, backupDir string, opts Options) error {
	if err := opts.validate(); err != nil {
		return err
	}
	primaryDir := backupDir
	backupDir, _, err := selectBackupDirectory(primaryDir, dataDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(backupDir, 0o750); err != nil {
		return fmt.Errorf("create backup dir: %w", err)
	}
	if err := precheckDiskSpace(backupDir, opts.diskThreshold()); err != nil {
		return err
	}
	basePath, baseManifest, err := newestFull(backupDir, opts.Password)
	if err != nil {
		return fmt.Errorf("inspect hourly incremental base: %w", err)
	}
	if basePath == "" || baseManifest.Encrypted != (opts.Password != "") {
		return nil
	}
	iopts := opts
	iopts.backupType = "incremental"
	iopts.baseBackup = filepath.Base(basePath)
	iopts.baseSHA256 = baseManifest.SHA256
	dst := filepath.Join(backupDir, "caslink-hourly.tar.gz")
	if opts.Password != "" {
		dst += ".enc"
	}
	archive, err := createArchive(configDir, dataDir, backupDir, dst, iopts)
	if err != nil {
		return fmt.Errorf("create hourly incremental: %w", err)
	}
	if err := Verify(archive, opts.Password); err != nil {
		_ = os.Remove(archive)
		return fmt.Errorf("hourly incremental verification failed: %w", err)
	}
	if err := markBackupDirectoryUsed(dataDir, primaryDir, backupDir, opts.RecordDefaultPrimary); err != nil {
		return fmt.Errorf("record backup directory: %w", err)
	}
	return nil
}

// Verify checks that dst is a non-empty, readable backup, per AI.md PART 22's
// verification checklist: file exists, size > 0, checksum matches manifest,
// decrypt test (if encrypted), manifest readable, content extraction test.
// Password is required to decrypt a ".enc" file; ignored otherwise.
func Verify(dst, password string) error {
	return VerifyWithLimits(dst, password, RestoreLimits{})
}

// VerifyWithLimits verifies an archive while enforcing its configured on-disk
// size ceiling before reading the archive into memory.
func VerifyWithLimits(dst, password string, limits RestoreLimits) error {
	limits = limits.normalized()
	info, err := os.Stat(dst)
	if err != nil {
		return fmt.Errorf("file not found: %w", err)
	}
	if info.Size() > limits.MaxArchiveSize {
		return fmt.Errorf("ERR_RESTORE_LIMIT: archive size exceeded")
	}
	if info.Size() == 0 {
		return fmt.Errorf("file is empty")
	}

	raw, err := os.ReadFile(dst)
	if err != nil {
		return fmt.Errorf("cannot read: %w", err)
	}

	plain := raw
	if strings.HasSuffix(dst, ".enc") {
		if password == "" {
			return fmt.Errorf("decrypt test failed: file is encrypted but no password supplied")
		}
		plain, err = decryptArchive(raw, password)
		if err != nil {
			return fmt.Errorf("decrypt test failed: %w", err)
		}
	}

	entries, err := countTarEntries(plain)
	if err != nil {
		return err
	}
	if entries < 1 {
		return fmt.Errorf("archive contains no entries")
	}
	gz, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	m, err := readManifestFromTar(tr)
	if err != nil {
		return fmt.Errorf("manifest not readable: %w", err)
	}
	if m.SHA256 == "" {
		return fmt.Errorf("manifest sha256 is empty")
	}
	if err := validateManifest(m, limits.MaxPathLength); err != nil {
		return err
	}
	if got := manifestChecksum(m.Files); got != m.SHA256 {
		return fmt.Errorf("manifest checksum mismatch")
	}
	if len(m.Files) == 0 && m.Type != "incremental" {
		return fmt.Errorf("archive contains no content entries")
	}
	if err := verifyManifestContents(tr, m); err != nil {
		return fmt.Errorf("archive content verification failed: %w", err)
	}
	if m.Type == "incremental" {
		if m.BaseBackup == "" || filepath.Base(m.BaseBackup) != m.BaseBackup || strings.ContainsAny(m.BaseBackup, `/\\`) {
			return fmt.Errorf("ERR_BASE_CORRUPT: invalid base filename")
		}
		basePath := filepath.Join(filepath.Dir(dst), filepath.Base(m.BaseBackup))
		base, baseErr := archiveManifest(basePath, password)
		if os.IsNotExist(baseErr) {
			return fmt.Errorf("ERR_BASE_MISSING: %s", m.BaseBackup)
		}
		if baseErr != nil || base.Type != "full" || base.SHA256 != m.BaseSHA256 {
			return fmt.Errorf("ERR_BASE_CORRUPT: %s", m.BaseBackup)
		}
		if err := VerifyWithLimits(basePath, password, limits); err != nil {
			return fmt.Errorf("ERR_BASE_CORRUPT: %s: %w", m.BaseBackup, err)
		}
	}

	return nil
}

func manifestChecksum(files []FileEntry) string {
	ordered := append([]FileEntry(nil), files...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Path < ordered[j].Path })
	h := sha256.New()
	for _, f := range ordered {
		_, _ = fmt.Fprintf(h, "%s  %s\n", f.SHA256, f.Path)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func validateManifest(manifest Manifest, maxPathLength int) error {
	if manifest.Type != "full" && manifest.Type != "incremental" {
		return fmt.Errorf("invalid backup type %q", manifest.Type)
	}
	for _, file := range manifest.Files {
		if err := safeArchivePath(file.Path, maxPathLength); err != nil {
			return err
		}
		if file.Path != "app_secrets.json" && !strings.HasPrefix(file.Path, "config/") && !strings.HasPrefix(file.Path, "data/") && !validExternalTLSArchivePath(file.Path) {
			return fmt.Errorf("invalid manifest file path %q", file.Path)
		}
		if file.Size < 0 || len(file.SHA256) != sha256.Size*2 {
			return fmt.Errorf("invalid manifest file metadata for %q", file.Path)
		}
		if _, err := hex.DecodeString(file.SHA256); err != nil {
			return fmt.Errorf("invalid manifest sha256 for %q", file.Path)
		}
	}
	if manifest.Type == "full" {
		if manifest.BaseBackup != "" || manifest.BaseSHA256 != "" || len(manifest.Deleted) != 0 {
			return fmt.Errorf("full backup has incremental metadata")
		}
		return nil
	}
	if manifest.BaseBackup == "" || filepath.Base(manifest.BaseBackup) != manifest.BaseBackup || strings.ContainsAny(manifest.BaseBackup, `/\\`) {
		return fmt.Errorf("ERR_BASE_CORRUPT: invalid base filename")
	}
	if len(manifest.BaseSHA256) != sha256.Size*2 {
		return fmt.Errorf("ERR_BASE_CORRUPT: invalid base sha256")
	}
	if _, err := hex.DecodeString(manifest.BaseSHA256); err != nil {
		return fmt.Errorf("ERR_BASE_CORRUPT: invalid base sha256")
	}
	seen := make(map[string]bool, len(manifest.Deleted))
	for _, path := range manifest.Deleted {
		if err := safeArchivePath(path, maxPathLength); err != nil {
			return err
		}
		if !strings.HasPrefix(path, "config/") && !strings.HasPrefix(path, "data/") && !validExternalTLSArchivePath(path) {
			return fmt.Errorf("invalid deleted path %q", path)
		}
		if seen[path] {
			return fmt.Errorf("duplicate deleted path %q", path)
		}
		seen[path] = true
	}
	return nil
}

func validExternalTLSArchivePath(path string) bool {
	return path == "ssl-external/cert.pem" || path == "ssl-external/key.pem"
}

func verifyManifestContents(tr *tar.Reader, manifest Manifest) error {
	want := make(map[string]FileEntry, len(manifest.Files))
	for _, file := range manifest.Files {
		if file.Path == "manifest.json" || file.Path == "" {
			return fmt.Errorf("invalid manifest file path %q", file.Path)
		}
		if _, exists := want[file.Path]; exists {
			return fmt.Errorf("duplicate manifest file path %q", file.Path)
		}
		want[file.Path] = file
	}
	seen := make(map[string]bool, len(want))
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read archive entry: %w", err)
		}
		if err := safeArchivePath(header.Name, 4096); err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg {
			return fmt.Errorf("unsupported archive entry %q", header.Name)
		}
		file, ok := want[header.Name]
		if !ok || seen[header.Name] {
			return fmt.Errorf("unexpected archive entry %q", header.Name)
		}
		if header.Size != file.Size {
			return fmt.Errorf("size mismatch for %q", header.Name)
		}
		digest := sha256.New()
		if _, err := io.Copy(digest, tr); err != nil {
			return fmt.Errorf("read archive entry %q: %w", header.Name, err)
		}
		if hex.EncodeToString(digest.Sum(nil)) != file.SHA256 {
			return fmt.Errorf("sha256 mismatch for %q", header.Name)
		}
		seen[header.Name] = true
	}
	if len(seen) != len(want) {
		return fmt.Errorf("archive has %d of %d manifest files", len(seen), len(want))
	}
	return nil
}

// countTarEntries decompresses and walks every entry of a tar.gz byte slice,
// discarding file contents, to confirm the archive is fully readable.
func countTarEntries(gzData []byte) (int, error) {
	gz, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		return 0, fmt.Errorf("gzip reader: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)

	var entries int
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return entries, fmt.Errorf("corrupt tar entry after %d files: %w", entries, err)
		}
		if hdr.Typeflag == tar.TypeReg {
			if _, err := io.Copy(io.Discard, tr); err != nil {
				return entries, fmt.Errorf("read entry %q: %w", hdr.Name, err)
			}
		}
		entries++
	}
	if _, err := io.Copy(io.Discard, gz); err != nil {
		return entries, fmt.Errorf("verify gzip checksum: %w", err)
	}
	return entries, nil
}

// RunRestore extracts src into configDir/dataDir, mirroring the directory map
// written by RunBackup. Path traversal attempts inside the archive are
// rejected. password decrypts a ".tar.gz.enc" source; ignored otherwise.
func RunRestore(src, configDir, dataDir, password string) error {
	return RunRestoreWithLimits(src, configDir, dataDir, password, RestoreLimits{})
}

// RestoreLimits bounds archive parsing before restore touches target paths.
type RestoreLimits struct {
	MaxArchiveSize, MaxExpandedSize int64
	MaxFiles, MaxPathLength         int
}

// RestoreLimitsFromValues converts the four server.restore settings to
// validated limits. Invalid values use the AI.md PART 22 defaults.
func RestoreLimitsFromValues(maxArchiveSize, maxExpandedSize string, maxFiles, maxPathLength int) RestoreLimits {
	limits := RestoreLimits{MaxArchiveSize: 20 << 30, MaxExpandedSize: 50 << 30, MaxFiles: 1000000, MaxPathLength: 4096}
	if size, err := parseRestoreSize(maxArchiveSize); err == nil {
		limits.MaxArchiveSize = size
	}
	if size, err := parseRestoreSize(maxExpandedSize); err == nil {
		limits.MaxExpandedSize = size
	}
	if maxFiles > 0 {
		limits.MaxFiles = maxFiles
	}
	if maxPathLength > 0 {
		limits.MaxPathLength = maxPathLength
	}
	return limits
}

func parseRestoreSize(value string) (int64, error) {
	value = strings.TrimSpace(strings.ToUpper(value))
	if value == "" {
		return 0, fmt.Errorf("size is empty")
	}
	multiplier := int64(1)
	for suffix, unit := range map[string]int64{"KB": 1 << 10, "MB": 1 << 20, "GB": 1 << 30, "TB": 1 << 40} {
		if strings.HasSuffix(value, suffix) {
			multiplier = unit
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix))
			break
		}
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 || n > int64(^uint64(0)>>1)/multiplier {
		return 0, fmt.Errorf("invalid positive size")
	}
	return n * multiplier, nil
}

func (l RestoreLimits) normalized() RestoreLimits {
	if l.MaxArchiveSize <= 0 {
		l.MaxArchiveSize = 20 << 30
	}
	if l.MaxExpandedSize <= 0 {
		l.MaxExpandedSize = 50 << 30
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = 1000000
	}
	if l.MaxPathLength <= 0 {
		l.MaxPathLength = 4096
	}
	return l
}

// RunRestoreWithLimits validates the complete archive and its expansion before extracting.
func RunRestoreWithLimits(src, configDir, dataDir, password string, limits RestoreLimits) error {
	limits = limits.normalized()
	info, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("open %q: %w", src, err)
	}
	if info.Size() > limits.MaxArchiveSize {
		return fmt.Errorf("ERR_RESTORE_LIMIT: archive size exceeded")
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("open %q: %w", src, err)
	}

	if strings.HasSuffix(src, ".enc") {
		if password == "" {
			return fmt.Errorf("%q is encrypted: a password is required to restore", src)
		}
		raw, err = decryptArchive(raw, password)
		if err != nil {
			return fmt.Errorf("decrypt %q: %w", src, err)
		}
	}
	if err := preflightRestore(raw, limits); err != nil {
		return err
	}
	if err := VerifyWithLimits(src, password, limits); err != nil {
		return fmt.Errorf("archive verification failed: %w", err)
	}
	archiveStats, err := inspectRestoreArchive(raw, limits)
	if err != nil {
		return err
	}
	var archiveM Manifest
	{
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return err
		}
		archiveM, err = readManifestFromTar(tar.NewReader(gz))
		_ = gz.Close()
		if err != nil {
			return err
		}
	}
	var basePath string
	if archiveM.Type == "incremental" {
		if archiveM.BaseBackup == "" || filepath.Base(archiveM.BaseBackup) != archiveM.BaseBackup || strings.ContainsAny(archiveM.BaseBackup, `/\\`) {
			return fmt.Errorf("ERR_BASE_CORRUPT: invalid base filename")
		}
		basePath = filepath.Join(filepath.Dir(src), filepath.Base(archiveM.BaseBackup))
		baseM, err := archiveManifest(basePath, password)
		if os.IsNotExist(err) {
			return fmt.Errorf("ERR_BASE_MISSING: %s", archiveM.BaseBackup)
		}
		if err != nil || baseM.Type != "full" || baseM.SHA256 != archiveM.BaseSHA256 {
			return fmt.Errorf("ERR_BASE_CORRUPT: %s", archiveM.BaseBackup)
		}
		baseInfo, err := os.Stat(basePath)
		if err != nil {
			return fmt.Errorf("ERR_BASE_MISSING: %s", archiveM.BaseBackup)
		}
		if baseInfo.Size() > limits.MaxArchiveSize {
			return fmt.Errorf("ERR_RESTORE_LIMIT: base archive size exceeded")
		}
		baseRaw, err := os.ReadFile(basePath)
		if err != nil {
			return fmt.Errorf("ERR_BASE_MISSING: %s", archiveM.BaseBackup)
		}
		if strings.HasSuffix(basePath, ".enc") {
			baseRaw, err = decryptArchive(baseRaw, password)
			if err != nil {
				return fmt.Errorf("ERR_BASE_CORRUPT: %s", archiveM.BaseBackup)
			}
		}
		baseStats, err := inspectRestoreArchive(baseRaw, limits)
		if err != nil {
			return fmt.Errorf("ERR_BASE_CORRUPT: %w", err)
		}
		if baseStats.expanded+archiveStats.expanded > limits.MaxExpandedSize {
			return fmt.Errorf("ERR_RESTORE_LIMIT: combined expanded size exceeded")
		}
		if baseStats.files+archiveStats.files > limits.MaxFiles {
			return fmt.Errorf("ERR_RESTORE_LIMIT: combined file count exceeded")
		}
	}
	originalConfigDir, originalDataDir := configDir, dataDir
	transaction, err := newRestoreTransaction(configDir, dataDir)
	if err != nil {
		return err
	}
	defer transaction.cleanup()
	configDir, dataDir = transaction.configStage, transaction.dataStage
	if archiveM.Type == "incremental" {
		// Validate the complete pair before either layer is applied.
		if err := VerifyWithLimits(basePath, password, limits); err != nil {
			return fmt.Errorf("ERR_BASE_CORRUPT: %w", err)
		}
		if err := RunRestore(basePath, configDir, dataDir, password); err != nil {
			return err
		}
	}

	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)

	prefixDirs := map[string]string{
		"config": configDir,
		"data":   dataDir,
	}
	externalTLS := map[string]bool{}

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar: %w", err)
		}
		// Reject path traversal.
		if err := safeArchivePath(hdr.Name, limits.MaxPathLength); err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg && (hdr.Name == "ssl-external/cert.pem" || hdr.Name == "ssl-external/key.pem") {
			name := filepath.Base(hdr.Name)
			dst := filepath.Join(configDir, "ssl", name)
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return fmt.Errorf("mkdir external TLS path: %w", err)
			}
			if err := writeRestoredFile(dst, tr, hdr.Size, 0o600); err != nil {
				return err
			}
			externalTLS[name] = true
			continue
		}
		parts := strings.SplitN(hdr.Name, "/", 2)
		if len(parts) < 2 {
			continue
		}
		base, ok := prefixDirs[parts[0]]
		if !ok || base == "" {
			continue
		}
		dst := filepath.Join(base, filepath.FromSlash(parts[1]))
		// Ensure dst remains inside base (belt + braces on top of the .. check).
		absBase, _ := filepath.Abs(base)
		absDst, _ := filepath.Abs(dst)
		if !strings.HasPrefix(absDst, absBase+string(os.PathSeparator)) && absDst != absBase {
			return fmt.Errorf("refusing entry that escapes target: %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, os.FileMode(hdr.Mode)&0o7777); err != nil {
				return fmt.Errorf("mkdir %q: %w", dst, err)
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
				return fmt.Errorf("mkdir parent %q: %w", dst, err)
			}
			mode := os.FileMode(hdr.Mode) & 0o7777
			if strings.HasPrefix(hdr.Name, "config/ssl/") {
				mode = 0o600
			}
			if err := writeRestoredFile(dst, tr, hdr.Size, mode); err != nil {
				return err
			}
		default:
			return fmt.Errorf("refusing unsupported archive entry %q", hdr.Name)
		}
	}
	if err := rewriteRestoredExternalTLS(configDir, originalConfigDir, externalTLS); err != nil {
		return fmt.Errorf("rewrite restored external TLS paths: %w", err)
	}
	if archiveM.Type == "incremental" {
		for _, p := range archiveM.Deleted {
			if err := safeArchivePath(p, limits.MaxPathLength); err != nil {
				return err
			}
			if validExternalTLSArchivePath(p) {
				if err := os.Remove(filepath.Join(configDir, "ssl", filepath.Base(p))); err != nil && !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("delete restored external TLS file %q: %w", p, err)
				}
				continue
			}
			parts := strings.SplitN(p, "/", 2)
			if len(parts) != 2 {
				return fmt.Errorf("invalid deleted path %q", p)
			}
			base := prefixDirs[parts[0]]
			if base == "" {
				return fmt.Errorf("invalid deleted path %q", p)
			}
			target := filepath.Join(base, filepath.FromSlash(parts[1]))
			if err := os.RemoveAll(target); err != nil {
				return fmt.Errorf("delete restored path %q: %w", p, err)
			}
		}
	}
	if err := transaction.prepareNestedAppLinks(); err != nil {
		return fmt.Errorf("prepare restored app-path symlinks: %w", err)
	}

	if err := transaction.commit(); err != nil {
		return fmt.Errorf("commit restored data: %w", err)
	}
	fmt.Printf("Restore complete: %s → %s, %s\n", src, originalConfigDir, originalDataDir)
	return nil
}

type restoreRoot struct {
	target    string
	stage     string
	backup    string
	hadTarget bool
	movedOld  bool
	installed bool
}

type restoreTransaction struct {
	roots       []*restoreRoot
	links       []*restoreLinkTarget
	createdDirs []string
	preparing   map[string]bool
	configStage string
	dataStage   string
	committed   bool
}

func newRestoreTransaction(configDir, dataDir string) (*restoreTransaction, error) {
	tx := &restoreTransaction{}
	for _, target := range []string{configDir, dataDir} {
		if target == "" {
			continue
		}
		isConfig := target == configDir
		resolved, err := paths.ResolveDirectory(target)
		if err != nil {
			tx.cleanup()
			return nil, fmt.Errorf("resolve restore target %q: %w", target, err)
		}
		abs, err := filepath.Abs(resolved)
		if err != nil {
			tx.cleanup()
			return nil, err
		}
		for _, prior := range tx.roots {
			if prior.target == abs {
				tx.cleanup()
				return nil, fmt.Errorf("config and data restore paths must be distinct")
			}
		}
		parent := filepath.Dir(abs)
		if err := os.MkdirAll(parent, 0o750); err != nil {
			tx.cleanup()
			return nil, fmt.Errorf("create restore parent %q: %w", parent, err)
		}
		if info, err := os.Lstat(abs); err == nil && (!info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
			tx.cleanup()
			return nil, fmt.Errorf("restore target %q is not a directory", abs)
		} else if err != nil && !os.IsNotExist(err) {
			tx.cleanup()
			return nil, fmt.Errorf("inspect restore target %q: %w", abs, err)
		}
		stage, err := os.MkdirTemp(parent, ".caslink-restore-stage-*")
		if err != nil {
			tx.cleanup()
			return nil, fmt.Errorf("create restore staging directory: %w", err)
		}
		root := &restoreRoot{target: abs, stage: stage}
		tx.roots = append(tx.roots, root)
		if isConfig {
			tx.configStage = stage
		} else {
			tx.dataStage = stage
		}
	}
	return tx, nil
}

func (tx *restoreTransaction) commit() error {
	if err := tx.commitLinkedTargets(); err != nil {
		tx.rollback()
		return err
	}
	for _, root := range tx.roots {
		if _, err := os.Lstat(root.target); err == nil {
			backup, err := os.MkdirTemp(filepath.Dir(root.target), ".caslink-restore-old-*")
			if err != nil {
				tx.rollback()
				return err
			}
			if err := os.Remove(backup); err != nil {
				tx.rollback()
				return err
			}
			root.backup = backup
			root.hadTarget = true
			if err := os.Rename(root.target, root.backup); err != nil {
				tx.rollback()
				return fmt.Errorf("move existing target %q aside: %w", root.target, err)
			}
			root.movedOld = true
			tx.rebaseLinkedPaths(root.target, root.backup)
		} else if !os.IsNotExist(err) {
			tx.rollback()
			return fmt.Errorf("inspect target %q: %w", root.target, err)
		}
		if err := os.Rename(root.stage, root.target); err != nil {
			tx.rollback()
			return fmt.Errorf("install staged target %q: %w", root.target, err)
		}
		root.installed = true
	}
	tx.committed = true
	for _, root := range tx.roots {
		if root.movedOld {
			if err := os.RemoveAll(root.backup); err != nil {
				return fmt.Errorf("remove replaced target backup %q: %w", root.backup, err)
			}
		}
	}
	for _, link := range tx.links {
		if link.movedOld {
			if err := os.RemoveAll(link.backup); err != nil {
				return fmt.Errorf("remove replaced symlink target backup %q: %w", link.backup, err)
			}
		}
	}
	return nil
}

func (tx *restoreTransaction) rollback() {
	for i := len(tx.links) - 1; i >= 0; i-- {
		link := tx.links[i]
		if link.installed {
			_ = os.Rename(link.target, link.temporary)
			link.installed = false
		}
		if link.movedOld {
			_ = os.Rename(link.backup, link.target)
			link.movedOld = false
		}
	}
	for i := len(tx.roots) - 1; i >= 0; i-- {
		root := tx.roots[i]
		if root.installed {
			_ = os.Rename(root.target, root.stage)
			root.installed = false
			tx.rebaseLinkedPaths(root.target, root.stage)
		}
		if root.movedOld {
			_ = os.Rename(root.backup, root.target)
			root.movedOld = false
			tx.rebaseLinkedPaths(root.backup, root.target)
		}
	}
}

func (tx *restoreTransaction) cleanup() {
	if tx == nil || tx.committed {
		return
	}
	tx.rollback()
	for _, root := range tx.roots {
		_ = os.RemoveAll(root.stage)
		if root.backup != "" && !root.movedOld {
			_ = os.RemoveAll(root.backup)
		}
	}
	for _, link := range tx.links {
		if link.temporary != "" {
			_ = os.RemoveAll(link.temporary)
		}
		if link.backup != "" && !link.movedOld {
			_ = os.RemoveAll(link.backup)
		}
	}
	for i := len(tx.createdDirs) - 1; i >= 0; i-- {
		_ = os.Remove(tx.createdDirs[i])
	}
}

func safeArchivePath(name string, max int) error {
	if len(name) > max || filepath.IsAbs(name) || strings.Contains(name, "\\") {
		return fmt.Errorf("ERR_RESTORE_LIMIT: invalid archive path %q", name)
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(name)))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != strings.TrimSuffix(name, "/") {
		return fmt.Errorf("refusing path traversal or unsafe archive path %q", name)
	}
	return nil
}

type restoreStats struct {
	expanded int64
	files    int
}

func preflightRestore(plain []byte, limits RestoreLimits) error {
	_, err := inspectRestoreArchive(plain, limits)
	return err
}

func inspectRestoreArchive(plain []byte, limits RestoreLimits) (restoreStats, error) {
	var stats restoreStats
	gz, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return stats, fmt.Errorf("gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return stats, fmt.Errorf("read tar: %w", err)
		}
		if err := safeArchivePath(h.Name, limits.MaxPathLength); err != nil {
			return stats, err
		}
		stats.files++
		if stats.files > limits.MaxFiles {
			return stats, fmt.Errorf("ERR_RESTORE_LIMIT: file count exceeded")
		}
		if h.Size < 0 || h.Size > limits.MaxExpandedSize-stats.expanded {
			return stats, fmt.Errorf("ERR_RESTORE_LIMIT: expanded size exceeded")
		}
		stats.expanded += h.Size
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
			return stats, fmt.Errorf("refusing unsupported archive entry %q", h.Name)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := io.Copy(io.Discard, tr); err != nil {
				return stats, err
			}
		}
	}
	if _, err := io.Copy(io.Discard, gz); err != nil {
		return stats, fmt.Errorf("verify gzip checksum: %w", err)
	}
	return stats, nil
}

// createArchive packs configDir + dataDir into a tar.gz built entirely in
// memory, optionally encrypts it (AES-256-GCM, Argon2id-derived key) per
// AI.md PART 22 ("archive is created in memory... unencrypted archive never
// touches disk"), then writes the final archive with its embedded manifest.
//
// dst is the output file path; when empty, a dated name is auto-generated.
// A ".enc" suffix is appended automatically when opts.Password is set.
// Returns the final output path (including any ".enc" suffix applied).
func createArchive(configDir, dataDir, backupDir, dst string, opts Options) (string, error) {
	var err error
	configDir, err = paths.ResolveDirectory(configDir)
	if err != nil {
		return "", fmt.Errorf("resolve config directory: %w", err)
	}
	dataDir, err = paths.ResolveDirectory(dataDir)
	if err != nil {
		return "", fmt.Errorf("resolve data directory: %w", err)
	}
	backupDir, err = paths.ResolveDirectory(backupDir)
	if err != nil {
		return "", fmt.Errorf("resolve backup directory: %w", err)
	}
	if opts.TempDir != "" {
		info, err := os.Stat(opts.TempDir)
		if err != nil || !info.IsDir() {
			if err == nil {
				err = fmt.Errorf("not a directory")
			}
			return "", fmt.Errorf("backup temporary directory %s is unavailable: %w", opts.TempDir, err)
		}
	}
	if err := os.MkdirAll(backupDir, 0o750); err != nil {
		return "", fmt.Errorf("create backup dir: %w", err)
	}

	if dst == "" {
		// Format per AI.md PART 22: caslink_backup_YYYY-MM-DD.tar.gz
		extension := ".tar.gz"
		if opts.Password != "" {
			extension += ".enc"
		}
		date := time.Now().UTC().Format("2006-01-02")
		candidate := filepath.Join(backupDir, "caslink_backup_"+date+extension)
		if _, err := os.Stat(candidate); err == nil {
			candidate = filepath.Join(backupDir, "caslink_backup_"+time.Now().UTC().Format("2006-01-02_150405")+extension)
		}
		dst = candidate
	}
	if opts.Password != "" && !strings.HasSuffix(dst, ".enc") {
		dst += ".enc"
	}
	if _, err := os.Stat(dst); err == nil && opts.backupType != "incremental" {
		return "", fmt.Errorf("backup destination already exists: %s", dst)
	} else if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("inspect backup destination %s: %w", dst, err)
	}

	referencedTLS, externalTLS, err := referencedTLSFiles(configDir)
	if err != nil {
		return "", fmt.Errorf("resolve referenced TLS files: %w", err)
	}
	files := make(map[string][]byte)
	var entries []FileEntry
	var sources []struct{ prefix, root string }
	for _, name := range []string{"server.yml", "secrets.yml"} {
		sources = append(sources, struct{ prefix, root string }{"config", filepath.Join(configDir, name)})
	}
	for _, name := range []string{"server.d", "template"} {
		sources = append(sources, struct{ prefix, root string }{"config", filepath.Join(configDir, name)})
	}
	if opts.IncludeSSL {
		sources = append(sources, struct{ prefix, root string }{"config", filepath.Join(configDir, "ssl")})
	}
	for _, name := range []string{"assets", filepath.Join("db", "server.db"), filepath.Join("db", "users.db")} {
		sources = append(sources, struct{ prefix, root string }{"data", filepath.Join(dataDir, name)})
	}
	if opts.IncludeData {
		sources = append(sources, struct{ prefix, root string }{"data", dataDir})
	}
	seenSources := make(map[string]bool)
	for _, source := range sources {
		if source.root == "" || seenSources[source.root] {
			continue
		}
		seenSources[source.root] = true
		logicalRoot := source.root
		resolvedRoot, err := paths.ResolvePath(logicalRoot)
		if err != nil {
			return "", fmt.Errorf("resolve archive source %s: %w", logicalRoot, err)
		}
		if _, err := os.Lstat(resolvedRoot); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return "", fmt.Errorf("inspect archive source %s: %w", logicalRoot, err)
		}
		err = filepath.Walk(resolvedRoot, func(path string, info os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return backupReadError(path, walkErr)
			}
			if info.IsDir() {
				return nil
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(resolvedRoot, path)
			if err != nil {
				return err
			}
			dataRel := rel
			if source.prefix == "data" {
				logicalRel, relErr := filepath.Rel(dataDir, logicalRoot)
				if relErr != nil {
					return relErr
				}
				dataRel = filepath.Join(logicalRel, rel)
				if path == resolvedRoot {
					dataRel = logicalRel
				}
				if dataRel == "." {
					dataRel = rel
				}
				if !includeBackupDataPath(filepath.ToSlash(dataRel), opts.IncludeData) {
					return nil
				}
			}
			archiveRel := rel
			if source.prefix == "data" {
				archiveRel = dataRel
			} else if path == resolvedRoot {
				archiveRel = filepath.Base(logicalRoot)
			} else if info.IsDir() {
				return nil
			} else if logicalRoot != configDir && logicalRoot != dataDir {
				archiveRel = filepath.Join(filepath.Base(logicalRoot), rel)
			}
			if source.prefix == "config" && (logicalRoot == filepath.Join(configDir, "server.yml") || logicalRoot == filepath.Join(configDir, "secrets.yml")) {
				archiveRel = filepath.Base(logicalRoot)
			}
			name := filepath.ToSlash(filepath.Join(source.prefix, archiveRel))
			if _, exists := files[name]; exists {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return backupReadError(path, err)
			}
			if name == "config/secrets.yml" {
				data, err = redactBackupSecrets(data)
				if err != nil {
					return fmt.Errorf("sanitize backup secrets %s: %w", path, err)
				}
			}
			digest := sha256.Sum256(data)
			files[name] = data
			entries = append(entries, FileEntry{Path: name, Size: int64(len(data)), MTime: info.ModTime().Unix(), SHA256: hex.EncodeToString(digest[:])})
			return nil
		})
		if err != nil {
			return "", fmt.Errorf("archive %s: %w", source.prefix, err)
		}
	}
	for sourcePath, archivePath := range referencedTLS {
		if err := addBackupFile(files, &entries, sourcePath, archivePath); err != nil {
			return "", fmt.Errorf("archive referenced TLS file: %w", err)
		}
	}
	for sourcePath, archivePath := range externalTLS {
		if err := addBackupFile(files, &entries, sourcePath, archivePath); err != nil {
			return "", fmt.Errorf("archive external TLS file: %w", err)
		}
	}
	appSecrets := opts.AppSecrets
	if appSecrets == nil {
		appSecrets = map[string]AppSecret{}
	}
	secretData, err := json.MarshalIndent(appSecrets, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode application secrets: %w", err)
	}
	secretData = append(secretData, '\n')
	secretHash := sha256.Sum256(secretData)
	files["app_secrets.json"] = secretData
	secretMTime := int64(0)
	for _, secret := range appSecrets {
		if updated, err := time.Parse(time.RFC3339Nano, secret.UpdatedAt); err == nil && updated.Unix() > secretMTime {
			secretMTime = updated.Unix()
		}
	}
	entries = append(entries, FileEntry{Path: "app_secrets.json", Size: int64(len(secretData)), MTime: secretMTime, SHA256: hex.EncodeToString(secretHash[:])})
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	now := time.Now().UTC()
	createdBy := opts.CreatedBy
	if createdBy == "" {
		createdBy = "administrator"
	}
	appVersion := opts.AppVersion
	if appVersion == "" {
		appVersion = "dev"
	}
	encrypted := opts.Password != ""
	method := ""
	if encrypted {
		method = EncryptionMethod
	}
	typeName := opts.backupType
	if typeName == "" {
		typeName = "full"
	}
	if typeName == "incremental" {
		base, err := archiveManifest(filepath.Join(backupDir, opts.baseBackup), opts.Password)
		if err != nil {
			return "", fmt.Errorf("read base manifest: %w", err)
		}
		baseFiles := make(map[string]FileEntry, len(base.Files))
		for _, f := range base.Files {
			baseFiles[f.Path] = f
		}
		changed := make([]FileEntry, 0, len(entries))
		for _, f := range entries {
			old, ok := baseFiles[f.Path]
			if !ok || old.Size != f.Size || old.MTime != f.MTime || old.SHA256 != f.SHA256 {
				changed = append(changed, f)
			}
			delete(baseFiles, f.Path)
		}
		for p := range baseFiles {
			opts.deleted = append(opts.deleted, p)
		}
		sort.Strings(opts.deleted)
		entries = changed
	}
	m := Manifest{Version: "1.0.0", CreatedAt: now.Format(time.RFC3339), CreatedBy: createdBy, AppVersion: appVersion, Contents: []string{"config/", "data/", "app_secrets.json"}, Encrypted: encrypted, EncryptionMethod: method, Type: typeName, SnapshotAt: now.Format(time.RFC3339), Files: entries, BaseBackup: opts.baseBackup, BaseSHA256: opts.baseSHA256, Deleted: opts.deleted}
	m.SHA256 = manifestChecksum(entries)
	manifest, err := encodeManifest(m)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o600, Size: int64(len(manifest)), Typeflag: tar.TypeReg, ModTime: now}); err != nil {
		return "", err
	}
	if _, err := tw.Write(manifest); err != nil {
		return "", err
	}
	for _, entry := range entries {
		data := files[entry.Path]
		if err := tw.WriteHeader(&tar.Header{Name: entry.Path, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg, ModTime: time.Unix(entry.MTime, 0)}); err != nil {
			return "", err
		}
		if _, err := tw.Write(data); err != nil {
			return "", err
		}
	}
	if err := tw.Close(); err != nil {
		return "", fmt.Errorf("close tar writer: %w", err)
	}
	if err := gz.Close(); err != nil {
		return "", fmt.Errorf("close gzip writer: %w", err)
	}

	plain := buf.Bytes()

	final := plain
	encrypted = opts.Password != ""
	if encrypted {
		enc, err := encryptArchiveBase(plain, opts.Password, opts.baseBackup)
		if err != nil {
			return "", err
		}
		final = enc
	}

	stageDir := backupDir
	if opts.TempDir != "" {
		stageDir = opts.TempDir
	}
	stagePattern := "caslink-backup-stage-*"
	if encrypted {
		stagePattern += ".enc"
	}
	stage, err := os.CreateTemp(stageDir, stagePattern)
	if err != nil {
		return "", fmt.Errorf("stage backup in %s: %w", stageDir, err)
	}
	stagePath := stage.Name()
	defer func() { _ = os.Remove(stagePath) }()
	if err := stage.Chmod(0o600); err != nil {
		_ = stage.Close()
		return "", err
	}
	if _, err := stage.Write(final); err != nil {
		_ = stage.Close()
		return "", fmt.Errorf("write staged backup: %w", err)
	}
	if err := stage.Sync(); err != nil {
		_ = stage.Close()
		return "", fmt.Errorf("sync staged backup: %w", err)
	}
	if err := stage.Close(); err != nil {
		return "", fmt.Errorf("close staged backup: %w", err)
	}
	if err := Verify(stagePath, opts.Password); err != nil {
		return "", fmt.Errorf("staged backup verification failed: %w", err)
	}
	finalFile, err := os.CreateTemp(backupDir, ".caslink-backup-final-*")
	if err != nil {
		return "", fmt.Errorf("create final backup beside %s: %w", dst, err)
	}
	finalPath := finalFile.Name()
	defer func() { _ = os.Remove(finalPath) }()
	if err := finalFile.Chmod(0o600); err != nil {
		_ = finalFile.Close()
		return "", err
	}
	staged, err := os.Open(stagePath)
	if err == nil {
		_, err = io.Copy(finalFile, staged)
		closeErr := staged.Close()
		if err == nil {
			err = closeErr
		}
	}
	if err != nil {
		_ = finalFile.Close()
		return "", fmt.Errorf("copy staged backup beside destination: %w", err)
	}
	if err := finalFile.Sync(); err != nil {
		_ = finalFile.Close()
		return "", fmt.Errorf("sync final backup: %w", err)
	}
	if err := finalFile.Close(); err != nil {
		return "", fmt.Errorf("close final backup: %w", err)
	}
	if typeName == "incremental" {
		if err := os.Rename(finalPath, dst); err != nil {
			return "", fmt.Errorf("replace incremental %q: %w", dst, err)
		}
	} else {
		if err := os.Link(finalPath, dst); err != nil {
			return "", fmt.Errorf("install backup %q without replacing an existing archive: %w", dst, err)
		}
		if err := os.Remove(finalPath); err != nil {
			return "", fmt.Errorf("remove final backup staging file %s: %w", finalPath, err)
		}
	}

	return dst, nil
}

func backupReadError(path string, cause error) error {
	uid := backupCurrentUID()
	info, statErr := os.Stat(path)
	if statErr != nil {
		return fmt.Errorf("read %s (owner unknown, mode unknown, running as uid %s): %w", path, uid, cause)
	}
	owner := backupFileOwner(path, info)
	return fmt.Errorf("read %s: %w (owner %s, mode %04o, running as uid %s)", path, cause, owner, info.Mode().Perm(), uid)
}

func redactBackupSecrets(data []byte) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Content) == 0 {
		return data, nil
	}
	for _, path := range [][]string{{"server", "token"}, {"backup", "encryption", "password"}} {
		node := document.Content[0]
		for _, key := range path {
			node = backupYAMLChild(node, key)
			if node == nil {
				break
			}
		}
		if node != nil && node.Kind == yaml.ScalarNode {
			node.Value = ""
		}
	}
	return yaml.Marshal(&document)
}
