package logger

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// RotateAudit checks configured UTC schedule and size triggers and rotates
// audit.log only after verifying its hash chain and writing the anchor.
func (l *Logger) RotateAudit() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rotateAuditIfDueLocked(time.Now().UTC())
}

func (l *Logger) rotateAuditIfDueLocked(now time.Time) error {
	info, err := l.auditFile.Stat()
	if err != nil {
		return err
	}
	if info.Size() == 0 {
		return nil
	}
	if !auditRotationDue(l.auditConfig.Rotate, info.ModTime(), info.Size(), now) {
		return nil
	}
	return l.rotateAuditLocked(now)
}

func auditRotationDue(schedule string, modified time.Time, size int64, now time.Time) bool {
	for _, trigger := range strings.Split(schedule, ",") {
		trigger = strings.TrimSpace(strings.ToLower(trigger))
		if threshold, ok := auditSizeThreshold(trigger); ok && size >= threshold {
			return true
		}
		modified, now := modified.UTC(), now.UTC()
		switch trigger {
		case "daily":
			if modified.YearDay() != now.YearDay() || modified.Year() != now.Year() {
				return true
			}
		case "weekly":
			if utcWeekStart(modified).Before(utcWeekStart(now)) {
				return true
			}
		case "monthly":
			if modified.Year() != now.Year() || modified.Month() != now.Month() {
				return true
			}
		case "yearly":
			if modified.Year() != now.Year() {
				return true
			}
		}
	}
	return false
}

func utcWeekStart(value time.Time) time.Time {
	value = value.UTC()
	return time.Date(value.Year(), value.Month(), value.Day()-int((int(value.Weekday())+6)%7), 0, 0, 0, 0, time.UTC)
}

func auditSizeThreshold(value string) (int64, bool) {
	value = strings.ToUpper(strings.TrimSpace(value))
	var unit int64
	if strings.HasSuffix(value, "MB") {
		unit, value = 1024*1024, strings.TrimSuffix(value, "MB")
	} else if strings.HasSuffix(value, "GB") {
		unit, value = 1024*1024*1024, strings.TrimSuffix(value, "GB")
	} else {
		return 0, false
	}
	amount, err := strconv.ParseInt(value, 10, 64)
	return amount * unit, err == nil && amount > 0
}

func (l *Logger) rotateAuditLocked(now time.Time) error {
	data, err := readAuditFile(l.auditFile)
	if err != nil {
		return fmt.Errorf("read %s before rotation: %w", l.auditFilename, err)
	}
	reason, line, closedHash, _ := verifyAuditBytes(data, l.auditStartPrev, l.auditStartPrev != zeroAuditHash)
	if len(data) == 0 {
		return nil
	}
	if reason == "" && closedHash != l.auditPrev {
		reason = "chain_mismatch"
		line = len(strings.Split(strings.TrimSuffix(string(data), "\n"), "\n"))
	}
	if err := writeAuditAnchor(l.logDir, l.auditFilename, closedHash); err != nil {
		return fmt.Errorf("write audit anchor before rotation: %w", err)
	}
	if strings.TrimSpace(l.auditConfig.Keep) != "0" {
		if err := os.MkdirAll(l.auditArchiveDir(), 0700); err != nil {
			return fmt.Errorf("create audit archive directory: %w", err)
		}
	}
	archivePath, discard := l.auditArchivePath(now)
	if err := l.auditFile.Close(); err != nil {
		l.auditFile, _ = os.OpenFile(l.auditPath(), os.O_CREATE|os.O_APPEND|os.O_RDWR, l.auditFileMode)
		_ = writeAuditAnchor(l.logDir, l.auditFilename, l.auditStartPrev)
		return fmt.Errorf("close %s for rotation: %w", l.auditFilename, err)
	}
	if err := os.Rename(l.auditPath(), archivePath); err != nil {
		l.auditFile, _ = os.OpenFile(l.auditPath(), os.O_CREATE|os.O_APPEND|os.O_RDWR, l.auditFileMode)
		_ = writeAuditAnchor(l.logDir, l.auditFilename, l.auditStartPrev)
		return fmt.Errorf("archive %s: %w", l.auditFilename, err)
	}
	newFile, err := os.OpenFile(l.auditPath(), os.O_CREATE|os.O_APPEND|os.O_RDWR, l.auditFileMode)
	if err != nil {
		_ = os.Rename(archivePath, l.auditPath())
		l.auditFile, _ = os.OpenFile(l.auditPath(), os.O_CREATE|os.O_APPEND|os.O_RDWR, l.auditFileMode)
		_ = writeAuditAnchor(l.logDir, l.auditFilename, l.auditStartPrev)
		return fmt.Errorf("create new %s: %w", l.auditFilename, err)
	}
	if err := newFile.Chmod(l.auditFileMode); err != nil {
		_ = newFile.Close()
		_ = os.Remove(l.auditPath())
		_ = os.Rename(archivePath, l.auditPath())
		l.auditFile, _ = os.OpenFile(l.auditPath(), os.O_CREATE|os.O_APPEND|os.O_RDWR, l.auditFileMode)
		_ = writeAuditAnchor(l.logDir, l.auditFilename, l.auditStartPrev)
		return fmt.Errorf("secure new %s: %w", l.auditFilename, err)
	}
	l.auditFile = newFile
	l.auditPrev, l.auditStartPrev = closedHash, closedHash
	l.auditNeedsSeparator = false
	if discard {
		if err := os.Remove(archivePath); err != nil {
			return fmt.Errorf("remove expired audit archive: %w", err)
		}
	} else if l.auditConfig.Compress {
		if err := compressAuditArchive(archivePath); err != nil {
			return fmt.Errorf("compress audit archive: %w", err)
		}
	}
	if err := l.pruneAuditArchives(now); err != nil {
		return err
	}
	if reason != "" && (l.auditConfig.Events == nil || l.auditConfig.Events["security"]) {
		id, err := newAuditULID(now)
		if err != nil {
			return fmt.Errorf("generate audit chain alert ID: %w", err)
		}
		_, err = l.appendAuditLocked(AuditEvent{
			ID: id, Time: auditTime(now, ""), Event: "security.audit_chain_broken", Category: "security", Severity: "critical",
			Actor: AuditActor{Type: "system"}, Details: map[string]any{"file": l.auditFilename, "line": line, "reason": reason}, Result: "failure",
		})
		if err != nil {
			return fmt.Errorf("record audit chain alert after rotation: %w", err)
		}
	}
	return nil
}

func (l *Logger) auditArchivePath(now time.Time) (string, bool) {
	if strings.TrimSpace(l.auditConfig.Keep) == "0" || l.auditConfig.Keep == "" {
		return filepath.Join(l.logDir, fmt.Sprintf("%s.rotating.%d", l.auditFilename, now.UnixNano())), true
	}
	base := l.auditFilename + "." + now.UTC().Format("2006-01-02")
	for suffix := 0; ; suffix++ {
		name := base
		if suffix > 0 {
			name += "." + strconv.Itoa(suffix)
		}
		path := filepath.Join(l.auditArchiveDir(), name)
		checkPath := path
		if l.auditConfig.Compress {
			checkPath += ".gz"
		}
		if _, err := os.Lstat(checkPath); os.IsNotExist(err) {
			return path, false
		} else if err != nil {
			return path, false
		}
	}
}

func (l *Logger) auditArchiveDir() string {
	return filepath.Join(l.logDir, "audit")
}

func compressAuditArchive(path string) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	temp, err := os.CreateTemp(filepath.Dir(path), ".audit-compress-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	cleanup := func() { _ = os.Remove(tempPath) }
	zipper := gzip.NewWriter(temp)
	if _, err := io.Copy(zipper, in); err != nil {
		_ = zipper.Close()
		_ = temp.Close()
		cleanup()
		return err
	}
	if err := zipper.Close(); err != nil {
		_ = temp.Close()
		cleanup()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		cleanup()
		return err
	}
	if err := temp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tempPath, path+".gz"); err != nil {
		cleanup()
		return err
	}
	return os.Remove(path)
}

func (l *Logger) pruneAuditArchives(now time.Time) error {
	keep := strings.ToLower(strings.TrimSpace(l.auditConfig.Keep))
	if keep == "forever" || keep == "" {
		return nil
	}
	archiveDir := l.auditArchiveDir()
	entries, err := os.ReadDir(archiveDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	type archive struct {
		path string
		info os.FileInfo
	}
	archives := make([]archive, 0)
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), filepath.Base(l.auditFilename)+".") || strings.Contains(entry.Name(), "rotating") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		archives = append(archives, archive{path: filepath.Join(archiveDir, entry.Name()), info: info})
	}
	if keep == "0" || keep == "none" {
		for _, item := range archives {
			if err := os.Remove(item.path); err != nil {
				return err
			}
		}
		return nil
	}
	sort.Slice(archives, func(i, j int) bool { return archives[i].info.ModTime().After(archives[j].info.ModTime()) })
	if count, parseErr := strconv.Atoi(keep); parseErr == nil && count > 0 {
		for index := count; index < len(archives); index++ {
			if err := os.Remove(archives[index].path); err != nil {
				return err
			}
		}
		return nil
	}
	retention, parseErr := auditRetention(keep)
	if parseErr != nil {
		return fmt.Errorf("invalid audit retention %q: %w", keep, parseErr)
	}
	for _, item := range archives {
		if now.Sub(item.info.ModTime()) > retention {
			if err := os.Remove(item.path); err != nil {
				return err
			}
		}
	}
	return nil
}

func auditRetention(value string) (time.Duration, error) {
	unit := time.Hour * 24
	for _, item := range []struct {
		suffix string
		unit   time.Duration
	}{{"mo", 30 * 24 * time.Hour}, {"d", 24 * time.Hour}, {"w", 7 * 24 * time.Hour}, {"y", 365 * 24 * time.Hour}, {"m", time.Minute}} {
		if strings.HasSuffix(value, item.suffix) {
			unit, value = item.unit, strings.TrimSuffix(value, item.suffix)
			break
		}
	}
	amount, err := strconv.Atoi(value)
	if err != nil || amount < 1 {
		return 0, fmt.Errorf("expected a positive duration")
	}
	return time.Duration(amount) * unit, nil
}
