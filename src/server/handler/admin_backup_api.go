package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/webappsgo/caslink/src/backup"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
)

const backupRequestLimit = 16 << 10

type backupRestoreCallbackKey struct{}

type backupPageErrorKey struct{}

// BackupRestoreCallback starts the server's coordinated online restore flow.
type BackupRestoreCallback func(context.Context, string, string, string) error

// WithBackupRestoreCallback supplies the lifecycle-aware restore operation to
// the API request. The callback receives the validated archive path, archive
// password, and optional scheduled-backup password.
func WithBackupRestoreCallback(ctx context.Context, callback BackupRestoreCallback) context.Context {
	return context.WithValue(ctx, backupRestoreCallbackKey{}, callback)
}

type backupAPIManifest struct {
	Version          string   `json:"version"`
	CreatedAt        string   `json:"created_at"`
	CreatedBy        string   `json:"created_by"`
	AppVersion       string   `json:"app_version"`
	Contents         []string `json:"contents"`
	Encrypted        bool     `json:"encrypted"`
	EncryptionMethod string   `json:"encryption_method,omitempty"`
	Checksum         string   `json:"checksum"`
}

type backupAPIItem struct {
	ID       string             `json:"id"`
	Name     string             `json:"name"`
	Size     int64              `json:"size"`
	Modified string             `json:"modified_at"`
	Manifest *backupAPIManifest `json:"manifest,omitempty"`
	Verified *bool              `json:"verified,omitempty"`
}

func (h *AdminHandler) backupDirectory() (string, error) {
	dir := h.cfg.Paths.Backup
	if dir == "" {
		return "", fmt.Errorf("backup directory is not configured")
	}
	return filepath.Abs(dir)
}

func validBackupName(name string) bool {
	return name != "" && name == filepath.Base(name) && !strings.ContainsAny(name, "/\\\x00") &&
		(strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tar.gz.enc"))
}

func (h *AdminHandler) backupPath(name string) (string, error) {
	if !validBackupName(name) {
		return "", os.ErrNotExist
	}
	dir, err := h.backupDirectory()
	if err != nil {
		return "", err
	}
	return backup.FindArchive(dir, h.cfg.Paths.Data, name)
}

func backupItem(path string, verify bool) (backupAPIItem, error) {
	info, err := os.Stat(path)
	if err != nil {
		return backupAPIItem{}, err
	}
	item := backupAPIItem{ID: filepath.Base(path), Name: filepath.Base(path), Size: info.Size(), Modified: info.ModTime().UTC().Format("2006-01-02T15:04:05Z")}
	manifestPath := path + ".manifest.json"
	if data, readErr := os.ReadFile(manifestPath); readErr == nil {
		var manifest backupAPIManifest
		if json.Unmarshal(data, &manifest) == nil {
			item.Manifest = &manifest
		}
	}
	if verify {
		ok := backup.Verify(path, "") == nil
		item.Verified = &ok
	}
	return item, nil
}

func (h *AdminHandler) recordBackupFailure(r *http.Request, err error) {
	details := "error=" + err.Error()
	if errors.Is(err, backup.ErrSkippedDiskFull) {
		h.recordAudit(r, adminActorID(r), "backup.skipped_disk_full", "backup", details)
	} else {
		h.recordAudit(r, adminActorID(r), "backup.failed", "backup", details)
	}
	if strings.Contains(strings.ToLower(err.Error()), "verification failed") {
		h.recordAudit(r, adminActorID(r), "backup.verification_failed", "backup", details)
	}
}

// APIBackupList lists regular archive files in the configured backup directory.
func (h *AdminHandler) APIBackupList(w http.ResponseWriter, r *http.Request) {
	dir, err := h.backupDirectory()
	if err != nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BACKUP_UNAVAILABLE", "Backup directory is unavailable")
		return
	}
	archives, err := backup.ArchivePaths(dir, h.cfg.Paths.Data)
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "BACKUP_LIST_FAILED", "Could not list backups")
		return
	}
	items := make([]backupAPIItem, 0, len(archives))
	for _, path := range archives {
		item, itemErr := backupItem(path, false)
		if itemErr == nil {
			items = append(items, item)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name > items[j].Name })
	jsonAdminOK(w, items)
}

// APIBackupDetail returns metadata and a verification result for one archive.
func (h *AdminHandler) APIBackupDetail(w http.ResponseWriter, r *http.Request) {
	path, err := h.backupPath(chi.URLParam(r, "id"))
	if err != nil {
		jsonAdminErr(w, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup not found")
		return
	}
	item, err := backupItem(path, true)
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "BACKUP_READ_FAILED", "Could not read backup details")
		return
	}
	jsonAdminOK(w, item)
}

// APIBackupCreate creates and verifies a full backup.
func (h *AdminHandler) APIBackupCreate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, backupRequestLimit)).Decode(&body); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid backup request")
		return
	}
	if body.Password == "" && h.cfg.Server.Backup.Encryption.Enabled {
		storedPassword, found, err := config.GetSecretValue(h.configDir, "backup.encryption.password")
		if err != nil || !found || storedPassword == "" {
			jsonAdminErr(w, http.StatusServiceUnavailable, "BACKUP_PASSWORD_UNAVAILABLE", "Configured backup password is unavailable")
			return
		}
		key, err := h.authKey()
		if err != nil {
			jsonAdminErr(w, http.StatusServiceUnavailable, "BACKUP_PASSWORD_UNAVAILABLE", "Configured backup password is unavailable")
			return
		}
		body.Password, err = config.DecryptSecretValue(key, storedPassword)
		if err != nil {
			jsonAdminErr(w, http.StatusServiceUnavailable, "BACKUP_PASSWORD_UNAVAILABLE", "Configured backup password is unavailable")
			return
		}
	}
	dir, err := h.backupDirectory()
	if err != nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "BACKUP_UNAVAILABLE", "Backup directory is unavailable")
		return
	}
	admin := h.getAdminFromSession(r)
	createdBy := "administrator"
	if admin != nil {
		createdBy = admin.Username
	}
	name := "caslink_backup_" + time.Now().UTC().Format("2006-01-02_150405") + ".tar.gz"
	secrets, err := h.backupAppSecrets()
	if err != nil {
		h.recordBackupFailure(r, err)
		jsonAdminErr(w, http.StatusServiceUnavailable, "BACKUP_SECRETS_UNAVAILABLE", "Application secrets are unavailable")
		return
	}
	createdPath, err := backup.RunBackupWithTarget(h.configDir, h.cfg.Paths.Data, dir, filepath.Join(dir, name), backup.Options{TempDir: h.cfg.Paths.TemporaryDirectory(), Password: body.Password, ComplianceRequired: h.cfg.Server.Compliance.IsEnabled(), CreatedBy: createdBy, AppVersion: h.version, DiskThreshold: h.cfg.Server.Maintenance.Cleanup.DiskThreshold, RecordDefaultPrimary: h.cfg.Paths.BackupSource == "default", AppSecrets: secrets})
	if err != nil {
		h.recordBackupFailure(r, err)
		jsonAdminErr(w, http.StatusInternalServerError, "BACKUP_CREATE_FAILED", "Backup creation failed")
		return
	}
	newest := filepath.Base(createdPath)
	item, err := backupItem(createdPath, false)
	if err != nil {
		h.recordBackupFailure(r, err)
		jsonAdminErr(w, http.StatusInternalServerError, "BACKUP_READ_FAILED", "Could not read created backup")
		return
	}
	verified := true
	item.Verified = &verified
	encrypted := item.Manifest != nil && item.Manifest.Encrypted
	details := fmt.Sprintf("filename=%s;size=%d;encrypted=%t;verification=passed;created_by=%s", newest, item.Size, encrypted, createdBy)
	h.recordAudit(r, adminActorID(r), "backup.created", "backup:"+newest, details)
	w.WriteHeader(http.StatusCreated)
	jsonAdminOK(w, item)
}

// APIBackupDelete removes one archive and its optional manifest sidecar.
func (h *AdminHandler) APIBackupDelete(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "id")
	path, err := h.backupPath(name)
	if err != nil {
		jsonAdminErr(w, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup not found")
		return
	}
	dependents, err := backup.DependentIncrementals(filepath.Dir(path), name)
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "BACKUP_READ_FAILED", "Could not inspect backup dependencies")
		return
	}
	if len(dependents) > 0 {
		details := "dependents=" + strings.Join(dependents, ",") + ";reason=retained_incremental_base"
		h.recordAudit(r, adminActorID(r), "backup.delete_rejected", "backup:"+name, details)
		jsonAdminErr(w, http.StatusConflict, "BACKUP_BASE_IN_USE", "Delete or replace the dependent incremental before deleting this backup")
		return
	}
	if err := os.Remove(path); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "BACKUP_DELETE_FAILED", "Could not delete backup")
		return
	}
	_ = os.Remove(path + ".manifest.json")
	h.recordAudit(r, adminActorID(r), "backup.deleted", "backup:"+name, "")
	jsonAdminOK(w, map[string]bool{"deleted": true})
}

// APIBackupDownload streams one backup archive as an attachment.
func (h *AdminHandler) APIBackupDownload(w http.ResponseWriter, r *http.Request) {
	path, err := h.backupPath(chi.URLParam(r, "id"))
	if err != nil {
		jsonAdminErr(w, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup not found")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(path)+`"`)
	http.ServeFile(w, r, path)
}

// APIBackupTest verifies an archive without changing live data.
func (h *AdminHandler) APIBackupTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		BackupFile string `json:"backup_file"`
		Password   string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, backupRequestLimit)).Decode(&body); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid backup test request")
		return
	}
	if _, err := h.backupPath(body.BackupFile); err != nil {
		jsonAdminErr(w, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup not found")
		return
	}
	limits := backup.RestoreLimitsFromValues(h.cfg.Server.Restore.MaxArchiveSize, h.cfg.Server.Restore.MaxExpandedSize, h.cfg.Server.Restore.MaxFiles, h.cfg.Server.Restore.MaxPathLength)
	results, verified := h.verifyBackupRestoreSet(body.Password, limits)
	jsonAdminOK(w, map[string]any{"verified": verified, "results": results})
}

type backupVerificationResult struct {
	File     string `json:"file"`
	Verified bool   `json:"verified"`
}

// verifyBackupRestoreSet checks the newest dated full backup and each fixed-name
// incremental archive that exists. VerifyWithLimits also validates an
// incremental's referenced base archive and base checksum.
func (h *AdminHandler) verifyBackupRestoreSet(password string, limits backup.RestoreLimits) ([]backupVerificationResult, bool) {
	dir, err := h.backupDirectory()
	if err != nil {
		return []backupVerificationResult{}, false
	}
	directories, err := backup.ArchiveDirectories(dir, h.cfg.Paths.Data)
	if err != nil {
		return []backupVerificationResult{}, false
	}
	var newestPath string
	var newestDate time.Time
	var newestMod time.Time
	for _, directory := range directories {
		entries, readErr := os.ReadDir(directory)
		if readErr != nil {
			continue
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasPrefix(name, "caslink_backup_") {
				continue
			}
			datePart := strings.TrimPrefix(name, "caslink_backup_")
			datePart = strings.TrimSuffix(strings.TrimSuffix(datePart, ".enc"), ".tar.gz")
			date, parseErr := time.Parse("2006-01-02", datePart)
			if parseErr != nil || !validBackupName(name) {
				continue
			}
			info, statErr := entry.Info()
			if statErr != nil || !info.Mode().IsRegular() {
				continue
			}
			if newestPath == "" || date.After(newestDate) || (date.Equal(newestDate) && info.ModTime().After(newestMod)) {
				newestPath, newestDate, newestMod = filepath.Join(directory, name), date, info.ModTime()
			}
		}
	}
	if newestPath == "" {
		return []backupVerificationResult{}, false
	}
	dir = filepath.Dir(newestPath)
	names := []string{filepath.Base(newestPath)}
	for _, prefix := range []string{"caslink-daily.tar.gz", "caslink-hourly.tar.gz"} {
		plain, encrypted := filepath.Join(dir, prefix), filepath.Join(dir, prefix+".enc")
		if info, statErr := os.Lstat(encrypted); statErr == nil && info.Mode().IsRegular() {
			names = append(names, filepath.Base(encrypted))
		} else if info, statErr := os.Lstat(plain); statErr == nil && info.Mode().IsRegular() {
			names = append(names, filepath.Base(plain))
		}
	}
	results := make([]backupVerificationResult, 0, len(names))
	verified := true
	for _, name := range names {
		path := filepath.Join(dir, name)
		result := backupVerificationResult{File: name}
		result.Verified = backup.VerifyWithLimits(path, password, limits) == nil
		verified = verified && result.Verified
		results = append(results, result)
	}
	return results, verified
}

// APIBackupRestore verifies an archive and restores it after typed confirmation.
func (h *AdminHandler) APIBackupRestore(w http.ResponseWriter, r *http.Request) {
	var body struct {
		BackupFile              string `json:"backup_file"`
		Password                string `json:"password"`
		ScheduledBackupPassword string `json:"scheduled_backup_password"`
		Confirm                 string `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, backupRequestLimit)).Decode(&body); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid restore request")
		return
	}
	if body.Confirm != "RESTORE" {
		jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", "Type RESTORE to confirm")
		return
	}
	path, err := h.backupPath(body.BackupFile)
	if err != nil {
		jsonAdminErr(w, http.StatusNotFound, "BACKUP_NOT_FOUND", "Backup not found")
		return
	}
	if strings.HasSuffix(path, ".enc") && body.Password == "" {
		jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", "Encrypted backup requires password")
		return
	}
	limits := backup.RestoreLimitsFromValues(h.cfg.Server.Restore.MaxArchiveSize, h.cfg.Server.Restore.MaxExpandedSize, h.cfg.Server.Restore.MaxFiles, h.cfg.Server.Restore.MaxPathLength)
	if err := backup.VerifyWithLimits(path, body.Password, limits); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", "Backup verification failed")
		return
	}
	if strings.HasSuffix(path, ".enc") && body.ScheduledBackupPassword == "" {
		jsonAdminErr(w, http.StatusBadRequest, "SCHEDULED_BACKUP_PASSWORD_REQUIRED", "Encrypted restore requires a scheduled-backup password")
		return
	}
	if !strings.HasSuffix(path, ".enc") {
		body.ScheduledBackupPassword = ""
	}
	callback, ok := r.Context().Value(backupRestoreCallbackKey{}).(BackupRestoreCallback)
	if !ok || callback == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "RESTORE_UNAVAILABLE", "Coordinated restore is unavailable")
		return
	}
	if err := callback(r.Context(), path, body.Password, body.ScheduledBackupPassword); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "RESTORE_FAILED", "Backup restore failed")
		return
	}
	w.WriteHeader(http.StatusAccepted)
	jsonAdminOK(w, map[string]string{"status": "restoring"})
}

type backupSettings struct {
	MaxBackups    int    `json:"max_backups"`
	KeepWeekly    int    `json:"keep_weekly"`
	KeepMonthly   int    `json:"keep_monthly"`
	KeepYearly    int    `json:"keep_yearly"`
	MaxTotalSize  string `json:"max_total_size"`
	HourlyEnabled bool   `json:"hourly_enabled"`
}

func (h *AdminHandler) readBackupSettings() (backupSettings, error) {
	s := h.cfg.Server.Backup.Retention
	h.schedulerConfigMu.RLock()
	hourlyEnabled := h.cfg.Server.Scheduler.Tasks["backup_hourly"].Enabled
	h.schedulerConfigMu.RUnlock()
	out := backupSettings{MaxBackups: s.MaxBackups, KeepWeekly: s.KeepWeekly, KeepMonthly: s.KeepMonthly, KeepYearly: s.KeepYearly, MaxTotalSize: s.MaxTotalSize, HourlyEnabled: hourlyEnabled}
	if out.MaxBackups < 1 {
		out.MaxBackups = 1
	}
	if out.MaxTotalSize == "" {
		out.MaxTotalSize = "10%"
	}
	if values, err := h.store.GetConfigValues("backup.retention.max_backups", "backup.retention.keep_weekly", "backup.retention.keep_monthly", "backup.retention.keep_yearly", "backup.retention.max_total_size", "backup.hourly_enabled"); err != nil {
		return out, err
	} else {
		if v, ok := values["backup.retention.max_backups"]; ok {
			out.MaxBackups, _ = strconv.Atoi(v)
		}
		if v, ok := values["backup.retention.keep_weekly"]; ok {
			out.KeepWeekly, _ = strconv.Atoi(v)
		}
		if v, ok := values["backup.retention.keep_monthly"]; ok {
			out.KeepMonthly, _ = strconv.Atoi(v)
		}
		if v, ok := values["backup.retention.keep_yearly"]; ok {
			out.KeepYearly, _ = strconv.Atoi(v)
		}
		if v, ok := values["backup.retention.max_total_size"]; ok {
			out.MaxTotalSize = v
		}
		if v, ok := values["backup.hourly_enabled"]; ok {
			out.HourlyEnabled, _ = config.ParseBool(v, false)
		}
	}
	return out, nil
}

// APIBackupSettings reads the retention limits and hourly toggle.
func (h *AdminHandler) APIBackupSettings(w http.ResponseWriter, r *http.Request) {
	s, err := h.readBackupSettings()
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SETTINGS_READ_FAILED", "Could not read backup settings")
		return
	}
	jsonAdminOK(w, s)
}

// APIBackupSettingsPatch validates and saves retention limits and hourly toggle.
func (h *AdminHandler) APIBackupSettingsPatch(w http.ResponseWriter, r *http.Request) {
	var body map[string]json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, backupRequestLimit)).Decode(&body); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid backup settings")
		return
	}
	current, err := h.readBackupSettings()
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SETTINGS_READ_FAILED", "Could not read backup settings")
		return
	}
	values := map[string]string{}
	for key, raw := range body {
		switch key {
		case "max_backups", "keep_weekly", "keep_monthly", "keep_yearly":
			var n int
			if json.Unmarshal(raw, &n) != nil {
				jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", "Retention values must be integers")
				return
			}
			max := 365
			min := 0
			if key == "max_backups" {
				min = 1
			}
			if key == "keep_weekly" {
				max = 52
			}
			if key == "keep_monthly" {
				max = 12
			}
			if key == "keep_yearly" {
				max = 10
			}
			if n < min || n > max {
				jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", "Retention value is outside the allowed range")
				return
			}
			values["backup.retention."+key] = strconv.Itoa(n)
		case "max_total_size":
			var v string
			if json.Unmarshal(raw, &v) != nil || !validBackupSize(v) {
				jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid maximum backup size")
				return
			}
			values["backup.retention.max_total_size"] = v
		case "hourly_enabled":
			var v bool
			if json.Unmarshal(raw, &v) != nil {
				jsonAdminErr(w, http.StatusBadRequest, "VALIDATION_FAILED", "hourly_enabled must be a boolean")
				return
			}
			values["backup.hourly_enabled"] = strconv.FormatBool(v)
		default:
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", "Unknown backup setting")
			return
		}
	}
	_ = current
	admin := h.getAdminFromSession(r)
	actor := "api"
	if admin != nil {
		actor = admin.Username
	}
	for key, value := range values {
		if err := h.store.SetConfigValue(key, value, actor); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SETTINGS_SAVE_FAILED", "Could not save backup settings")
			return
		}
	}
	h.recordAudit(r, adminActorID(r), "admin.backup.settings_updated", "server.backup", "")
	s, err := h.readBackupSettings()
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SETTINGS_READ_FAILED", "Could not read backup settings")
		return
	}
	jsonAdminOK(w, s)
}

func validBackupSize(value string) bool {
	v := strings.TrimSpace(strings.ToUpper(value))
	if v == "0" || v == "FALSE" || v == "NO" || v == "NONE" || v == "DISABLE" || v == "DISABLED" || v == "OFF" {
		return true
	}
	if strings.HasSuffix(v, "%") {
		n, err := strconv.Atoi(strings.TrimSuffix(v, "%"))
		return err == nil && n >= 1 && n <= 100
	}
	if len(v) < 2 {
		return false
	}
	unit := v[len(v)-1]
	if !strings.ContainsRune("KMGT", rune(unit)) {
		return false
	}
	n, err := strconv.ParseUint(v[:len(v)-1], 10, 64)
	return err == nil && n > 0
}

func backupFormHasOnly(values url.Values, allowed ...string) bool {
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, key := range allowed {
		allowedSet[key] = struct{}{}
	}
	for key := range values {
		if _, ok := allowedSet[key]; !ok {
			return false
		}
	}
	return true
}

func (h *AdminHandler) ConfigBackupManagement(w http.ResponseWriter, r *http.Request) {
	settings, err := h.readBackupSettings()
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.load_settings_failed"))
		return
	}
	archives := []string{}
	if dir, dirErr := h.backupDirectory(); dirErr == nil {
		archives, err = backup.ArchivePaths(dir, h.cfg.Paths.Data)
		if err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.list_failed"))
			return
		}
	}
	csrf := template.HTMLEscapeString(csrfToken(r))
	var rows strings.Builder
	var options strings.Builder
	for _, path := range archives {
		info, infoErr := os.Stat(path)
		if infoErr != nil {
			continue
		}
		name := jsonutil.SanitizeText(filepath.Base(path), "")
		escapedName := template.HTMLEscapeString(name)
		size := commonformat.Size(i18n.LangFromContext(r.Context()), uint64(info.Size()))
		_, _ = fmt.Fprintf(&options, `<option value="%s">%s (%s)</option>`, escapedName, escapedName, template.HTMLEscapeString(size))
		deletePath := template.HTMLEscapeString(jsonutil.SanitizeText(h.basePath()+"/backup/"+url.PathEscape(name)+"/delete", "url"))
		_, _ = fmt.Fprintf(&rows, `<tr><td class="break-anywhere">%s</td><td>%s</td><td><form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><label for="backup-delete-%d">Type the backup file name to delete</label><input id="backup-delete-%d" name="confirm" required autocomplete="off" placeholder="%s"><button class="btn btn-danger" type="submit">Delete</button></form></td></tr>`, escapedName, template.HTMLEscapeString(size), deletePath, csrf, len(rows.String()), len(rows.String()), escapedName)
	}
	if options.Len() == 0 {
		options.WriteString(`<option value="" disabled selected>No backups available</option>`)
	}
	if rows.Len() == 0 {
		rows.WriteString(`<tr><td colspan="3">No backups are available.</td></tr>`)
	}
	flash := ""
	switch r.URL.Query().Get("result") {
	case "created":
		flash = i18n.Tr(r, "admin.backup.result_created")
	case "password":
		flash = i18n.Tr(r, "admin.backup.result_password_saved")
	case "password-removed":
		flash = i18n.Tr(r, "admin.backup.result_password_removed")
	case "settings":
		flash = i18n.Tr(r, "admin.backup.result_settings")
	case "test-passed":
		flash = i18n.Tr(r, "admin.backup.result_test_passed")
	case "deleted":
		flash = i18n.Tr(r, "admin.backup.result_deleted")
	case "test-failed":
		flash = i18n.Tr(r, "admin.backup.result_test_failed")
	}
	pageError := ""
	if key, ok := r.Context().Value(backupPageErrorKey{}).(string); ok && key != "" {
		pageError = i18n.Tr(r, key)
	}
	encryptionStatus := i18n.Tr(r, "admin.backup.encryption_status_new")
	removePasswordForm := ""
	if h.cfg.Server.Backup.Encryption.Enabled {
		encryptionStatus = i18n.Tr(r, "admin.backup.encryption_status_enabled")
		if h.cfg.Server.Compliance.IsEnabled() {
			removePasswordForm = `<p>` + template.HTMLEscapeString(i18n.Tr(r, "admin.backup.compliance_remove")) + `</p>`
		} else {
			removePasswordForm = fmt.Sprintf(`<form method="post" action="%s/backup/password/remove"><input type="hidden" name="csrf_token" value="%s"><label for="backup-remove-current-password">Current admin password</label><input id="backup-remove-current-password" name="current_password" type="password" autocomplete="current-password" required><button class="btn btn-danger" type="submit">Remove Encryption Password</button></form>`, h.basePath(), csrf)
		}
	}
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1>
<section class="section-card" aria-labelledby="backup-encryption-title"><h2 id="backup-encryption-title">Backup encryption</h2><p>%s</p><form method="post" action="%s/backup/password">
<input type="hidden" name="csrf_token" value="%s"><label for="backup-current-password">Current admin password</label><input id="backup-current-password" name="current_password" type="password" autocomplete="current-password" required>
<label for="backup-password">New backup password</label><input id="backup-password" name="password" type="password" autocomplete="new-password" required>
<label for="backup-confirm-password">Confirm new backup password</label><input id="backup-confirm-password" name="confirm_password" type="password" autocomplete="new-password" required>
<button class="btn btn-secondary" type="submit">Save Encryption Password</button></form>%s</section>
<section class="section-card" aria-labelledby="backup-retention-title"><h2 id="backup-retention-title">Backup retention and hourly schedule</h2><form method="post" action="%s/backup">
<input type="hidden" name="csrf_token" value="%s"><label for="backup-max">Daily full backups to keep</label><input id="backup-max" name="max_backups" type="number" min="1" max="365" value="%d" required>
<label for="backup-weekly">Weekly backups to keep</label><input id="backup-weekly" name="keep_weekly" type="number" min="0" max="52" value="%d" required>
<label for="backup-monthly">Monthly backups to keep</label><input id="backup-monthly" name="keep_monthly" type="number" min="0" max="12" value="%d" required>
<label for="backup-yearly">Yearly backups to keep</label><input id="backup-yearly" name="keep_yearly" type="number" min="0" max="10" value="%d" required>
<label for="backup-size">Maximum total backup size (for example 10%% or 50G)</label><input id="backup-size" name="max_total_size" value="%s" required>
<input type="hidden" name="hourly_enabled" value="0"><label><input type="checkbox" name="hourly_enabled" value="1"%s> Enable hourly incremental backups</label>
<button class="btn btn-primary" type="submit">Save Settings</button></form></section>
<section class="section-card" aria-labelledby="manual-backup-title"><h2 id="manual-backup-title">Manual backup</h2><form method="post" action="%s/backup"><input type="hidden" name="csrf_token" value="%s"><label for="backup-one-time-password">Optional archive password</label><input id="backup-one-time-password" name="password" type="password" autocomplete="new-password"><button class="btn btn-primary" type="submit">Create Backup Now</button></form></section>
<section class="section-card" aria-labelledby="available-backups-title"><h2 id="available-backups-title">Available backups</h2><div class="table-wrapper"><table><thead><tr><th scope="col">File</th><th scope="col">Bytes</th><th scope="col">Delete</th></tr></thead><tbody>%s</tbody></table></div>
<form method="post" action="%s/backup/test"><input type="hidden" name="csrf_token" value="%s"><label for="backup-test-file">Backup file to verify</label><select id="backup-test-file" name="backup_file" required>%s</select><label for="backup-test-password">Archive password (encrypted backups)</label><input id="backup-test-password" name="password" type="password" autocomplete="current-password"><button class="btn btn-secondary" type="submit">Test Backup</button></form></section>
<section class="section-card" aria-labelledby="restore-backup-title"><h2 id="restore-backup-title">Restore</h2><p class="warn">Restoring replaces the current configuration and data.</p><form method="post" action="%s/backup/restore"><input type="hidden" name="csrf_token" value="%s"><label for="backup-restore-file">Backup file</label><select id="backup-restore-file" name="backup_file" required>%s</select><label for="backup-restore-password">Archive password (encrypted backups)</label><input id="backup-restore-password" name="password" type="password" autocomplete="current-password"><label for="backup-scheduled-password">New scheduled-backup password (encrypted archives)</label><input id="backup-scheduled-password" name="scheduled_backup_password" type="password" autocomplete="new-password"><label for="backup-restore-confirm">Type RESTORE to confirm</label><input id="backup-restore-confirm" name="confirm" required autocomplete="off"><button class="btn btn-danger" type="submit">Restore Backup</button></form></section>`,
		template.HTMLEscapeString(i18n.Tr(r, "admin.backup.title")), template.HTMLEscapeString(encryptionStatus), h.basePath(), csrf, removePasswordForm,
		h.basePath(), csrf, settings.MaxBackups, settings.KeepWeekly, settings.KeepMonthly, settings.KeepYearly, template.HTMLEscapeString(jsonutil.SanitizeText(settings.MaxTotalSize, "message")), map[bool]string{true: " checked", false: ""}[settings.HourlyEnabled],
		h.basePath(), csrf, rows.String(), h.basePath(), csrf, options.String(), h.basePath(), csrf, options.String())
	h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", template.HTML(localizeAdminHeadings(r, content)), flash, pageError)
}

func (h *AdminHandler) renderBackupPageError(w http.ResponseWriter, r *http.Request, status int, messageKey string) {
	w.WriteHeader(status)
	r = r.WithContext(context.WithValue(r.Context(), backupPageErrorKey{}, messageKey))
	h.ConfigBackupManagement(w, r)
}

func (h *AdminHandler) ConfigBackupPassword(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		h.renderBackupPageError(w, r, http.StatusForbidden, "errors.forbidden")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, backupRequestLimit)
	if err := r.ParseForm(); err != nil || !backupFormHasOnly(r.PostForm, "csrf_token", "current_password", "password", "confirm_password") {
		h.renderBackupPageError(w, r, http.StatusUnprocessableEntity, "admin.backup.invalid_request")
		return
	}
	password := r.FormValue("password")
	if h.authService.VerifyAdminPassword(r.Context(), admin.ID, r.FormValue("current_password")) != nil {
		h.renderBackupPageError(w, r, http.StatusForbidden, "admin.backup.admin_password_invalid")
		return
	}
	if password == "" || password != r.FormValue("confirm_password") {
		h.renderBackupPageError(w, r, http.StatusUnprocessableEntity, "admin.backup.password_confirmation_invalid")
		return
	}
	key, err := h.authKey()
	if err != nil {
		h.renderBackupPageError(w, r, http.StatusInternalServerError, "admin.backup.encryption_unavailable_save")
		return
	}
	encrypted, err := config.EncryptSecretValue(key, password)
	if err != nil {
		h.renderBackupPageError(w, r, http.StatusInternalServerError, "admin.backup.encrypt_password_failed")
		return
	}
	if err := config.SetSecretValue(h.configDir, "backup.encryption.password", encrypted); err != nil {
		h.renderBackupPageError(w, r, http.StatusInternalServerError, "admin.backup.save_password_failed")
		return
	}
	h.cfg.Server.Backup.Encryption.Enabled = true
	h.cfg.Backup = h.cfg.Server.Backup
	h.recordAudit(r, &admin.ID, "admin.backup.password_changed", "backup encryption", "backup password updated")
	http.Redirect(w, r, h.basePath()+"/backup?result=password", http.StatusSeeOther)
}

// ConfigBackupPasswordRemove removes scheduled-backup encryption after the
// current administrator has reauthenticated.
func (h *AdminHandler) ConfigBackupPasswordRemove(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		h.renderBackupPageError(w, r, http.StatusForbidden, "errors.forbidden")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, backupRequestLimit)
	if err := r.ParseForm(); err != nil || !backupFormHasOnly(r.PostForm, "csrf_token", "current_password") {
		h.renderBackupPageError(w, r, http.StatusUnprocessableEntity, "admin.backup.invalid_request")
		return
	}
	if h.cfg.Server.Compliance.IsEnabled() {
		h.renderBackupPageError(w, r, http.StatusConflict, "admin.backup.compliance_remove")
		return
	}
	if h.authService.VerifyAdminPassword(r.Context(), admin.ID, r.FormValue("current_password")) != nil {
		h.renderBackupPageError(w, r, http.StatusForbidden, "admin.backup.admin_password_invalid")
		return
	}
	_, found, err := config.GetSecretValue(h.configDir, "backup.encryption.password")
	if err != nil {
		h.renderBackupPageError(w, r, http.StatusInternalServerError, "admin.backup.read_encryption_failed")
		return
	}
	if found {
		if err := config.RemoveSecretValue(h.configDir, "backup.encryption.password"); err != nil {
			h.renderBackupPageError(w, r, http.StatusInternalServerError, "admin.backup.remove_password_failed")
			return
		}
	}
	h.cfg.Server.Backup.Encryption.Enabled = false
	h.cfg.Backup = h.cfg.Server.Backup
	h.recordAudit(r, &admin.ID, "admin.backup.password_removed", "backup encryption", "backup password removed")
	http.Redirect(w, r, h.basePath()+"/backup?result=password-removed", http.StatusSeeOther)
}

// ConfigBackupPost distinguishes backup creation from settings updates by the password field.
func (h *AdminHandler) ConfigBackupPost(w http.ResponseWriter, r *http.Request) {
	if h.getAdminFromSession(r) == nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, backupRequestLimit)
	if err := r.ParseForm(); err != nil {
		h.ConfigBackupSettings(w, r)
		return
	}
	if _, hasPasswordField := r.PostForm["password"]; hasPasswordField {
		h.ConfigBackupCreate(w, r)
		return
	}
	h.ConfigBackupSettings(w, r)
}

func (h *AdminHandler) ConfigBackupCreate(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, backupRequestLimit)
	if err := r.ParseForm(); err != nil || !backupFormHasOnly(r.PostForm, "csrf_token", "password") {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.invalid_request"))
		return
	}
	password := r.FormValue("password")
	if password == "" && h.cfg.Server.Backup.Encryption.Enabled {
		storedPassword, found, err := config.GetSecretValue(h.configDir, "backup.encryption.password")
		if err != nil || !found || storedPassword == "" {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.encryption_password_unavailable"))
			return
		}
		key, err := h.authKey()
		if err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.encryption_unavailable_create"))
			return
		}
		password, err = config.DecryptSecretValue(key, storedPassword)
		if err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.decrypt_password_failed"))
			return
		}
	}
	backupDir, err := h.backupDirectory()
	if err != nil {
		h.recordBackupFailure(r, err)
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.directory_unavailable"))
		return
	}
	backupName := "caslink_backup_" + time.Now().UTC().Format("2006-01-02_150405") + ".tar.gz"
	backupPath := filepath.Join(backupDir, backupName)
	if password != "" {
		backupPath += ".enc"
	}
	secrets, err := h.backupAppSecrets()
	if err != nil {
		h.recordBackupFailure(r, err)
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.secrets_unavailable"))
		return
	}
	if err := backup.RunBackup(h.configDir, h.cfg.Paths.Data, backupDir, backupPath, backup.Options{TempDir: h.cfg.Paths.TemporaryDirectory(), Password: password, ComplianceRequired: h.cfg.Server.Compliance.IsEnabled(), CreatedBy: admin.Username, AppVersion: h.version, DiskThreshold: h.cfg.Server.Maintenance.Cleanup.DiskThreshold, AppSecrets: secrets}); err != nil {
		h.recordBackupFailure(r, err)
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.create_failed"))
		return
	}
	info, err := os.Stat(backupPath)
	if err != nil {
		h.recordBackupFailure(r, err)
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.created_backup_missing"))
		return
	}
	details := fmt.Sprintf("filename=%s;size=%d;encrypted=%t;verification=passed;created_by=%s", filepath.Base(backupPath), info.Size(), password != "", admin.Username)
	h.recordAudit(r, &admin.ID, "backup.created", "backup:"+filepath.Base(backupPath), details)
	http.Redirect(w, r, h.basePath()+"/backup?result=created", http.StatusSeeOther)
}

func (h *AdminHandler) ConfigBackupSettings(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, backupRequestLimit)
	if err := r.ParseForm(); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.invalid_settings"))
		return
	}
	for key := range r.PostForm {
		if key != "csrf_token" && key != "max_backups" && key != "keep_weekly" && key != "keep_monthly" && key != "keep_yearly" && key != "max_total_size" && key != "hourly_enabled" {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.unknown_setting"))
			return
		}
	}
	values := map[string]string{}
	for _, key := range []string{"max_backups", "keep_weekly", "keep_monthly", "keep_yearly"} {
		n, err := strconv.Atoi(r.FormValue(key))
		min, max := 0, 365
		if key == "max_backups" {
			min = 1
		}
		if key == "keep_weekly" {
			max = 52
		}
		if key == "keep_monthly" {
			max = 12
		}
		if key == "keep_yearly" {
			max = 10
		}
		if err != nil || n < min || n > max {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.retention_invalid"))
			return
		}
		values["backup.retention."+key] = strconv.Itoa(n)
	}
	maxTotalSize := r.FormValue("max_total_size")
	if !validBackupSize(maxTotalSize) {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.maximum_size_invalid"))
		return
	}
	values["backup.retention.max_total_size"] = maxTotalSize
	hourlyValues := r.PostForm["hourly_enabled"]
	hourlyEnabled := false
	for _, value := range hourlyValues {
		if value != "0" && value != "1" {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.hourly_setting_invalid"))
			return
		}
		hourlyEnabled = hourlyEnabled || value == "1"
	}
	values["backup.hourly_enabled"] = strconv.FormatBool(hourlyEnabled)
	if h.scheduler != nil {
		if err := h.scheduler.SetTaskEnabled(r.Context(), "backup_hourly", hourlyEnabled); err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.hourly_schedule_failed"))
			return
		}
	}
	for key, value := range values {
		if err := h.store.SetConfigValue(key, value, admin.Username); err != nil {
			h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.save_settings_failed"))
			return
		}
	}
	h.recordAudit(r, &admin.ID, "admin.backup.settings_updated", "server.backup", "")
	http.Redirect(w, r, h.basePath()+"/backup?result=settings", http.StatusSeeOther)
}

func (h *AdminHandler) ConfigBackupTest(w http.ResponseWriter, r *http.Request) {
	if h.getAdminFromSession(r) == nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, backupRequestLimit)
	if err := r.ParseForm(); err != nil || !backupFormHasOnly(r.PostForm, "csrf_token", "backup_file", "password") {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.invalid_request"))
		return
	}
	name := r.FormValue("backup_file")
	if _, err := h.backupPath(name); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.backup_not_found"))
		return
	}
	password := r.FormValue("password")
	limits := backup.RestoreLimitsFromValues(h.cfg.Server.Restore.MaxArchiveSize, h.cfg.Server.Restore.MaxExpandedSize, h.cfg.Server.Restore.MaxFiles, h.cfg.Server.Restore.MaxPathLength)
	_, verified := h.verifyBackupRestoreSet(password, limits)
	if !verified {
		h.recordBackupFailure(r, errors.New("backup restore set verification failed"))
		http.Redirect(w, r, h.basePath()+"/backup?result=test-failed", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, h.basePath()+"/backup?result=test-passed", http.StatusSeeOther)
}

func (h *AdminHandler) ConfigBackupDelete(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, backupRequestLimit)
	if err := r.ParseForm(); err != nil || !backupFormHasOnly(r.PostForm, "csrf_token", "confirm") {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.invalid_request"))
		return
	}
	name := chi.URLParam(r, "id")
	if r.FormValue("confirm") != name {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.delete_name_mismatch"))
		return
	}
	path, err := h.backupPath(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	dependents, err := backup.DependentIncrementals(filepath.Dir(path), name)
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.dependency_check_failed"))
		return
	}
	if len(dependents) > 0 {
		details := "dependents=" + strings.Join(dependents, ",") + ";reason=retained_incremental_base"
		h.recordAudit(r, &admin.ID, "backup.delete_rejected", "backup:"+name, details)
		w.WriteHeader(http.StatusConflict)
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.delete_incremental_first"))
		return
	}
	if err := os.Remove(path); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.backup"), "/backup", "", "", i18n.Tr(r, "admin.backup.delete_failed"))
		return
	}
	_ = os.Remove(path + ".manifest.json")
	h.recordAudit(r, &admin.ID, "backup.deleted", "backup:"+name, "filename="+name+";deleted_by="+admin.Username)
	http.Redirect(w, r, h.basePath()+"/backup?result=deleted", http.StatusSeeOther)
}
