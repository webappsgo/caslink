package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/webappsgo/caslink/src/backup"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

func backupRequestWithID(id string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/backup/"+id, nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", id)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

func backupArchiveEntries(entries []os.DirEntry) []os.DirEntry {
	archives := make([]os.DirEntry, 0, len(entries))
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tar.gz") || strings.HasSuffix(entry.Name(), ".tar.gz.enc") {
			archives = append(archives, entry)
		}
	}
	return archives
}

func TestAPIBackupDetailRejectsTraversal(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Paths.Backup = t.TempDir()
	w := httptest.NewRecorder()
	h.APIBackupDetail(w, backupRequestWithID("..%2foutside.tar.gz"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("traversal status = %d, want %d", w.Code, http.StatusNotFound)
	}
}

func TestAPIBackupListOnlyIncludesRegularArchiveFiles(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	dir := t.TempDir()
	h.cfg.Paths.Backup = dir
	if err := os.WriteFile(filepath.Join(dir, "caslink_backup_2026-11-29.tar.gz"), []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignore"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "notes.txt"), filepath.Join(dir, "linked.tar.gz")); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.APIBackupList(w, httptest.NewRequest(http.MethodGet, "/backup", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "caslink_backup_2026-11-29.tar.gz") || strings.Contains(w.Body.String(), "linked.tar.gz") || strings.Contains(w.Body.String(), "notes.txt") {
		t.Fatalf("unexpected backup list response: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestAPIBackupDeleteProtectsIncrementalBaseAndAuditsRejection(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	configDir, dataDir, backupDir := h.configDir, t.TempDir(), t.TempDir()
	h.cfg.Paths.Backup = backupDir
	h.cfg.Paths.Data = dataDir
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseName := "caslink_backup_2000-01-01.tar.gz"
	options := backup.Options{DiskThreshold: 100}
	if err := backup.RunBackup(configDir, dataDir, backupDir, filepath.Join(backupDir, baseName), options); err != nil {
		t.Fatalf("create base backup: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {changed: true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := backup.RunDailyBackup(configDir, dataDir, backupDir, options); err != nil {
		t.Fatalf("create incremental and next full: %v", err)
	}

	request := backupRequestWithID(baseName)
	request.Method = http.MethodDelete
	response := httptest.NewRecorder()
	h.APIBackupDelete(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "BACKUP_BASE_IN_USE") {
		t.Fatalf("delete protected base status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := os.Stat(filepath.Join(backupDir, baseName)); err != nil {
		t.Fatalf("protected base was removed: %v", err)
	}
	var action, details string
	if err := st.ServerDB.QueryRow(`SELECT action, details FROM audit_log WHERE action='backup.delete_rejected' ORDER BY id DESC LIMIT 1`).Scan(&action, &details); err != nil {
		t.Fatalf("read deletion rejection audit event: %v", err)
	}
	if action != "backup.delete_rejected" || !strings.Contains(details, "caslink-daily.tar.gz") {
		t.Fatalf("unexpected rejection audit event: action=%q details=%q", action, details)
	}

	for _, name := range []string{"caslink-daily.tar.gz", baseName} {
		request = backupRequestWithID(name)
		request.Method = http.MethodDelete
		response = httptest.NewRecorder()
		h.APIBackupDelete(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("delete %s status=%d body=%s", name, response.Code, response.Body.String())
		}
	}
	var deletedEvents int
	if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='backup.deleted'`).Scan(&deletedEvents); err != nil {
		t.Fatal(err)
	}
	if deletedEvents != 2 {
		t.Errorf("successful backup deletions logged %d events, want 2", deletedEvents)
	}
}

func TestAPIBackupCreateAuditsVerifiedMetadata(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	configDir, dataDir, backupDir := h.configDir, t.TempDir(), t.TempDir()
	h.cfg.Paths.Cache = filepath.Join(t.TempDir(), "cache")
	if err := os.MkdirAll(filepath.Join(h.cfg.Paths.Cache, "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	h.cfg.Paths.Data = dataDir
	h.cfg.Paths.Backup = backupDir
	h.cfg.Server.Maintenance.Cleanup.DiskThreshold = 100
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.Exec(`INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, "api_backup_secret", "sensitive-value", 4, "2026-12-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	h.APIBackupCreate(response, httptest.NewRequest(http.MethodPost, "/backup", strings.NewReader(`{}`)))
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"verified": true`) {
		var failure string
		_ = st.ServerDB.QueryRow(`SELECT details FROM audit_log WHERE action IN ('backup.failed','backup.skipped_disk_full') ORDER BY id DESC LIMIT 1`).Scan(&failure)
		t.Fatalf("backup create status=%d body=%s failure=%s", response.Code, response.Body.String(), failure)
	}
	entries, err := os.ReadDir(backupDir)
	archives := backupArchiveEntries(entries)
	if err != nil || len(archives) != 1 {
		t.Fatalf("backup archives=%d err=%v", len(archives), err)
	}
	secrets, err := backup.ReadAppSecrets(filepath.Join(backupDir, archives[0].Name()), "")
	if err != nil || secrets["api_backup_secret"].Value != "sensitive-value" {
		t.Fatalf("API backup application secret=%+v err=%v", secrets["api_backup_secret"], err)
	}
	var action, resource, details string
	if err := st.ServerDB.QueryRow(`SELECT action, target_type || ':' || target_id, details FROM audit_log WHERE action='backup.created' ORDER BY id DESC LIMIT 1`).Scan(&action, &resource, &details); err != nil {
		t.Fatalf("read backup creation audit event: %v", err)
	}
	for _, want := range []string{"filename=caslink_backup_", "size=", "encrypted=false", "verification=passed", "created_by=administrator"} {
		if !strings.Contains(details, want) {
			t.Errorf("backup creation audit details %q missing %q", details, want)
		}
	}
	if action != "backup.created" || !strings.HasPrefix(resource, "backup:caslink_backup_") {
		t.Errorf("unexpected backup creation audit event: action=%q resource=%q", action, resource)
	}
}

func TestAPIBackupRestoreRequiresAndPassesScheduledPassword(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	dir := t.TempDir()
	h.cfg.Paths.Backup = dir
	secrets := map[string]backup.AppSecret{
		"installation_secret": {Value: "installation", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		"cookie_signing_key":  {Value: "cookie", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
		"csrf_token_secret":   {Value: "csrf", Version: 1, UpdatedAt: "2026-12-01T00:00:00Z"},
	}
	archive := filepath.Join(dir, "encrypted.tar.gz.enc")
	if err := backup.RunBackup(t.TempDir(), t.TempDir(), dir, archive, backup.Options{Password: "archive-password", AppSecrets: secrets, DiskThreshold: 100}); err != nil {
		t.Fatalf("create encrypted restore fixture: %v", err)
	}
	requestBody := `{"backup_file":"encrypted.tar.gz.enc","password":"archive-password","confirm":"RESTORE"}`
	request := httptest.NewRequest(http.MethodPost, "/backup/restore", strings.NewReader(requestBody))
	request = request.WithContext(WithBackupRestoreCallback(request.Context(), func(context.Context, string, string, string) error {
		t.Fatal("restore callback ran without a scheduled-backup password")
		return nil
	}))
	response := httptest.NewRecorder()
	h.APIBackupRestore(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "SCHEDULED_BACKUP_PASSWORD_REQUIRED") {
		t.Fatalf("missing scheduled password response=%d body=%s", response.Code, response.Body.String())
	}

	called := false
	requestBody = `{"backup_file":"encrypted.tar.gz.enc","password":"archive-password","scheduled_backup_password":"future-password","confirm":"RESTORE"}`
	request = httptest.NewRequest(http.MethodPost, "/backup/restore", strings.NewReader(requestBody))
	request = request.WithContext(WithBackupRestoreCallback(request.Context(), func(_ context.Context, path, archivePassword, scheduledPassword string) error {
		called = true
		if path != archive || archivePassword != "archive-password" || scheduledPassword != "future-password" {
			t.Fatalf("restore callback args path-match=%t archive-password-set=%t scheduled-password-set=%t", path == archive, archivePassword != "", scheduledPassword != "")
		}
		return nil
	}))
	response = httptest.NewRecorder()
	h.APIBackupRestore(response, request)
	if response.Code != http.StatusAccepted || !called {
		t.Fatalf("restore response=%d callback=%t body=%s", response.Code, called, response.Body.String())
	}
}

func TestAPIBackupTestValidatesEncryptedPasswordAndVerifiesArchive(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	dir := t.TempDir()
	h.cfg.Paths.Backup = dir
	archive := filepath.Join(dir, "caslink_backup_2026-12-02.tar.gz")
	configDir, dataDir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := backup.RunBackup(configDir, dataDir, dir, archive, backup.Options{DiskThreshold: 100}); err != nil {
		t.Fatal(err)
	}
	if err := backup.RunDailyBackup(configDir, dataDir, dir, backup.Options{DiskThreshold: 100}); err != nil {
		t.Fatal(err)
	}
	if err := backup.RunHourlyBackup(configDir, dataDir, dir, backup.Options{DiskThreshold: 100}); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"backup_file": filepath.Base(archive)})
	w := httptest.NewRecorder()
	h.APIBackupTest(w, httptest.NewRequest(http.MethodPost, "/backup/test", strings.NewReader(string(body))))
	responseJSON := compactJSONForTest(t, w.Body.String())
	if w.Code != http.StatusOK || !strings.Contains(responseJSON, `"verified":true`) || !strings.Contains(responseJSON, `"file":"caslink-daily.tar.gz","verified":true`) || !strings.Contains(responseJSON, `"file":"caslink-hourly.tar.gz","verified":true`) {
		t.Fatalf("valid archive verification = %d %s", w.Code, w.Body.String())
	}
	body, _ = json.Marshal(map[string]string{"backup_file": "encrypted.tar.gz.enc"})
	w = httptest.NewRecorder()
	h.APIBackupTest(w, httptest.NewRequest(http.MethodPost, "/backup/test", strings.NewReader(string(body))))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing encrypted archive status = %d, want not found", w.Code)
	}
}

func TestValidBackupSize(t *testing.T) {
	for _, value := range []string{"0", "false", "10%", "50G", "100%"} {
		if !validBackupSize(value) {
			t.Errorf("validBackupSize(%q) = false", value)
		}
	}
	for _, value := range []string{"101%", "-1", "1Q", "garbage"} {
		if validBackupSize(value) {
			t.Errorf("validBackupSize(%q) = true", value)
		}
	}
}

func TestReadBackupSettingsUsesApplicationBooleanGrammar(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	if err := st.SetConfigValue("backup.hourly_enabled", "yes", "test"); err != nil {
		t.Fatal(err)
	}
	settings, err := h.readBackupSettings()
	if err != nil {
		t.Fatalf("readBackupSettings() error = %v", err)
	}
	if !settings.HourlyEnabled {
		t.Fatal("readBackupSettings() did not parse the configured truthy value")
	}
}

func TestConfigBackupManagementRendersDeclaredNoJSPActions(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	h.cfg.Paths.Backup = t.TempDir()
	if err := os.WriteFile(filepath.Join(h.cfg.Paths.Backup, "caslink_backup_2026-12-02.tar.gz"), []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.cfg.Paths.Backup, "caslink_backup_10.0.0.1.tar.gz"), []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/backup", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigBackupManagement(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("backup page status=%d body=%s", response.Code, response.Body.String())
	}
	for _, want := range []string{
		`7 bytes`,
		`action="/server/admin/backup/password"`, `name="current_password"`, `name="confirm_password"`,
		`action="/server/admin/backup"`, `name="max_backups"`, `name="hourly_enabled"`,
		`action="/server/admin/backup/test"`, `name="backup_file"`, `name="password"`,
		`action="/server/admin/backup/caslink_backup_2026-12-02.tar.gz/delete"`,
		`action="/server/admin/backup/restore"`, `name="csrf_token"`,
		`aria-labelledby="backup-encryption-title"`, `aria-labelledby="backup-retention-title"`,
		`aria-labelledby="manual-backup-title"`, `aria-labelledby="available-backups-title"`, `aria-labelledby="restore-backup-title"`,
	} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("backup page missing %q", want)
		}
	}
	if strings.Contains(response.Body.String(), `class="card"`) {
		t.Error("backup page contains legacy unlabelled card markup")
	}
	if strings.Contains(response.Body.String(), "10.0.0.1") || !strings.Contains(response.Body.String(), "[redacted].tar.gz") {
		t.Error("backup page did not sanitize the internal address in a file name")
	}
}

func TestConfigBackupManagementLocalizesAllLocalesContentAndFlash(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	h.cfg.Paths.Backup = t.TempDir()
	cookie := seedAdminSession(t, h, auth)
	for _, lang := range i18n.SupportedLanguages() {
		request := httptest.NewRequest(http.MethodGet, "/server/admin/backup?lang="+url.QueryEscape(lang)+"&result=created", nil)
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigBackupManagement)).ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("backup page language=%s status=%d body=%s", lang, response.Code, response.Body.String())
		}
		for _, key := range []string{
			"admin.backup.title", "admin.backup.encryption_title", "admin.backup.available_title",
			"admin.backup.file_to_verify", "admin.backup.result_created",
		} {
			want := i18n.T(lang, key)
			if !strings.Contains(response.Body.String(), want) {
				t.Errorf("backup page language=%s missing %s (%q)", lang, key, want)
			}
		}
		invalidRequest := httptest.NewRequest(http.MethodPost, "/server/admin/backup/password?lang="+url.QueryEscape(lang), strings.NewReader("unexpected=value"))
		invalidRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		invalidRequest.AddCookie(cookie)
		invalidResponse := httptest.NewRecorder()
		i18n.LanguageMiddleware(http.HandlerFunc(h.ConfigBackupPassword)).ServeHTTP(invalidResponse, invalidRequest)
		invalidMessage := i18n.T(lang, "admin.backup.invalid_request")
		if invalidResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(invalidResponse.Body.String(), invalidMessage) || !strings.Contains(invalidResponse.Body.String(), i18n.T(lang, "admin.backup.encryption_title")) {
			t.Errorf("backup password error language=%s missing %q: %s", lang, invalidMessage, invalidResponse.Body.String())
		}
		if lang == "es" {
			for _, untranslated := range []string{"Backup encryption", "Available backups", "Backup file to verify", "Backup created and verified."} {
				if strings.Contains(response.Body.String(), untranslated) {
					t.Errorf("Spanish backup page contains untranslated text %q", untranslated)
				}
			}
		}
	}
}

func TestConfigBackupPasswordRequiresCurrentPasswordAndStoresEncryptedValue(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	h.cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	currentPassword := uuid.NewString() + "A1!"
	cookie := seedAdminSessionWithPassword(t, h, auth, currentPassword)
	bad := url.Values{"current_password": {"wrong-password"}, "password": {"archive-password"}, "confirm_password": {"archive-password"}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/backup/password", strings.NewReader(bad.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigBackupPassword(response, request)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), i18n.T("en", "admin.backup.admin_password_invalid")) || !strings.Contains(response.Body.String(), "Backup encryption") {
		t.Fatalf("backup password refusal without the current admin password: status=%d body=%s", response.Code, response.Body.String())
	}
	mismatch := url.Values{"current_password": {currentPassword}, "password": {"archive-password"}, "confirm_password": {"different-password"}}
	request = httptest.NewRequest(http.MethodPost, "/server/admin/backup/password", strings.NewReader(mismatch.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	h.ConfigBackupPassword(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), i18n.T("en", "admin.backup.password_confirmation_invalid")) || !strings.Contains(response.Body.String(), "Backup encryption") {
		t.Fatalf("mismatched backup password confirmation: status=%d body=%s", response.Code, response.Body.String())
	}
	if _, found, err := config.GetSecretValue(h.configDir, "backup.encryption.password"); err != nil || found {
		t.Fatalf("mismatched confirmation changed the backup secret: found=%v err=%v", found, err)
	}
	ok := url.Values{"current_password": {currentPassword}, "password": {"archive-password"}, "confirm_password": {"archive-password"}}
	request = httptest.NewRequest(http.MethodPost, "/server/admin/backup/password", strings.NewReader(ok.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	h.ConfigBackupPassword(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/backup?result=password" {
		t.Fatalf("password save status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	stored, found, err := config.GetSecretValue(h.configDir, "backup.encryption.password")
	if err != nil || !found || !strings.HasPrefix(stored, "enc:v1:") || strings.Contains(stored, "archive-password") {
		t.Fatalf("backup secret found=%t value-encrypted=%t err=%v", found, strings.HasPrefix(stored, "enc:v1:"), err)
	}
}

func TestConfigBackupPasswordRemoveReauthenticatesAndRemovesSecret(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	currentPassword := uuid.NewString() + "A1!"
	cookie := seedAdminSessionWithPassword(t, h, auth, currentPassword)
	h.cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	if err := config.SetSecretValue(h.configDir, "backup.encryption.password", "enc:v1:stored-value"); err != nil {
		t.Fatal(err)
	}
	h.cfg.Server.Backup.Encryption.Enabled = true
	badForm := url.Values{"current_password": {"wrong-password"}}
	badRequest := httptest.NewRequest(http.MethodPost, "/server/admin/backup/password/remove", strings.NewReader(badForm.Encode()))
	badRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badRequest.AddCookie(cookie)
	badResponse := httptest.NewRecorder()
	h.ConfigBackupPasswordRemove(badResponse, badRequest)
	if badResponse.Code != http.StatusForbidden || !strings.Contains(badResponse.Body.String(), i18n.T("en", "admin.backup.admin_password_invalid")) || !strings.Contains(badResponse.Body.String(), "Backup encryption") {
		t.Fatalf("invalid current password refusal: status=%d body=%s", badResponse.Code, badResponse.Body.String())
	}
	if !h.cfg.Server.Backup.Encryption.Enabled {
		t.Fatal("invalid current password refusal changed backup encryption state")
	}
	if _, found, err := config.GetSecretValue(h.configDir, "backup.encryption.password"); err != nil || !found {
		t.Fatalf("invalid current password refusal changed the stored backup secret: found=%v err=%v", found, err)
	}
	form := url.Values{"current_password": {currentPassword}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/backup/password/remove", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigBackupPasswordRemove(response, request)
	if response.Code != http.StatusSeeOther || h.cfg.Server.Backup.Encryption.Enabled {
		t.Fatalf("remove status=%d enabled=%v body=%s", response.Code, h.cfg.Server.Backup.Encryption.Enabled, response.Body.String())
	}
	if _, found, err := config.GetSecretValue(h.configDir, "backup.encryption.password"); err != nil || found {
		t.Fatalf("backup password remains found=%v err=%v", found, err)
	}

	if err := config.SetSecretValue(h.configDir, "backup.encryption.password", "enc:v1:stored-value"); err != nil {
		t.Fatal(err)
	}
	h.cfg.Server.Backup.Encryption.Enabled = true
	h.cfg.Server.Compliance.SOC2 = true
	request = httptest.NewRequest(http.MethodPost, "/server/admin/backup/password/remove", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	h.ConfigBackupPasswordRemove(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), i18n.T("en", "admin.backup.compliance_remove")) || !strings.Contains(response.Body.String(), "Backup encryption") || strings.Contains(response.Body.String(), `"ok":false`) {
		t.Fatalf("compliance removal status=%d body=%s", response.Code, response.Body.String())
	}
	if !h.cfg.Server.Backup.Encryption.Enabled {
		t.Fatal("compliance refusal changed the in-memory backup encryption state")
	}
	if _, found, err := config.GetSecretValue(h.configDir, "backup.encryption.password"); err != nil || !found {
		t.Fatalf("compliance refusal changed the stored backup secret: found=%v err=%v", found, err)
	}
}

func TestConfigBackupSettingsValidatesAndPersistsValues(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	form := url.Values{"max_backups": {"3"}, "keep_weekly": {"2"}, "keep_monthly": {"4"}, "keep_yearly": {"1"}, "max_total_size": {"25%"}, "hourly_enabled": {"0", "1"}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/backup", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigBackupPost(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/backup?result=settings" {
		t.Fatalf("settings status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	settings, err := h.readBackupSettings()
	if err != nil || settings.MaxBackups != 3 || settings.KeepWeekly != 2 || settings.KeepMonthly != 4 || settings.KeepYearly != 1 || settings.MaxTotalSize != "25%" || !settings.HourlyEnabled {
		t.Fatalf("saved settings=%+v err=%v", settings, err)
	}
	var updatedBy string
	if err := st.ServerDB.QueryRow(`SELECT updated_by FROM config WHERE key='backup.retention.max_backups'`).Scan(&updatedBy); err != nil || updatedBy != "steward" {
		t.Fatalf("settings updated_by=%q err=%v", updatedBy, err)
	}
}

func TestConfigBackupPostRoutesPasswordFormToBackupCreation(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	form := url.Values{"password": {"archive-secret"}, "unexpected": {"value"}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/backup", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigBackupPost(response, request)
	if !strings.Contains(response.Body.String(), i18n.T("en", "admin.backup.invalid_request")) {
		t.Fatalf("password form did not reach backup creation validation: %s", response.Body.String())
	}
}

func TestConfigBackupTestAndTypedDeleteActions(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	configDir, dataDir, backupDir := t.TempDir(), t.TempDir(), t.TempDir()
	h.cfg.Paths.Backup = backupDir
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	name := "caslink_backup_2026-12-02.tar.gz"
	archive := filepath.Join(backupDir, name)
	if err := backup.RunBackup(configDir, dataDir, backupDir, archive, backup.Options{DiskThreshold: 100}); err != nil {
		t.Fatal(err)
	}
	cookie := seedAdminSession(t, h, auth)
	form := url.Values{"backup_file": {name}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/backup/test", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.ConfigBackupTest(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/backup?result=test-passed" {
		t.Fatalf("test status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	form = url.Values{"confirm": {name}}
	request = withChiParam(httptest.NewRequest(http.MethodPost, "/server/admin/backup/"+name+"/delete", strings.NewReader(form.Encode())), "id", name)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	h.ConfigBackupDelete(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/admin/backup?result=deleted" {
		t.Fatalf("delete status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if _, err := os.Stat(archive); !os.IsNotExist(err) {
		t.Fatalf("archive remains after delete: err=%v", err)
	}
}
