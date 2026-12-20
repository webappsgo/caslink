package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/i18n"
)

func withLogParam(r *http.Request, key, value string) *http.Request {
	routeCtx := chi.NewRouteContext()
	routeCtx.URLParams.Add(key, value)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeCtx))
}

func TestAuditStatCardsUseLocaleGroupedCounts(t *testing.T) {
	body := auditStatCards("en", map[string]int{"login": 12847}, map[string]int{"info": 12847})
	if !strings.Contains(body, "12,847") {
		t.Fatalf("audit statistics did not localize counts: %s", body)
	}
}

func TestAdminLogSettingsFormUsesFlexibleBooleanValues(t *testing.T) {
	page := AdminLogSettingsPageData{}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/logs/settings", nil)
	request.Form = url.Values{
		"log.compress":               {"yes"},
		"log.syslog.enabled":         {"on"},
		"log.syslog.forward_debug":   {"enabled"},
		"log.syslog.tls_verify_peer": {"affirmative"},
	}
	page.applySubmittedForm(request)
	if !page.Compress || !page.Syslog.Enabled || !page.Syslog.ForwardDebug || !page.Syslog.TLSVerifyPeer {
		t.Fatalf("flexible boolean form values were not applied: compress=%t syslog=%+v", page.Compress, page.Syslog)
	}
}

func TestAdminLogSettingsJSONUsesFlexibleBooleanValues(t *testing.T) {
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/logs/settings", strings.NewReader(`{"log":{"compress":"enabled"}}`))
	updates, err := parseLogSettingsRequest(httptest.NewRecorder(), request)
	if err != nil {
		t.Fatalf("parse flexible JSON boolean: %v", err)
	}
	if enabled, ok := updates["log.compress"].(bool); !ok || !enabled {
		t.Fatalf("parsed log.compress = %#v, want true", updates["log.compress"])
	}
}

func TestAPIAdminLogFilesListsOnlyRegularAllowlistedFiles(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Paths.Log = t.TempDir()
	if err := os.WriteFile(filepath.Join(h.cfg.Paths.Log, "server.log"), []byte("line\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(h.cfg.Paths.Log, "outside"), filepath.Join(h.cfg.Paths.Log, "error.log")); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/logs", nil)
	w := httptest.NewRecorder()
	h.APIAdminLogFiles(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", w.Code, w.Body.String())
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			Logs []adminLogFile `json:"logs"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if !response.OK || len(response.Data.Logs) != 1 || response.Data.Logs[0].Name != "server.log" {
		t.Fatalf("unexpected log list: %+v", response)
	}
}

func TestAdminAuditLogUsesConfiguredFilename(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Paths.Log = t.TempDir()
	h.cfg.Logs.Audit.Filename = "security-events.log"
	if err := os.WriteFile(filepath.Join(h.cfg.Paths.Log, h.cfg.Logs.Audit.Filename), []byte("audit event\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path, ok := h.logPath("audit")
	if !ok || path != filepath.Join(h.cfg.Paths.Log, "security-events.log") {
		t.Fatalf("audit path = (%q, %t)", path, ok)
	}
	files, err := h.logFiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if file.Type == "audit" {
			if file.Name != "security-events.log" || file.Truncatable {
				t.Fatalf("configured audit file = %+v", file)
			}
			return
		}
	}
	t.Fatal("configured audit file was not listed")
}

func TestAdminLogFilesRenderHumanReadableSizeAndTimestamp(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	h.cfg.Paths.Log = t.TempDir()
	path := filepath.Join(h.cfg.Paths.Log, "server.log")
	if err := os.WriteFile(path, []byte("line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	cookie := seedAdminSession(t, h, authService)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/logs", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminLogFiles(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
	}
	for _, want := range []string{"5 bytes", requestTimestamp(request, info.ModTime())} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("log page missing %q", want)
		}
	}
}

func TestAdminLogFilesRenderLocalizedEmptyState(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	h.cfg.Paths.Log = t.TempDir()
	cookie := seedAdminSession(t, h, authService)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/logs?lang=fr", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.AdminLogFiles)).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("empty log index status = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, expected := range []string{
		`class="empty-state"`,
		`class="empty-state-icon"`,
		i18n.T("fr", "admin.logs.empty_title"),
		i18n.T("fr", "admin.logs.empty_message"),
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("French empty log index missing %q: %s", expected, body)
		}
	}
	if strings.Contains(body, `class="data-table"`) || strings.Contains(body, `name="type"`) {
		t.Fatal("empty log index rendered an empty table or unusable file filter")
	}
}

func TestAdminLogPagesRenderInEveryLocale(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	h.cfg.Paths.Log = t.TempDir()
	if err := os.WriteFile(filepath.Join(h.cfg.Paths.Log, "server.log"), []byte("server event\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	auditRecord := `{"id":"01J00000000000000000000001","time":"2026-12-06T12:00:00Z","event":"admin.login","category":"authentication","severity":"info","actor":{"type":"admin","id":"steward","ip":"192.0.2.1"},"target":{"type":"session","id":"one"},"details":{},"result":"success","prev":"0000000000000000000000000000000000000000000000000000000000000000"}` + "\n"
	if err := os.WriteFile(filepath.Join(h.cfg.Paths.Log, "audit.log"), []byte(auditRecord), 0o600); err != nil {
		t.Fatal(err)
	}
	cookie := seedAdminSession(t, h, authService)
	for _, lang := range i18n.SupportedLanguages() {
		localized := func(path string, handler http.HandlerFunc, logType string) string {
			request := httptest.NewRequest(http.MethodGet, path+"?lang="+lang, nil)
			request.AddCookie(cookie)
			if logType != "" {
				request = withLogParam(request, "type", logType)
			}
			response := httptest.NewRecorder()
			i18n.LanguageMiddleware(handler).ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("language=%s path=%s status=%d body=%s", lang, path, response.Code, response.Body.String())
			}
			return response.Body.String()
		}
		files := localized("/server/admin/logs", h.AdminLogFiles, "")
		for _, key := range []string{"admin.logs.files_heading", "admin.logs.type_label", "admin.logs.lines_label", "admin.logs.view"} {
			if want := i18n.T(lang, key); !strings.Contains(files, want) {
				t.Errorf("log file page language=%s missing %s (%q)", lang, key, want)
			}
		}
		entries := localized("/server/admin/logs/server", h.AdminLogEntries, "server")
		for _, key := range []string{"admin.logs.entries_title", "admin.logs.page_lines", "admin.logs.showing_recent_lines"} {
			want := i18n.T(lang, key)
			switch key {
			case "admin.logs.showing_recent_lines":
				want = i18n.Tf(lang, key, "count", commonformat.Count(lang, 100))
			case "admin.logs.page_lines":
				one := commonformat.Count(lang, 1)
				want = i18n.Tf(lang, key, "current", one, "total", one, "lines", one)
			}
			if !strings.Contains(entries, want) {
				t.Errorf("log entries page language=%s missing %s (%q)", lang, key, want)
			}
		}
		audit := localized("/server/admin/logs/audit", h.AdminLogAudit, "")
		for _, key := range []string{"admin.logs.summary_title", "admin.logs.retention_label", "admin.logs.events_title", "admin.logs.filters", "admin.ip_blocks.ip", "common.success"} {
			if want := i18n.T(lang, key); !strings.Contains(audit, want) {
				t.Errorf("audit page language=%s missing %s (%q)", lang, key, want)
			}
		}
	}
}

func TestAPIAdminLogEntriesReturnsNewestBoundedPage(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Paths.Log = t.TempDir()
	var content strings.Builder
	for i := 1; i <= 250; i++ {
		content.WriteString("line-")
		content.WriteString(strconv.Itoa(i))
		content.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(h.cfg.Paths.Log, "server.log"), []byte(content.String()), 0600); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/logs/server?limit=100", nil)
	r = withLogParam(r, "type", "server")
	w := httptest.NewRecorder()
	h.APIAdminLogEntries(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", w.Code, w.Body.String())
	}
	var response struct {
		Data struct {
			Page    int      `json:"page"`
			Limit   int      `json:"limit"`
			Total   int      `json:"total"`
			Entries []string `json:"entries"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Data.Page != 1 || response.Data.Limit != 100 || response.Data.Total != 250 || len(response.Data.Entries) != 100 {
		t.Fatalf("unexpected page metadata: %+v", response.Data)
	}
	if response.Data.Entries[0] != "line-151" || response.Data.Entries[99] != "line-250" {
		t.Fatalf("page should contain newest 100 lines in chronological order: first=%q last=%q", response.Data.Entries[0], response.Data.Entries[99])
	}
}

func TestAPIAdminLogEntriesLocalizesErrorMessages(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/logs/server?lang=fr&page=1000001", nil)
	request = withLogParam(request, "type", "server")
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.APIAdminLogEntries)).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "errors.bad_request")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French API error missing translated message %q: %s", want, response.Body.String())
	}
}

func TestAPIAdminLogTruncateRejectsAuditAndAuditsOtherLogs(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	h.cfg.Paths.Log = t.TempDir()
	for _, name := range []string{"audit.log", "server.log"} {
		if err := os.WriteFile(filepath.Join(h.cfg.Paths.Log, name), []byte("preserve?\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	request := func(kind string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/logs/"+kind, nil)
		r = withLogParam(r, "type", kind)
		w := httptest.NewRecorder()
		h.APIAdminLogTruncate(w, r)
		return w
	}
	if w := request("audit"); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"FORBIDDEN"`) {
		t.Fatalf("audit truncate response = %d %s", w.Code, w.Body.String())
	}
	if b, err := os.ReadFile(filepath.Join(h.cfg.Paths.Log, "audit.log")); err != nil || string(b) != "preserve?\n" {
		t.Fatalf("audit log changed: %q, %v", b, err)
	}
	if w := request("server"); w.Code != http.StatusOK {
		t.Fatalf("server truncate response = %d %s", w.Code, w.Body.String())
	}
	if b, err := os.ReadFile(filepath.Join(h.cfg.Paths.Log, "server.log")); err != nil || len(b) != 0 {
		t.Fatalf("server log was not truncated: %q, %v", b, err)
	}
	var auditCount int
	if err := st.ServerDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='admin.log.truncated'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("truncate action audit count = %d, err=%v", auditCount, err)
	}
}

func TestAdminLogEntriesEscapesLogContentAndShowsNoTruncateForAudit(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	h.cfg.Paths.Log = t.TempDir()
	if err := os.WriteFile(filepath.Join(h.cfg.Paths.Log, "audit.log"), []byte("<script>alert(1)</script>\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cookie := seedAdminSession(t, h, authService)
	r := httptest.NewRequest(http.MethodGet, "/server/admin/logs/audit", nil)
	r.AddCookie(cookie)
	r = withLogParam(r, "type", "audit")
	w := httptest.NewRecorder()
	h.AdminLogEntries(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "<script>") || !strings.Contains(w.Body.String(), "&lt;script&gt;") {
		t.Fatalf("log content was not escaped: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "Truncate log") || strings.Contains(w.Body.String(), "TRUNCATE to confirm") {
		t.Fatalf("audit page must not render a truncate form: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `aria-labelledby="log-entries-title"`) || strings.Contains(w.Body.String(), `class="card"`) {
		t.Fatalf("log entries must use a labelled section card: %s", w.Body.String())
	}
}

func TestAdminSecurityLogUsesLocalizedPageTitle(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	h.cfg.Paths.Log = t.TempDir()
	if err := os.WriteFile(filepath.Join(h.cfg.Paths.Log, "security.log"), []byte("security event\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cookie := seedAdminSession(t, h, authService)
	r := httptest.NewRequest(http.MethodGet, "/server/admin/logs/security", nil)
	r.AddCookie(cookie)
	r = withLogParam(r, "type", "security")
	w := httptest.NewRecorder()
	h.AdminLogEntries(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "<title>Security — Caslink</title>") || !strings.Contains(w.Body.String(), `<h1 class="page-title">Security</h1>`) {
		t.Fatalf("security log page title is not localized: %s", w.Body.String())
	}
}

func TestAdminLogClearRequiresTypedConfirmationAndRefusesAudit(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	h.cfg.Paths.Log = t.TempDir()
	for _, name := range []string{"audit.log", "server.log"} {
		if err := os.WriteFile(filepath.Join(h.cfg.Paths.Log, name), []byte("preserve?\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cookie := seedAdminSession(t, h, auth)
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/admin/logs/server", nil)
	pageRequest.AddCookie(cookie)
	pageRequest = withLogParam(pageRequest, "type", "server")
	page := httptest.NewRecorder()
	h.AdminLogEntries(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "/logs/server/clear") || !strings.Contains(page.Body.String(), `name="confirm"`) || !strings.Contains(page.Body.String(), "Type CLEAR to confirm.") {
		t.Fatalf("server log clear form status=%d body=%s", page.Code, page.Body.String())
	}
	post := func(kind, confirm string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/server/admin/logs/"+kind+"/clear", strings.NewReader("confirm="+confirm))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(cookie)
		r = withLogParam(r, "type", kind)
		w := httptest.NewRecorder()
		h.AdminLogTruncate(w, r)
		return w
	}
	if response := post("server", "TRUNCATE"); response.Code != http.StatusBadRequest {
		t.Fatalf("wrong confirmation status=%d body=%s", response.Code, response.Body.String())
	}
	if content, err := os.ReadFile(filepath.Join(h.cfg.Paths.Log, "server.log")); err != nil || string(content) != "preserve?\n" {
		t.Fatalf("wrong confirmation changed server log: %q err=%v", content, err)
	}
	if response := post("server", "CLEAR"); response.Code != http.StatusSeeOther {
		t.Fatalf("clear status=%d body=%s", response.Code, response.Body.String())
	}
	if content, err := os.ReadFile(filepath.Join(h.cfg.Paths.Log, "server.log")); err != nil || len(content) != 0 {
		t.Fatalf("server log after clear=%q err=%v", content, err)
	}
	if response := post("audit", "CLEAR"); response.Code != http.StatusForbidden {
		t.Fatalf("audit clear status=%d body=%s", response.Code, response.Body.String())
	}
	if content, err := os.ReadFile(filepath.Join(h.cfg.Paths.Log, "audit.log")); err != nil || string(content) != "preserve?\n" {
		t.Fatalf("audit log changed: %q err=%v", content, err)
	}
}

func TestAPIAdminLogDownloadSetsSafeAttachmentHeaders(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.cfg.Paths.Log = t.TempDir()
	if err := os.WriteFile(filepath.Join(h.cfg.Paths.Log, "error.log"), []byte("failure\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/logs/error/download", nil)
	r = withLogParam(r, "type", "error")
	w := httptest.NewRecorder()
	h.APIAdminLogDownload(w, r)
	if w.Code != http.StatusOK || w.Body.String() != "failure\n" {
		t.Fatalf("download response = %d %q", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Disposition"); got != `attachment; filename="error.log"` {
		t.Fatalf("Content-Disposition = %q", got)
	}
}

func TestAdminLogAuditFiltersJSONLAndExportsCSV(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	h.cfg.Paths.Log = t.TempDir()
	h.cfg.Logs.Audit.Keep = "30d"
	logData := strings.Join([]string{
		`{"id":"01J00000000000000000000001","time":"2026-11-29T10:00:00.000Z","event":"admin.login","category":"authentication","severity":"info","actor":{"type":"admin","id":"steward","ip":"192.0.2.1"},"target":{"type":"session","id":"one"},"details":{"mfa_used":true},"result":"success","prev":"0000000000000000000000000000000000000000000000000000000000000000"}`,
		`{"id":"01J00000000000000000000002","time":"2026-11-29T11:00:00.000Z","event":"security.ip_blocked","category":"security","severity":"warn","actor":{"type":"system","id":"","ip":"192.0.2.2"},"target":{"type":"ip","id":"192.0.2.2"},"details":{"reason":"failed logins"},"result":"failure","prev":"0000000000000000000000000000000000000000000000000000000000000000"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(h.cfg.Paths.Log, "audit.log"), []byte(logData), 0600); err != nil {
		t.Fatal(err)
	}
	cookie := seedAdminSession(t, h, authService)
	r := httptest.NewRequest(http.MethodGet, "/server/admin/logs/audit?category=security&severity=warn&result=failure", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.AdminLogAudit(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("audit page status = %d, body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "security.ip_blocked") || strings.Contains(w.Body.String(), "admin.login") {
		t.Fatalf("audit filters were not applied: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Retention policy: <code>30d</code>") {
		t.Errorf("audit page did not show configured retention policy: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "Event counts") || !strings.Contains(w.Body.String(), "security: 1") || !strings.Contains(w.Body.String(), "warn: 1") {
		t.Fatalf("audit statistics are missing or incorrect: %s", w.Body.String())
	}
	for _, id := range []string{"audit-summary-title", "audit-event-statistics-title", "audit-filter-title", "audit-events-title"} {
		if !strings.Contains(w.Body.String(), `aria-labelledby="`+id+`"`) {
			t.Errorf("audit page is missing labelled section %q", id)
		}
	}
	if strings.Contains(w.Body.String(), `class="card"`) {
		t.Error("audit page contains legacy unlabelled card markup")
	}
	if !strings.Contains(w.Body.String(), `value="authentication"`) {
		t.Fatalf("category filter lost options after filtering: %s", w.Body.String())
	}
	for _, category := range []string{"configuration", "tokens", "users", "backup", "server", "cluster", "token_usage"} {
		if !strings.Contains(w.Body.String(), `value="`+category+`"`) {
			t.Errorf("category filter omitted configured category %q", category)
		}
	}
	r = httptest.NewRequest(http.MethodGet, "/server/admin/logs/audit?category=security&format=csv&range=matching", nil)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.AdminLogAudit(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Disposition"), "audit-log.csv") || !strings.Contains(w.Body.String(), "security.ip_blocked") {
		t.Fatalf("CSV export status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	for _, test := range []struct {
		name         string
		query        string
		contains     string
		alsoContains string
		omits        string
	}{
		{name: "actor", query: "actor=steward", contains: "admin.login", omits: "security.ip_blocked"},
		{name: "IP", query: "ip=192.0.2.2", contains: "security.ip_blocked", omits: "admin.login"},
		{name: "event", query: "event=security.ip", contains: "security.ip_blocked", omits: "admin.login"},
		{name: "custom dates", query: "date=custom&from=2026-11-29&to=2026-11-29", contains: "admin.login", alsoContains: "security.ip_blocked"},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/server/admin/logs/audit?"+test.query, nil)
			r.AddCookie(cookie)
			w := httptest.NewRecorder()
			h.AdminLogAudit(w, r)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), test.contains) ||
				(test.alsoContains != "" && !strings.Contains(w.Body.String(), test.alsoContains)) ||
				(test.omits != "" && strings.Contains(w.Body.String(), test.omits)) {
				t.Fatalf("filter %s response = %d %s", test.name, w.Code, w.Body.String())
			}
		})
	}

	r = httptest.NewRequest(http.MethodGet, "/server/admin/logs/audit?category=security&format=json&range=matching", nil)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.AdminLogAudit(w, r)
	var matching []auditLogRecord
	if err := json.Unmarshal(w.Body.Bytes(), &matching); err != nil || w.Code != http.StatusOK || len(matching) != 1 || matching[0].Event != "security.ip_blocked" {
		t.Fatalf("filtered JSON export status=%d events=%+v body=%s err=%v", w.Code, matching, w.Body.String(), err)
	}

	r = httptest.NewRequest(http.MethodGet, "/server/admin/logs/audit?category=security&format=json&range=full", nil)
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.AdminLogAudit(w, r)
	var full []auditLogRecord
	if err := json.Unmarshal(w.Body.Bytes(), &full); err != nil || w.Code != http.StatusOK || len(full) != 2 {
		t.Fatalf("full JSON export status=%d events=%+v body=%s err=%v", w.Code, full, w.Body.String(), err)
	}
}
