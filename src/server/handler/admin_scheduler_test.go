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
	"gopkg.in/yaml.v3"
)

func readSchedulerSetting(t *testing.T, h *AdminHandler, id, field string) any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.configDir, "server.yml"))
	if err != nil {
		t.Fatalf("read scheduler configuration: %v", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatalf("decode scheduler configuration: %v", err)
	}
	scheduler, ok := root["scheduler"].(map[string]any)
	if !ok {
		t.Fatalf("root scheduler settings missing: %s", data)
	}
	task, ok := scheduler[id].(map[string]any)
	if !ok {
		t.Fatalf("scheduler task %q missing: %s", id, data)
	}
	return task[field]
}

// withSchedulerID injects a chi URL param {id} so the scheduler API handlers,
// which read chi.URLParam(r,"id"), resolve the task under test.
func withSchedulerID(r *http.Request, id string) *http.Request {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", id)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

func decodeEnvelope(t *testing.T, body []byte) (ok bool, data map[string]any, code string) {
	t.Helper()
	var env struct {
		OK    bool           `json:"ok"`
		Error string         `json:"error"`
		Data  map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode envelope: %v (body=%s)", err, body)
	}
	return env.OK, env.Data, env.Error
}

// TestConfigSchedulerActionEnableDisable exercises the web POST action layer:
// a skippable task can be disabled and re-enabled (PRG redirect with ?saved=),
// while a non-skippable critical task is refused with ?err=.
func TestConfigSchedulerActionEnableDisable(t *testing.T) {
	h, authService, _ := newAdminTestHandlerWithScheduler(t, true)
	cookie := seedAdminSession(t, h, authService)

	post := func(action, task string) *httptest.ResponseRecorder {
		form := url.Values{"action": {action}, "task": {task}}
		r := httptest.NewRequest(http.MethodPost, "/server/admin/scheduler", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.ConfigSchedulerAction(w, r)
		return w
	}

	// Disable a skippable task → 303 redirect carrying ?saved=disabled.
	w := post("disable", "backup_daily")
	if w.Code != http.StatusSeeOther {
		t.Fatalf("disable: expected 303, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "saved=disabled") {
		t.Fatalf("disable: expected saved=disabled redirect, got %q", loc)
	}
	if enabled := readSchedulerSetting(t, h, "backup_daily", "enabled"); enabled != false {
		t.Fatalf("disabled state was not persisted to root scheduler config: %v", enabled)
	}

	// Re-enable it.
	w = post("enable", "backup_daily")
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "saved=enabled") {
		t.Fatalf("enable: expected saved=enabled redirect, got %q", w.Header().Get("Location"))
	}
	w = post("enable", "backup_hourly")
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "saved=enabled") || !h.cfg.Server.Scheduler.Tasks["backup_hourly"].Enabled {
		t.Fatalf("hourly backup enablement was not reflected in runtime config: redirect=%q enabled=%t", loc, h.cfg.Server.Scheduler.Tasks["backup_hourly"].Enabled)
	}

	// Attempting to disable a non-skippable critical task is refused.
	w = post("disable", "session_cleanup")
	if w.Code != http.StatusSeeOther {
		t.Fatalf("critical disable: expected 303, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "err=") {
		t.Fatalf("critical disable: expected err= redirect, got %q", loc)
	}

	// Unknown action is rejected.
	w = post("frobnicate", "backup_daily")
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "err=") {
		t.Fatalf("unknown action: expected err= redirect, got %q", w.Header().Get("Location"))
	}
}

func TestConfigSchedulerShowsAndSavesScheduleWithoutJavaScript(t *testing.T) {
	h, authService, _ := newAdminTestHandlerWithScheduler(t, true)
	cookie := seedAdminSession(t, h, authService)

	get := httptest.NewRequest(http.MethodGet, "/server/admin/scheduler", nil)
	get.AddCookie(cookie)
	page := httptest.NewRecorder()
	h.ConfigScheduler(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="schedule"`) || !strings.Contains(page.Body.String(), `value="0 2 * * *"`) {
		t.Fatalf("scheduler page did not render the editable schedule: status=%d body=%s", page.Code, page.Body.String())
	}

	form := url.Values{"action": {"schedule"}, "schedule": {"15 4 * * *"}}
	post := httptest.NewRequest(http.MethodPost, "/server/admin/scheduler/backup_daily", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(cookie)
	post = withSchedulerID(post, "backup_daily")
	response := httptest.NewRecorder()
	h.ConfigSchedulerAction(response, post)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "saved=schedule") {
		t.Fatalf("schedule form response = %d %q", response.Code, response.Header().Get("Location"))
	}
	view, err := h.scheduler.TaskByID(post.Context(), "backup_daily")
	if err != nil || view.Schedule != "15 4 * * *" {
		t.Fatalf("saved schedule = %+v, err=%v", view, err)
	}
	if schedule := readSchedulerSetting(t, h, "backup_daily", "schedule"); schedule != "15 4 * * *" {
		t.Fatalf("schedule was not persisted to configuration: %v", schedule)
	}
}

// TestAPISchedulerUpdateRejectsEnabledField keeps toggles on their dedicated routes.
func TestAPISchedulerUpdateRejectsEnabledField(t *testing.T) {
	h, _, _ := newAdminTestHandlerWithScheduler(t, true)

	r := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/scheduler/backup_daily", strings.NewReader(`{"enabled":false}`))
	r.Header.Set("Content-Type", "application/json")
	r = withSchedulerID(r, "backup_daily")
	w := httptest.NewRecorder()
	h.APIConfigSchedulerUpdate(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}

	// Missing mutable field → 400 BAD_REQUEST.
	r2 := httptest.NewRequest(http.MethodPatch, "/x", strings.NewReader(`{}`))
	r2 = withSchedulerID(r2, "backup_daily")
	w2 := httptest.NewRecorder()
	h.APIConfigSchedulerUpdate(w2, r2)
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("empty body: expected 400, got %d", w2.Code)
	}
}

func TestAPISchedulerUpdateChangesSchedule(t *testing.T) {
	h, _, _ := newAdminTestHandlerWithScheduler(t, true)
	r := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/scheduler/backup_daily", strings.NewReader(`{"schedule":"15 4 * * *"}`))
	r.Header.Set("Content-Type", "application/json")
	r = withSchedulerID(r, "backup_daily")
	w := httptest.NewRecorder()
	h.APIConfigSchedulerUpdate(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	_, data, _ := decodeEnvelope(t, w.Body.Bytes())
	if got := data["schedule"]; got != "15 4 * * *" {
		t.Fatalf("schedule = %v, want updated expression", got)
	}
	if enabled, _ := data["enabled"].(bool); !enabled {
		t.Fatalf("schedule update changed enabled state to %v", data["enabled"])
	}
	if schedule := readSchedulerSetting(t, h, "backup_daily", "schedule"); schedule != "15 4 * * *" {
		t.Fatalf("API schedule was not persisted to configuration: %v", schedule)
	}
	invalid := withSchedulerID(httptest.NewRequest(http.MethodPatch, "/x", strings.NewReader(`{"schedule":"invalid"}`)), "backup_daily")
	bad := httptest.NewRecorder()
	h.APIConfigSchedulerUpdate(bad, invalid)
	if bad.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid schedule status = %d, want 422: %s", bad.Code, bad.Body.String())
	}
	unknown := withSchedulerID(httptest.NewRequest(http.MethodPatch, "/x", strings.NewReader(`{"schedule":"15 4 * * *","enabled":false}`)), "backup_daily")
	unknownResponse := httptest.NewRecorder()
	h.APIConfigSchedulerUpdate(unknownResponse, unknown)
	if unknownResponse.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status = %d, want 400", unknownResponse.Code)
	}
}

// TestAPISchedulerDisableCriticalForbidden confirms the dedicated disable
// route refuses to disable a non-skippable critical task.
func TestAPISchedulerDisableCriticalForbidden(t *testing.T) {
	h, _, _ := newAdminTestHandlerWithScheduler(t, true)
	r := httptest.NewRequest(http.MethodPost, "/x", nil)
	r = withSchedulerID(r, "session_cleanup")
	w := httptest.NewRecorder()
	h.APIConfigSchedulerDisable(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
	ok, _, code := decodeEnvelope(t, w.Body.Bytes())
	if ok || code != "FORBIDDEN" {
		t.Fatalf("expected ok:false error:FORBIDDEN, got ok=%v code=%q", ok, code)
	}
	view, err := h.scheduler.TaskByID(r.Context(), "session_cleanup")
	if err != nil {
		t.Fatal(err)
	}
	if view.Schedule != "@every 15m" {
		t.Fatalf("rejected combined update changed schedule to %q", view.Schedule)
	}
}

// TestAPISchedulerTaskAndHistoryUnknownReturns404 covers the not-found mapping.
func TestAPISchedulerTaskAndHistoryUnknownReturns404(t *testing.T) {
	h, _, _ := newAdminTestHandlerWithScheduler(t, true)

	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"task", h.APIConfigSchedulerTask},
		{"history", h.APIConfigSchedulerHistory},
		{"run", h.APIConfigSchedulerRun},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := withSchedulerID(httptest.NewRequest(http.MethodGet, "/x", nil), "no_such_task")
			w := httptest.NewRecorder()
			tc.handler(w, r)
			if w.Code != http.StatusNotFound {
				t.Fatalf("%s: expected 404, got %d: %s", tc.name, w.Code, w.Body.String())
			}
			ok, _, code := decodeEnvelope(t, w.Body.Bytes())
			if ok || code != "NOT_FOUND" {
				t.Fatalf("%s: expected ok:false NOT_FOUND, got ok=%v code=%q", tc.name, ok, code)
			}
		})
	}
}

// TestAPISchedulerRunQueues confirms a valid RunNow returns queued:true.
func TestAPISchedulerRunQueues(t *testing.T) {
	h, _, _ := newAdminTestHandlerWithScheduler(t, true)
	r := withSchedulerID(httptest.NewRequest(http.MethodPost, "/x", nil), "healthcheck_self")
	w := httptest.NewRecorder()
	h.APIConfigSchedulerRun(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	ok, data, _ := decodeEnvelope(t, w.Body.Bytes())
	if !ok {
		t.Fatal("expected ok:true")
	}
	if queued, _ := data["queued"].(bool); !queued {
		t.Errorf("expected queued:true, got %v", data["queued"])
	}
}
