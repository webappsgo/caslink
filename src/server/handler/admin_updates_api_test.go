package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/paths"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/updater"
)

func TestAPIAdminUpdatesGetAndPatch(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.version = "1.2.3"
	h.cfg.Paths.Data = t.TempDir()
	h.configDir = t.TempDir()
	updateDir := filepath.Join(h.cfg.Paths.Data, "update")
	if err := os.MkdirAll(updateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(updater.StagedBinaryPath(h.cfg.Paths.Data), []byte("candidate"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(updater.StagedUpdateMetadataPath(h.cfg.Paths.Data), []byte(`{"tag":"v1.2.4"}`), 0600); err != nil {
		t.Fatal(err)
	}
	get := withAdminTokenOwner(httptest.NewRequest(http.MethodGet, "/updates", nil), 1)
	w := httptest.NewRecorder()
	h.APIAdminUpdates(w, get)
	var getEnvelope struct {
		Data map[string]any `json:"data"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &getEnvelope) != nil {
		t.Fatalf("GET status=%d body=%s", w.Code, w.Body.String())
	}
	if getEnvelope.Data["current"] != "1.2.3" || getEnvelope.Data["channel"] != "stable" || getEnvelope.Data["staged"] != "v1.2.4" || getEnvelope.Data["update_pending"] != false {
		t.Fatalf("GET update state = %#v", getEnvelope.Data)
	}
	settings, ok := getEnvelope.Data["settings"].(map[string]any)
	update, nested := settings["update"].(map[string]any)
	minimum, minimumNested := update["min_version"].(map[string]any)
	if !ok || !nested || !minimumNested || update["branch"] != "stable" || update["defer"] != "0" || minimum["cli"] != "" || minimum["agent"] != "" {
		t.Fatalf("GET update settings = %#v", getEnvelope.Data["settings"])
	}

	patch := withAdminTokenOwner(httptest.NewRequest(http.MethodPatch, "/updates", strings.NewReader(`{"update":{"branch":"beta","auto_install":true,"defer":"30d","min_version":{"cli":"20261202123456-beta","agent":"20261202123456-beta"}}}`)), 1)
	patch.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.APIAdminUpdatesPatch(w, patch)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"branch": "beta"`) || !strings.Contains(w.Body.String(), `"settings"`) {
		t.Fatalf("PATCH status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"defer": "30d"`) || !strings.Contains(w.Body.String(), `"min_version"`) || !strings.Contains(w.Body.String(), `"cli": "20261202123456-beta"`) {
		t.Fatalf("PATCH returned noncanonical settings shape: %s", w.Body.String())
	}
	if got := h.cfg.Server.Update; got.Branch != "beta" || !got.AutoInstall || got.DeferDays != 30 || got.CLIMinVersion != "20261202123456-beta" || got.AgentMinVersion != "20261202123456-beta" {
		t.Fatalf("in-memory update config = %+v", got)
	}
	loaded, err := config.LoadServerConfigFromDir(h.configDir)
	if err != nil {
		t.Fatalf("reload canonical update keys: %v", err)
	}
	if got := loaded.Server.Update; got.Branch != "beta" || !got.AutoInstall || got.DeferDays != 30 || got.MinVersion.CLI != "20261202123456-beta" || got.MinVersion.Agent != "20261202123456-beta" {
		t.Fatalf("reloaded canonical update settings = %+v", got)
	}
	unknown := withAdminTokenOwner(httptest.NewRequest(http.MethodPatch, "/updates", strings.NewReader(`{"update":{"unknown":true}}`)), 1)
	w = httptest.NewRecorder()
	h.APIAdminUpdatesPatch(w, unknown)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "UNKNOWN_SETTING") {
		t.Fatalf("unknown update setting status=%d body=%s", w.Code, w.Body.String())
	}
	invalid := withAdminTokenOwner(httptest.NewRequest(http.MethodPatch, "/updates", strings.NewReader(`{"update":{"defer":"366d"}}`)), 1)
	w = httptest.NewRecorder()
	h.APIAdminUpdatesPatch(w, invalid)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid update setting status=%d body=%s", w.Code, w.Body.String())
	}
	legacy := withAdminTokenOwner(httptest.NewRequest(http.MethodPatch, "/updates", strings.NewReader(`{"update":{"defer_days":30}}`)), 1)
	w = httptest.NewRecorder()
	h.APIAdminUpdatesPatch(w, legacy)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "UNKNOWN_SETTING") {
		t.Fatalf("legacy update setting status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestAPIAdminUpdatesCheckAndApply(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.version = "1.2.3"
	h.cfg.Paths.Data = t.TempDir()
	h.updateRestartServer = func() {}
	previousCheck := checkServerUpdate
	previousStage := stageServerUpdate
	t.Cleanup(func() {
		checkServerUpdate = previousCheck
		stageServerUpdate = previousStage
	})
	checkServerUpdate = func(_ context.Context, current, epoch, branch string) (*updater.Release, error) {
		if current != "1.2.3" || branch != "stable" {
			t.Fatalf("update check args current=%q branch=%q", current, branch)
		}
		return &updater.Release{TagName: "v1.2.4"}, nil
	}
	check := withAdminTokenOwner(httptest.NewRequest(http.MethodPost, "/updates/check", nil), 1)
	w := httptest.NewRecorder()
	h.APIAdminUpdatesCheck(w, check)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"update_available": true`) || !strings.Contains(w.Body.String(), `"latest": "v1.2.4"`) {
		t.Fatalf("check status=%d body=%s", w.Code, w.Body.String())
	}
	var persisted struct {
		Channel, Current, Latest string
		Available                bool
		CheckedAt                int64
	}
	if err := h.store.ReadServer(check.Context(), func(q store.ReadQuerier) error {
		return q.QueryRowContext(check.Context(), `SELECT channel,current_version,latest_version,available,checked_at FROM update_check_state WHERE id='server'`).Scan(&persisted.Channel, &persisted.Current, &persisted.Latest, &persisted.Available, &persisted.CheckedAt)
	}); err != nil || persisted.Channel != "stable" || persisted.Current != "1.2.3" || persisted.Latest != "v1.2.4" || !persisted.Available || persisted.CheckedAt == 0 {
		t.Fatalf("persisted update check = %+v, err=%v", persisted, err)
	}

	if !paths.IsSystemMode() {
		apply := withAdminTokenOwner(httptest.NewRequest(http.MethodPost, "/updates/apply", nil), 1)
		w = httptest.NewRecorder()
		h.APIAdminUpdatesApply(w, apply)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "NOT_ELEVATED") || !strings.Contains(w.Body.String(), "manual_command") {
			t.Fatalf("non-elevated apply status=%d body=%s", w.Code, w.Body.String())
		}
		return
	}
	staged := false
	restarted := make(chan struct{}, 1)
	stageServerUpdate = func(_ context.Context, release *updater.Release, _ string) error {
		staged = release.TagName == "v1.2.4"
		return nil
	}
	h.updateRestartServer = func() { restarted <- struct{}{} }
	apply := withAdminTokenOwner(httptest.NewRequest(http.MethodPost, "/updates/apply", nil), 1)
	w = httptest.NewRecorder()
	h.APIAdminUpdatesApply(w, apply)
	if w.Code != http.StatusAccepted || !staged || !strings.Contains(w.Body.String(), "restarting") {
		t.Fatalf("elevated apply status=%d staged=%t body=%s", w.Code, staged, w.Body.String())
	}
	select {
	case <-restarted:
	case <-time.After(2 * time.Second):
		t.Fatal("update restart callback was not invoked")
	}
}

func TestAPIAdminUpdatesDismissPersistsPerAdminPreference(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := withAdminTokenOwner(httptest.NewRequest(http.MethodPost, "/updates/dismiss", strings.NewReader(`{"version":"1.2.3"}`)), 1)
	request.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.APIAdminUpdatesDismiss(w, request)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "update_dismissed_version") {
		t.Fatalf("dismiss status=%d body=%s", w.Code, w.Body.String())
	}
	prefs, err := service.NewAdminPreferenceService(h.store).Get(request.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if prefs.Theme != "dark" {
		t.Fatalf("dismissal changed unrelated preference values: %+v", prefs)
	}
	var raw string
	if err := h.store.UsersDB.QueryRowContext(request.Context(), `SELECT preferences_json FROM admin_preferences WHERE admin_id=?`, 1).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var saved map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &saved); err != nil {
		t.Fatal(err)
	}
	var version string
	if err := json.Unmarshal(saved["update_dismissed_version"], &version); err != nil || version != "1.2.3" {
		t.Fatalf("saved dismissal = %q, err=%v", version, err)
	}
}
