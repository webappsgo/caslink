package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAPIAdminRestartSchedulesRestart(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	called := make(chan struct{}, 1)
	h.SetRestartCallback(func() { called <- struct{}{} })
	h.SetRestartSupport(true)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/restart", strings.NewReader(`{"confirm":"RESTART"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminRestart(response, request)
	ok, data, _ := decodeEnvelope(t, response.Body.Bytes())
	if response.Code != http.StatusAccepted || !ok || data["restarting"] != true {
		t.Fatalf("restart status = %d, body=%s", response.Code, response.Body.String())
	}
	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("restart callback was not invoked")
	}
}

func TestAdminRestartPageActionRequiresTypedConfirmation(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	h.SetRestartSupport(true)
	called := make(chan struct{}, 1)
	h.SetRestartCallback(func() { called <- struct{}{} })

	invalid := httptest.NewRequest(http.MethodPost, "/server/admin/restart", strings.NewReader("confirm=yes"))
	invalid.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalid.AddCookie(cookie)
	invalidResponse := httptest.NewRecorder()
	h.AdminRestartPageAction(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusSeeOther || invalidResponse.Header().Get("Location") != "/server/admin/info?restart_error=confirmation" {
		t.Fatalf("invalid confirmation response=%d location=%q", invalidResponse.Code, invalidResponse.Header().Get("Location"))
	}
	select {
	case <-called:
		t.Fatal("invalid confirmation scheduled a restart")
	default:
	}

	valid := httptest.NewRequest(http.MethodPost, "/server/admin/restart", strings.NewReader("confirm=RESTART"))
	valid.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	valid.AddCookie(cookie)
	validResponse := httptest.NewRecorder()
	h.AdminRestartPageAction(validResponse, valid)
	if validResponse.Code != http.StatusSeeOther || validResponse.Header().Get("Location") != "/server/admin/info?restart_requested=1" {
		t.Fatalf("valid restart response=%d location=%q", validResponse.Code, validResponse.Header().Get("Location"))
	}
	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("restart callback was not invoked")
	}
}

func TestAPIAdminRestartRejectsUnavailableAndWrongMethod(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	wrongMethod := httptest.NewRecorder()
	h.APIAdminRestart(wrongMethod, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/restart", nil))
	if wrongMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("wrong-method status = %d, want %d", wrongMethod.Code, http.StatusMethodNotAllowed)
	}
	unavailable := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/restart", strings.NewReader(`{"confirm":"RESTART"}`))
	h.SetRestartSupport(true)
	h.APIAdminRestart(unavailable, request)
	if unavailable.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable status = %d, want %d", unavailable.Code, http.StatusServiceUnavailable)
	}
}

func TestAPIAdminRestartRequiresTypedConfirmationAndSupervisor(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	h.SetRestartCallback(func() {})
	missingConfirmation := httptest.NewRecorder()
	h.APIAdminRestart(missingConfirmation, httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/restart", strings.NewReader(`{"confirm":"yes"}`)))
	if missingConfirmation.Code != http.StatusUnprocessableEntity {
		t.Fatalf("wrong confirmation status = %d, want %d", missingConfirmation.Code, http.StatusUnprocessableEntity)
	}
	noSupervisor := httptest.NewRecorder()
	h.APIAdminRestart(noSupervisor, httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/restart", strings.NewReader(`{"confirm":"RESTART"}`)))
	if noSupervisor.Code != http.StatusConflict || !strings.Contains(noSupervisor.Body.String(), "NO_SUPERVISOR") {
		t.Fatalf("no-supervisor response = %d %s", noSupervisor.Code, noSupervisor.Body.String())
	}
}
