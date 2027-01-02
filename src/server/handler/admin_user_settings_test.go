package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestAdminUserReservedNamesSaveAndApplyWithoutJavaScript(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	form := url.Values{
		"csrf_token":     {"test-token"},
		"action":         {"save_reserved_names"},
		"reserved_names": {"  Promo\nCUSTOM-HANDLE\n\npromo  "},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/users", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.CreateUser(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("save status=%d body=%s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Location"); got != "/server/admin/users?reserved_names_saved=1" {
		t.Fatalf("redirect location = %q", got)
	}
	want := []string{"promo", "custom-handle"}
	if len(h.cfg.User.ReservedNames) != len(want) {
		t.Fatalf("saved reserved names = %v, want %v", h.cfg.User.ReservedNames, want)
	}
	for index, name := range want {
		if h.cfg.User.ReservedNames[index] != name {
			t.Fatalf("saved reserved names = %v, want %v", h.cfg.User.ReservedNames, want)
		}
	}
	if _, err := authService.RegisterUser(t.Context(), "custom-handle", "user@example.test", "correct-horse-battery-staple"); err == nil {
		t.Fatal("registration accepted a username reserved in the admin Users settings")
	}
	data, err := os.ReadFile(h.configDir + "/server.yml")
	if err != nil {
		t.Fatalf("read persisted server.yml: %v", err)
	}
	if !strings.Contains(string(data), "reserved_names:") || !strings.Contains(string(data), "custom-handle") {
		t.Fatalf("server.yml omitted saved reserved names: %s", data)
	}
}

func TestAdminUserListShowsReservedNamesAndRelativeSource(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	h.cfg.User.ReservedNames = []string{"custom-handle"}
	h.cfg.Server.Users.ReservedNames = []string{"custom-handle"}
	h.authService.SetReservedUsernames(h.cfg.User.ReservedNames)
	cookie := seedAdminSession(t, h, authService)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/users", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.UserList(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("page status=%d body=%s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, expected := range []string{"reserved-usernames", "custom-handle", "server.yml", "Enter one username per line."} {
		if !strings.Contains(body, expected) {
			t.Fatalf("page omitted %q: %s", expected, body)
		}
	}
	if strings.Contains(body, h.configDir) {
		t.Fatal("page exposed the absolute configuration directory")
	}
}

func TestAdminUserReservedNamesRejectsUnexpectedFields(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	form := url.Values{
		"csrf_token":     {"test-token"},
		"action":         {"save_reserved_names"},
		"reserved_names": {"custom-handle"},
		"unknown":        {"value"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/users", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.CreateUser(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unexpected field status=%d body=%s", response.Code, response.Body.String())
	}
	if len(h.cfg.User.ReservedNames) != 0 {
		t.Fatalf("unexpected field changed configured names: %v", h.cfg.User.ReservedNames)
	}
}
