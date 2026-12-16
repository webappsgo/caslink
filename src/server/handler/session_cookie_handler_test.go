package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestBrowserLoginSetsSignedUserSessionCookie(t *testing.T) {
	h, auth, _ := newAuthUserTestHandler(t)
	if _, err := auth.RegisterUser(context.Background(), "signed-cookie-user", "signed-cookie@example.test", "correct-horse-battery-staple"); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"identifier": {"signed-cookie-user"}, "password": {"correct-horse-battery-staple"}}
	request := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.Login(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("login status = %d, want 303; body=%s", response.Code, response.Body.String())
	}
	var sessionCookie string
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "user_session" {
			sessionCookie = cookie.Value
		}
	}
	if sessionCookie == "" {
		t.Fatal("browser login did not set user_session")
	}
	if sessionID, err := auth.VerifySessionCookie(context.Background(), "user", sessionCookie); err != nil || sessionID == "" || sessionID == sessionCookie {
		t.Fatalf("session cookie verification returned %q, %v", sessionID, err)
	}
}
