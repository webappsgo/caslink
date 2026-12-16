package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestVerifyUserEmailConsumesLinkAndActivatesAccount(t *testing.T) {
	h, auth, st := newAuthUserTestHandler(t)
	h.cfg.Server.Users.Enabled = true
	user, err := auth.RegisterUser(t.Context(), "verify-link-user", "verify-link@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := auth.CreateUserEmailVerification(t.Context(), user.ID, user.Email, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	get := withChiParam(httptest.NewRequest(http.MethodGet, "/server/auth/verify/"+token, nil), "token", token)
	getResponse := httptest.NewRecorder()
	h.VerifyUserEmail(getResponse, get)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("verification GET = %d %s", getResponse.Code, getResponse.Body.String())
	}
	updated, err := service.NewAuthService(st).GetUserByUsername(t.Context(), user.Username)
	if err != nil || updated.EmailVerified {
		t.Fatalf("GET consumed verification token: user = %+v, err %v", updated, err)
	}
	post := withChiParam(httptest.NewRequest(http.MethodPost, "/server/auth/verify/"+token, strings.NewReader("csrf_token=test")), "token", token)
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postResponse := httptest.NewRecorder()
	h.VerifyUserEmail(postResponse, post)
	if postResponse.Code != http.StatusSeeOther {
		t.Fatalf("verification POST = %d %s", postResponse.Code, postResponse.Body.String())
	}
	updated, err = service.NewAuthService(st).GetUserByUsername(t.Context(), user.Username)
	if err != nil || !updated.EmailVerified {
		t.Fatalf("verified user = %+v, err %v", updated, err)
	}
	replay := withChiParam(httptest.NewRequest(http.MethodPost, "/server/auth/verify/"+token, strings.NewReader("csrf_token=test")), "token", token)
	replayResponse := httptest.NewRecorder()
	h.VerifyUserEmail(replayResponse, replay)
	if replayResponse.Code != http.StatusNotFound {
		t.Fatalf("replay response = %d, want 404", replayResponse.Code)
	}
	if !strings.Contains(getResponse.Body.String(), "Confirm email address") {
		t.Fatal("verification GET did not render the confirmation page")
	}
}

func TestAPIVerifyUserEmailConsumesTokenOnce(t *testing.T) {
	h, auth, _ := newAuthUserTestHandler(t)
	user, err := auth.RegisterUser(t.Context(), "verify-api-user", "verify-api@example.test", "correct-horse-battery")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := auth.CreateUserEmailVerification(t.Context(), user.ID, user.Email, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	call := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/verify", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.APIVerifyUserEmail(w, r)
		return w
	}
	verified := call(`{"token":"` + token + `"}`)
	if verified.Code != http.StatusOK || !strings.Contains(compactJSONForTest(t, verified.Body.String()), `"verified":true`) {
		t.Fatalf("verification response = %d %s", verified.Code, verified.Body.String())
	}
	replay := call(`{"token":"` + token + `"}`)
	if replay.Code != http.StatusBadRequest || !strings.Contains(replay.Body.String(), "INVALID_VERIFICATION_TOKEN") {
		t.Fatalf("replay response = %d %s", replay.Code, replay.Body.String())
	}
	malformed := call(`{"token":""}`)
	if malformed.Code != http.StatusBadRequest || !strings.Contains(malformed.Body.String(), "INVALID_VERIFICATION_TOKEN") {
		t.Fatalf("malformed response = %d %s", malformed.Code, malformed.Body.String())
	}
}
