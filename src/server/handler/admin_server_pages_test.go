package handler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestAdminServerAdminsShowsOwnAccountAndAggregateOnly(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO admins (username, email, password_hash, is_primary) VALUES (?, ?, ?, 0)`, "hiddenother", "hidden@caslink.test", "unused"); err != nil {
		t.Fatalf("create second administrator fixture: %v", err)
	}
	r := httptest.NewRequest("GET", "/server/administration/admins", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.AdminServerAdmins(w, r)
	if w.Code != 200 {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", w.Header().Get("Cache-Control"))
	}
	body := w.Body.String()
	for _, expected := range []string{
		"steward",
		"Your account",
		"Total administrators:</strong> 2",
		"Invite new administrator",
		"action=\"" + h.basePath() + "/admins/invite\"",
		"name=\"expires_at\"",
		"name=\"max_uses\"",
		"action=\"" + h.basePath() + "/admins/manage\"",
		"name=\"username\"",
		"name=\"action\"",
		"value=\"disable\"",
		"value=\"enable\"",
		"value=\"delete\"",
		"name=\"reason\"",
		"name=\"confirm\"",
		"Your invitation history",
		`class="section-card" aria-labelledby="admin-invite-history"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("page does not contain %q", expected)
		}
	}
	for _, privateValue := range []string{"admin@caslink.test", "hiddenother", "hidden@caslink.test"} {
		if strings.Contains(body, privateValue) {
			t.Errorf("page exposed private administrator detail %q", privateValue)
		}
	}
}

func TestAdminInviteHistoryLoadErrorUsesLabelledSectionCard(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	if err := st.Close(); err != nil {
		t.Fatalf("close fixture store to force invite-history query error: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/admins", nil)
	content := h.adminInviteHistoryHTML(request, &service.Admin{ID: 1}, "en")
	if !strings.Contains(content, `class="section-card" aria-labelledby="admin-invite-history-error"`) || !strings.Contains(content, `<h2 id="admin-invite-history-error">`) || !strings.Contains(content, `role="alert"`) {
		t.Fatalf("invite-history load error is not contained in a labelled section card: %s", content)
	}
}

func TestAdminServerInvitePageSupportsConfiguredUseLimits(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	getRequest := httptest.NewRequest(http.MethodGet, "/server/administration/admins/invite", nil)
	getRequest.AddCookie(cookie)
	getResponse := httptest.NewRecorder()
	h.AdminServerInvitePage(getResponse, getRequest)
	if getResponse.Code != http.StatusMethodNotAllowed || getResponse.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET status=%d Allow=%q, want 405 POST-only", getResponse.Code, getResponse.Header().Get("Allow"))
	}

	expiresAt := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	form := url.Values{"expires_at": {expiresAt}, "max_uses": {"3"}}
	postRequest := httptest.NewRequest(http.MethodPost, "/server/administration/admins/invite", strings.NewReader(form.Encode()))
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRequest.AddCookie(cookie)
	postResponse := httptest.NewRecorder()
	h.AdminServerInvitePage(postResponse, postRequest)
	if postResponse.Code != http.StatusOK {
		t.Fatalf("POST status = %d, want %d", postResponse.Code, http.StatusOK)
	}
	if postResponse.Header().Get("Cache-Control") != "no-store" || postResponse.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("unsafe invite response headers: %#v", postResponse.Header())
	}
	body := postResponse.Body.String()
	marker := "/server/auth/invite/server/"
	start := strings.LastIndex(body, marker)
	if start < 0 {
		t.Fatal("invite URL was not rendered")
	}
	code := strings.SplitN(body[start+len(marker):], "</textarea>", 2)[0]
	if code == "" {
		t.Fatal("invite URL has no token")
	}
	invite, err := h.inviteService.ValidateInvite(t.Context(), code, service.InviteKindAdminRegistration)
	if err != nil {
		t.Fatalf("validate created invite: %v", err)
	}
	if invite.MaxUses != 3 || time.Until(invite.ExpiresAt) > time.Hour || time.Until(invite.ExpiresAt) < 59*time.Minute {
		t.Fatalf("invite has unexpected uses or expiry: max uses %d", invite.MaxUses)
	}
	if !strings.Contains(body, "3") || !strings.Contains(body, invite.ExpiresAt.UTC().Format(time.RFC3339)) {
		t.Fatal("invite page did not report the configured use limit and expiry")
	}

	unlimitedForm := url.Values{"expires_at": {time.Now().UTC().Add(time.Hour).Format(time.RFC3339)}, "max_uses": {"0"}}
	unlimitedRequest := httptest.NewRequest(http.MethodPost, "/server/administration/admins/invite", strings.NewReader(unlimitedForm.Encode()))
	unlimitedRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	unlimitedRequest.AddCookie(cookie)
	unlimitedResponse := httptest.NewRecorder()
	h.AdminServerInvitePage(unlimitedResponse, unlimitedRequest)
	unlimitedBody := unlimitedResponse.Body.String()
	unlimitedStart := strings.LastIndex(unlimitedBody, marker)
	if unlimitedStart < 0 {
		t.Fatal("unlimited invite URL was not rendered")
	}
	unlimitedCode := strings.SplitN(unlimitedBody[unlimitedStart+len(marker):], "</textarea>", 2)[0]
	unlimitedInvite, err := h.inviteService.ValidateInvite(t.Context(), unlimitedCode, service.InviteKindAdminRegistration)
	if err != nil {
		t.Fatalf("validate unlimited invite: %v", err)
	}
	if unlimitedInvite.MaxUses != 0 || !strings.Contains(unlimitedBody, "unlimited") {
		t.Fatalf("unlimited invite was not represented correctly: max uses %d", unlimitedInvite.MaxUses)
	}

	defaultRequest := httptest.NewRequest(http.MethodPost, "/server/administration/admins/invite", strings.NewReader(""))
	defaultRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	defaultRequest.AddCookie(cookie)
	defaultResponse := httptest.NewRecorder()
	h.AdminServerInvitePage(defaultResponse, defaultRequest)
	if defaultResponse.Code != http.StatusOK {
		t.Fatalf("default invite status = %d, want %d: %s", defaultResponse.Code, http.StatusOK, defaultResponse.Body.String())
	}
	defaultBody := defaultResponse.Body.String()
	defaultStart := strings.LastIndex(defaultBody, marker)
	if defaultStart < 0 {
		t.Fatal("default invite URL was not rendered")
	}
	defaultCode := strings.SplitN(defaultBody[defaultStart+len(marker):], "</textarea>", 2)[0]
	defaultInvite, err := h.inviteService.ValidateInvite(t.Context(), defaultCode, service.InviteKindAdminRegistration)
	if err != nil {
		t.Fatalf("validate default invite: %v", err)
	}
	if defaultInvite.MaxUses != 1 || defaultInvite.HasExpiry || !strings.Contains(defaultBody, "Never expires") {
		t.Fatalf("default invite has max uses %d, expiry %v, and expected no-expiry label", defaultInvite.MaxUses, defaultInvite.HasExpiry)
	}
}

func TestAdminServerInvitePageRejectsInvalidUseLimit(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	form := url.Values{"max_uses": {"101"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/admins/invite", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminServerInvitePage(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusBadRequest)
	}
}

func TestAdminServerInvitePageListsAndRevokesOnlyOwnInvites(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	adminID := int64(1)
	_, own, err := h.inviteService.CreateInvite(t.Context(), service.CreateInviteParams{Kind: service.InviteKindAdminRegistration, CreatedBy: adminID})
	if err != nil {
		t.Fatal(err)
	}
	_, foreign, err := h.inviteService.CreateInvite(t.Context(), service.CreateInviteParams{Kind: service.InviteKindAdminRegistration, CreatedBy: adminID + 1})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/admins", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminServerAdmins(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), fmt.Sprintf("<td>%d</td>", own.ID)) || strings.Contains(response.Body.String(), fmt.Sprintf("<td>%d</td>", foreign.ID)) {
		t.Fatalf("invite page leaked or omitted invite history: status=%d", response.Code)
	}
	revoke := func(id int64) *httptest.ResponseRecorder {
		request := withChiParam(httptest.NewRequest(http.MethodPost, fmt.Sprintf("/server/administration/admins/invites/%d/revoke", id), strings.NewReader("csrf_token=test")), "id", strconv.FormatInt(id, 10))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		h.AdminServerInviteRevoke(response, request)
		return response
	}
	if response := revoke(foreign.ID); response.Code != http.StatusNotFound {
		t.Fatalf("foreign browser revoke status = %d, want 404", response.Code)
	}
	if response := revoke(own.ID); response.Code != http.StatusSeeOther {
		t.Fatalf("own browser revoke status = %d, want 303", response.Code)
	}
}
