package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

// newUserTestHandler builds a UserHandler backed by real, in-memory-SQLite
// services (AuthService, TokenService, URLService) and a real template
// renderer, mirroring the pattern in auth_user_test.go.
func newUserTestHandler(t *testing.T) (*UserHandler, *service.AuthService, *service.TokenService, *service.URLService, *store.Store) {
	t.Helper()

	st := newSchemaTestStore(t)
	authService := service.NewAuthService(st)
	tokenService := service.NewTokenService(st)
	urlService := service.NewURLService(st)
	cfg := config.DefaultConfig()
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatalf("tmpl.New failed: %v", err)
	}

	return NewUserHandler(authService, tokenService, urlService, renderer, cfg), authService, tokenService, urlService, st
}

func TestAPIRotateUserTokenPreservesOwnerAndReturnsReplacementOnce(t *testing.T) {
	h, auth, tokens, _, _ := newUserTestHandler(t)
	user := seedUser(t, auth, "rotate-user", "rotate-user@caslink.test")
	oldPlaintext, err := tokens.CreateToken(t.Context(), user.ID, "user", "automation", []string{"read"}, nil)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	oldRecord, err := tokens.ValidateToken(t.Context(), oldPlaintext)
	if err != nil {
		t.Fatalf("validate original token: %v", err)
	}
	id := strconv.FormatInt(oldRecord.ID, 10)
	request := withChiURLParam(withUser(httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens/"+id+"/rotate", nil), user), "token_id", id)
	response := httptest.NewRecorder()
	h.APIRotateToken(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("rotation status=%d body=%s", response.Code, response.Body.String())
	}
	var body struct {
		OK   bool `json:"ok"`
		Data struct {
			ID    int64  `json:"id"`
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode rotation response: %v", err)
	}
	if !body.OK || body.Data.ID != oldRecord.ID || !strings.HasPrefix(body.Data.Token, "usr_") || strings.Count(response.Body.String(), body.Data.Token) != 1 {
		t.Fatalf("unexpected rotation response: %s", response.Body.String())
	}
	if _, err := tokens.ValidateToken(t.Context(), oldPlaintext); err == nil {
		t.Fatal("old token remained valid after rotation")
	}
	other := seedUser(t, auth, "rotate-other", "rotate-other@caslink.test")
	wrongOwner := withChiURLParam(withUser(httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens/"+id+"/rotate", nil), other), "token_id", id)
	wrongOwnerResponse := httptest.NewRecorder()
	h.APIRotateToken(wrongOwnerResponse, wrongOwner)
	if wrongOwnerResponse.Code != http.StatusNotFound {
		t.Fatalf("cross-owner status=%d, want 404", wrongOwnerResponse.Code)
	}
}

// seedUser registers a real user via AuthService so handler tests exercise
// actual DB-backed lookups instead of hand-built structs.
func seedUser(t *testing.T, authService *service.AuthService, username, email string) *service.User {
	t.Helper()
	user, err := authService.RegisterUser(context.Background(), username, email, "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("seed RegisterUser(%s) failed: %v", username, err)
	}
	return user
}

// withUser and withBearer (attaching auth context the same way
// UserAuthMiddleware/BearerAuthMiddleware would) are already defined in
// bulk_test.go / url_test.go and reused here.

// ---- Profile / Settings / Security page tests ----

func TestProfileUnauthorized(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/users", nil)
	w := httptest.NewRecorder()
	h.Profile(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestProfileAuthorized(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "alice", "alice@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodGet, "/users", nil), user)
	w := httptest.NewRecorder()
	h.Profile(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestUserEmailSettingsPageAndImmediateChangeWithoutSMTP(t *testing.T) {
	h, auth, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, auth, "email-settings-user", "before@example.test")
	page := httptest.NewRecorder()
	h.EmailSettings(page, withUser(httptest.NewRequest(http.MethodGet, "/users/settings/email", nil), user))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "before@example.test") || !strings.Contains(page.Body.String(), "/users/settings/email/account") {
		t.Fatalf("email settings page = %d %s", page.Code, page.Body.String())
	}
	form := "email=after%40example.test&current_password=correct-horse-battery-staple"
	request := httptest.NewRequest(http.MethodPost, "/users/settings/email/account", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.ChangeAccountEmail(response, withUser(request, user))
	if response.Code != http.StatusSeeOther {
		t.Fatalf("email change = %d %s", response.Code, response.Body.String())
	}
	updated, err := auth.GetUserByID(request.Context(), user.ID)
	if err != nil || updated.Email != "after@example.test" || !updated.EmailVerified {
		t.Fatalf("updated email = %+v, err %v", updated, err)
	}
}

func TestUserEmailSettingsUnauthorizedErrorIsLocalized(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)
	request := httptest.NewRequest(http.MethodGet, "/users/settings/email?lang=fr", nil)
	handler := i18n.LanguageMiddleware(http.HandlerFunc(h.EmailSettings))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "errors.unauthorized")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French unauthorized error %q missing: %s", want, response.Body.String())
	}
}

func TestUserNotificationEmailActionsUseAndRemoveAddress(t *testing.T) {
	h, auth, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, auth, "notification-settings-user", "account@example.test")
	accountToken, _, err := auth.CreateUserEmailVerification(t.Context(), user.ID, user.Email, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.VerifyUserEmail(t.Context(), accountToken); err != nil {
		t.Fatal(err)
	}
	post := func(path, form string, action func(http.ResponseWriter, *http.Request)) int {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		action(w, withUser(r, user))
		return w.Code
	}
	form := "email=alerts%40example.test&current_password=correct-horse-battery-staple"
	if status := post("/users/settings/email/notification", form, h.ChangeNotificationEmail); status != http.StatusSeeOther {
		t.Fatalf("set notification email status = %d", status)
	}
	to, err := auth.UserEmailRecipient(t.Context(), user.ID)
	if err != nil || to != "alerts@example.test" {
		t.Fatalf("notification recipient = %q, err %v", to, err)
	}
	if status := post("/users/settings/email/use-account", "use_account_email=on", h.UseAccountEmail); status != http.StatusSeeOther {
		t.Fatalf("use account email status = %d", status)
	}
	to, err = auth.UserEmailRecipient(t.Context(), user.ID)
	if err != nil || to != "account@example.test" {
		t.Fatalf("account notification recipient = %q, err %v", to, err)
	}
	if status := post("/users/settings/email/notification/remove", "", h.RemoveNotificationEmail); status != http.StatusSeeOther {
		t.Fatalf("remove notification email status = %d", status)
	}
	settings, err := auth.GetUserEmailSettings(t.Context(), user.ID)
	if err != nil || settings.NotificationEmail != nil {
		t.Fatalf("notification settings after removal = %+v, err %v", settings, err)
	}
}

func TestSettingsUnauthorized(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/users/settings", nil)
	w := httptest.NewRecorder()
	h.Settings(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestSettingsAuthorized(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	h.cfg.Server.Users.Profile.AllowAvatar = true
	user := seedUser(t, authService, "bob", "bob@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodGet, "/users/settings", nil), user)
	w := httptest.NewRecorder()
	h.Settings(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	for _, fragment := range []string{`name="avatar_action" value="upload"`, `enctype="multipart/form-data"`, `name="avatar_type"`, `name="csrf_token"`, `name="timezone"`, `name="location"`, `name="website"`} {
		if !strings.Contains(w.Body.String(), fragment) {
			t.Errorf("settings page missing no-JavaScript avatar control %q", fragment)
		}
	}
	if !strings.Contains(w.Body.String(), `href="/users/settings/privacy"`) {
		t.Error("settings page does not link to privacy settings")
	}
	if strings.Contains(w.Body.String(), `name="visibility"`) {
		t.Error("account settings still render privacy controls")
	}
}

func TestSettingsPostPersistsAccountProfileFields(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "settings-form", "settings-form@caslink.test")
	request := httptest.NewRequest(http.MethodPost, "/users/settings", strings.NewReader("csrf_token=test&display_name=New+Name&bio=Profile+bio&location=Boston&website=https%3A%2F%2Fexample.test%2Fme&timezone=America%2FNew_York"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	h.Settings(response, withUser(request, user))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/settings?saved=1" {
		t.Fatalf("settings form POST = %d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	settings, err := authService.GetUserAccountSettings(context.Background(), user.ID)
	if err != nil || settings.DisplayName == nil || *settings.DisplayName != "New Name" || settings.Bio == nil || *settings.Bio != "Profile bio" || settings.Location != "Boston" || settings.Website != "https://example.test/me" || settings.Timezone == nil || *settings.Timezone != "America/New_York" {
		t.Fatalf("settings form did not persist account fields: %+v err=%v", settings, err)
	}
}

func TestAppearanceSettingsPageHasServerSavedControls(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "appearance-page", "appearance-page@caslink.test")
	request := withUser(httptest.NewRequest(http.MethodGet, "/users/settings/appearance", nil), user)
	response := httptest.NewRecorder()
	h.AppearanceSettings(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("appearance settings status=%d: %s", response.Code, response.Body.String())
	}
	for _, fragment := range []string{`name="date_format"`, `name="time_format"`, `name="font_size"`, `name="reduce_motion"`, `name="csrf_token"`} {
		if !strings.Contains(response.Body.String(), fragment) {
			t.Errorf("appearance settings page missing %q", fragment)
		}
	}
}

func TestPrivacySettingsUnauthorized(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)
	w := httptest.NewRecorder()
	h.PrivacySettings(w, httptest.NewRequest(http.MethodGet, "/users/settings/privacy", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestPrivacySettingsGetRendersNoJavaScriptForm(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "privacy-page-user", "privacy-page@caslink.test")
	w := httptest.NewRecorder()
	h.PrivacySettings(w, withUser(httptest.NewRequest(http.MethodGet, "/users/settings/privacy", nil), user))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	for _, fragment := range []string{
		`action="/users/settings/privacy"`, `method="POST"`, `name="csrf_token"`,
		`name="visibility"`, `name="show_email"`,
		`name="show_orgs"`, `name="org_visibility"`,
	} {
		if !strings.Contains(w.Body.String(), fragment) {
			t.Errorf("privacy settings page missing form control %q", fragment)
		}
	}
	for _, omitted := range []string{`name="show_activity"`, `name="searchable"`} {
		if strings.Contains(w.Body.String(), omitted) {
			t.Errorf("privacy settings page exposed an unsupported feature control %q", omitted)
		}
	}
}

func TestPrivacySettingsPostPersistsPreferences(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "privacy-save-user", "privacy-save@caslink.test")
	form := "visibility=private&org_visibility=0&org_visibility=1&show_email=0&show_email=1&show_orgs=0&show_orgs=1"
	r := httptest.NewRequest(http.MethodPost, "/users/settings/privacy", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.PrivacySettings(w, withUser(r, user))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/users/settings/privacy?saved=1" {
		t.Fatalf("expected redirect to saved page, got %d %q: %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	updated, err := authService.GetUserByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload user privacy settings: %v", err)
	}
	if updated.Visibility != "private" || !updated.OrgVisibility || !updated.ShowEmail || !updated.ShowOrgs {
		t.Fatalf("privacy preferences were not persisted: %+v", updated)
	}
}

func TestPrivacySettingsPostRejectsInvalidVisibility(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "privacy-invalid-user", "privacy-invalid@caslink.test")
	r := httptest.NewRequest(http.MethodPost, "/users/settings/privacy", strings.NewReader("visibility=world&show_email=1"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.PrivacySettings(w, withUser(r, user))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Choose public or private profile visibility.") {
		t.Fatalf("expected invalid visibility feedback, got %d: %s", w.Code, w.Body.String())
	}
	updated, err := authService.GetUserByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("reload user privacy settings: %v", err)
	}
	if updated.Visibility != "public" || updated.ShowEmail {
		t.Fatalf("invalid privacy settings changed stored values: %+v", updated)
	}
}

func TestSecurityUnauthorized(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/users/security", nil)
	w := httptest.NewRecorder()
	h.Security(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestSecurityAuthorized(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "carl", "carl@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodGet, "/users/security", nil), user)
	w := httptest.NewRecorder()
	h.Security(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

// ---- Tokens page (GET/POST) tests ----

func TestTokensGetUnauthorized(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/users/tokens", nil)
	w := httptest.NewRecorder()
	h.Tokens(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestTokensGetAuthorizedEmptyList(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "dana", "dana@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodGet, "/users/tokens", nil), user)
	w := httptest.NewRecorder()
	h.Tokens(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `name="scope"`) || !strings.Contains(w.Body.String(), `value="read-write"`) {
		t.Fatal("token form does not offer scoped credentials")
	}
}

func TestTokensPageUsesLocalizedRevokeConfirmation(t *testing.T) {
	h, authService, tokenService, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "token-confirm-user", "token-confirm@example.test")
	if _, err := tokenService.CreateToken(context.Background(), user.ID, "user", "automation", nil, nil); err != nil {
		t.Fatalf("seed user token: %v", err)
	}
	r := withUser(httptest.NewRequest(http.MethodGet, "/users/tokens", nil), user)
	w := httptest.NewRecorder()
	h.Tokens(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `data-confirm="`+i18n.T("en", "admin_config.ui.revoke_token_confirm")+`"`) {
		t.Error("token revoke confirmation is not localized")
	}
	tokens, err := tokenService.ListTokens(context.Background(), "user", user.ID)
	if err != nil || len(tokens) != 1 || !strings.Contains(w.Body.String(), `action="/users/tokens/`+strconv.FormatInt(tokens[0].ID, 10)+`/delete"`) {
		t.Errorf("token page does not use the specified delete route: tokens=%d err=%v", len(tokens), err)
	}
}

func TestDeleteTokenPageActionRevokesOnlyOwnersToken(t *testing.T) {
	h, authService, tokenService, _, _ := newUserTestHandler(t)
	owner := seedUser(t, authService, "delete-token-owner", "delete-token-owner@example.test")
	other := seedUser(t, authService, "delete-token-other", "delete-token-other@example.test")
	if _, err := tokenService.CreateToken(context.Background(), owner.ID, "user", "owned", nil, nil); err != nil {
		t.Fatal(err)
	}
	tokens, err := tokenService.ListTokens(context.Background(), "user", owner.ID)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("list seeded token: count=%d err=%v", len(tokens), err)
	}
	id := strconv.FormatInt(tokens[0].ID, 10)
	request := withChiURLParam(withUser(httptest.NewRequest(http.MethodPost, "/users/tokens/"+id+"/delete", nil), other), "token_id", id)
	response := httptest.NewRecorder()
	h.DeleteTokenPageAction(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("wrong-owner delete status=%d, want 404", response.Code)
	}
	request = withChiURLParam(withUser(httptest.NewRequest(http.MethodPost, "/users/tokens/"+id+"/delete", nil), owner), "token_id", id)
	response = httptest.NewRecorder()
	h.DeleteTokenPageAction(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/tokens" {
		t.Fatalf("delete status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	if remaining, err := tokenService.ListTokens(context.Background(), "user", owner.ID); err != nil || len(remaining) != 0 {
		t.Fatalf("owned token remains after delete: count=%d err=%v", len(remaining), err)
	}
}

func TestTokensPostInvalidFormBadQueryEscape(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "erin", "erin@caslink.test")

	// An invalid %-escape in the query string makes r.ParseForm() itself
	// return an error, exercising the "Invalid form" 400 branch.
	r := httptest.NewRequest(http.MethodPost, "/users/tokens?a=%zz", strings.NewReader(""))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.Tokens(w, r)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", w.Code, w.Body.String())
	}
}

func TestTokensPostCreateEmptyNameRerendersForm(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "frank", "frank@caslink.test")

	form := "action=create&token_name=+"
	r := httptest.NewRequest(http.MethodPost, "/users/tokens", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.Tokens(w, r)

	// Validation failures re-render the page (200), they do not redirect.
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestTokensPostCreateSuccess(t *testing.T) {
	h, authService, tokenService, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "gina", "gina@caslink.test")

	form := "action=create&token_name=my-token&scope=read-write&expires_in=30"
	r := httptest.NewRequest(http.MethodPost, "/users/tokens", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.Tokens(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	tokens, err := tokenService.ListTokens(context.Background(), "user", user.ID)
	if err != nil {
		t.Fatalf("ListTokens failed: %v", err)
	}
	if len(tokens) != 1 {
		t.Fatalf("expected 1 token to be created, got %d", len(tokens))
	}
	if tokens[0].Name != "my-token" {
		t.Errorf("expected token name %q, got %q", "my-token", tokens[0].Name)
	}
	if tokens[0].Scope != "read-write" {
		t.Errorf("token scope = %q, want read-write", tokens[0].Scope)
	}
}

func TestTokensPostCreateRejectsAgentScope(t *testing.T) {
	h, authService, tokenService, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "scope-user", "scope-user@caslink.test")
	form := "action=create&token_name=agent-token&scope=agent"
	r := httptest.NewRequest(http.MethodPost, "/users/tokens", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.Tokens(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("invalid scope response = %d: %s", w.Code, w.Body.String())
	}
	tokens, err := tokenService.ListTokens(context.Background(), "user", user.ID)
	if err != nil || len(tokens) != 0 {
		t.Fatalf("tokens = %+v, err = %v; invalid agent scope must not create a token", tokens, err)
	}
}

func TestTokensPostRevokeInvalidID(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "hank", "hank@caslink.test")

	form := "action=revoke&token_id=not-a-number"
	r := httptest.NewRequest(http.MethodPost, "/users/tokens", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.Tokens(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (re-rendered form with flash), got %d: %s", w.Code, w.Body.String())
	}
}

func TestTokensPostRevokeSuccessRedirects(t *testing.T) {
	h, authService, tokenService, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "ivy", "ivy@caslink.test")

	_, err := tokenService.CreateToken(context.Background(), user.ID, "user", "to-revoke", nil, nil)
	if err != nil {
		t.Fatalf("seed CreateToken failed: %v", err)
	}
	tokens, _ := tokenService.ListTokens(context.Background(), "user", user.ID)
	if len(tokens) != 1 {
		t.Fatalf("expected 1 seeded token, got %d", len(tokens))
	}

	form := "action=revoke&token_id=" + itoa64(tokens[0].ID)
	r := httptest.NewRequest(http.MethodPost, "/users/tokens", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUser(r, user)
	w := httptest.NewRecorder()
	h.Tokens(w, r)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d: %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); loc != "/users/tokens" {
		t.Errorf("expected redirect to /users/tokens, got %q", loc)
	}

	remaining, _ := tokenService.ListTokens(context.Background(), "user", user.ID)
	if len(remaining) != 0 {
		t.Errorf("expected token to be revoked, still have %d", len(remaining))
	}
}

func TestTokensPostRevokeWrongOwnerFails(t *testing.T) {
	h, authService, tokenService, _, _ := newUserTestHandler(t)
	owner := seedUser(t, authService, "jack", "jack@caslink.test")
	attacker := seedUser(t, authService, "jill", "jill@caslink.test")

	_, err := tokenService.CreateToken(context.Background(), owner.ID, "user", "owners-token", nil, nil)
	if err != nil {
		t.Fatalf("seed CreateToken failed: %v", err)
	}
	tokens, _ := tokenService.ListTokens(context.Background(), "user", owner.ID)

	form := "action=revoke&token_id=" + itoa64(tokens[0].ID)
	r := httptest.NewRequest(http.MethodPost, "/users/tokens", strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = withUser(r, attacker)
	w := httptest.NewRecorder()
	h.Tokens(w, r)

	// RevokeToken scopes by ownerID so the attacker's revoke is rejected —
	// the handler re-renders with a failure flash (200), not a redirect.
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (revoke failed, form re-rendered), got %d", w.Code)
	}

	remaining, _ := tokenService.ListTokens(context.Background(), "user", owner.ID)
	if len(remaining) != 1 {
		t.Errorf("expected owner's token to survive a cross-owner revoke attempt, got %d remaining", len(remaining))
	}
}

// itoa64 is a tiny local helper for building form bodies from int64 IDs.
func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf []byte
	for n > 0 {
		buf = append([]byte{byte('0' + n%10)}, buf...)
		n /= 10
	}
	if neg {
		buf = append([]byte{'-'}, buf...)
	}
	return string(buf)
}

// ---- currentAPIUser / APIProfile ----

func TestAPIProfileUnauthorized(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	w := httptest.NewRecorder()
	h.APIProfile(w, r)

	assertAPIErrorStatus(t, w, http.StatusUnauthorized)
}

func TestAPIProfileSessionAuthorized(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "kim", "kim@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodGet, "/api/v1/users", nil), user)
	w := httptest.NewRecorder()
	h.APIProfile(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		Data struct {
			Username string `json:"username"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if env.Data.Username != "kim" {
		t.Errorf("expected username kim, got %q", env.Data.Username)
	}
}

func TestAPIProfileBearerUserToken(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "leo", "leo@caslink.test")

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/users", nil), rec)
	w := httptest.NewRecorder()
	h.APIProfile(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAPIProfileBearerNonUserTokenRejected(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "mia", "mia@caslink.test")

	rec := &service.TokenRecord{OwnerType: "admin", OwnerID: user.ID}
	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/users", nil), rec)
	w := httptest.NewRecorder()
	h.APIProfile(w, r)

	assertAPIErrorStatus(t, w, http.StatusUnauthorized)
}

func TestAPIProfileBearerUnknownUserRejected(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: 999999}
	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/users", nil), rec)
	w := httptest.NewRecorder()
	h.APIProfile(w, r)

	assertAPIErrorStatus(t, w, http.StatusUnauthorized)
}

// ---- APIUpdateProfile ----

func TestAPIUpdateProfileUnauthorized(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)

	r := httptest.NewRequest(http.MethodPatch, "/api/v1/users", strings.NewReader(`{}`))
	w := httptest.NewRecorder()
	h.APIUpdateProfile(w, r)

	assertAPIErrorStatus(t, w, http.StatusUnauthorized)
}

func TestAPIUpdateProfileInvalidJSON(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "nora", "nora@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodPatch, "/api/v1/users", strings.NewReader(`{not json`)), user)
	w := httptest.NewRecorder()
	h.APIUpdateProfile(w, r)

	assertAPIErrorStatus(t, w, http.StatusBadRequest)
}

func TestAPIUpdateProfileNoFields(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "oleg", "oleg@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodPatch, "/api/v1/users", strings.NewReader(`{}`)), user)
	w := httptest.NewRecorder()
	h.APIUpdateProfile(w, r)

	assertAPIErrorStatus(t, w, http.StatusBadRequest)
}

func TestAPIUpdateProfileSuccess(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "pete", "pete@caslink.test")

	body := `{"display_name":"Pete P."}`
	r := withUser(httptest.NewRequest(http.MethodPatch, "/api/v1/users", strings.NewReader(body)), user)
	w := httptest.NewRecorder()
	h.APIUpdateProfile(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		Data struct {
			DisplayName *string `json:"display_name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if env.Data.DisplayName == nil || *env.Data.DisplayName != "Pete P." {
		t.Errorf("expected display_name to be updated, got %v", env.Data.DisplayName)
	}
}

func TestAPIUpdateProfileEmailConflict(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	seedUser(t, authService, "quinn", "quinn@caslink.test")
	user2 := seedUser(t, authService, "rita", "rita@caslink.test")

	body := `{"email":"quinn@caslink.test"}`
	r := withUser(httptest.NewRequest(http.MethodPatch, "/api/v1/users", strings.NewReader(body)), user2)
	w := httptest.NewRecorder()
	h.APIUpdateProfile(w, r)

	assertAPIErrorStatus(t, w, http.StatusConflict)
}

// ---- APICreateToken ----

func TestAPICreateTokenUnauthorized(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)

	r := httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens", strings.NewReader(`{}`))
	w := httptest.NewRecorder()
	h.APICreateToken(w, r)

	assertAPIErrorStatus(t, w, http.StatusUnauthorized)
}

func TestAPICreateTokenInvalidJSON(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "sam", "sam@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens", strings.NewReader(`{bad`)), user)
	w := httptest.NewRecorder()
	h.APICreateToken(w, r)

	assertAPIErrorStatus(t, w, http.StatusBadRequest)
}

func TestAPICreateTokenEmptyName(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "tara", "tara@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens", strings.NewReader(`{"name":"   "}`)), user)
	w := httptest.NewRecorder()
	h.APICreateToken(w, r)

	assertAPIErrorStatus(t, w, http.StatusBadRequest)
}

func TestAPICreateTokenSuccess(t *testing.T) {
	h, authService, tokenService, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "uma", "uma@caslink.test")

	body := `{"name":"cli-token","scope":"read","expires_in_days":7}`
	r := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens", strings.NewReader(body)), user)
	w := httptest.NewRecorder()
	h.APICreateToken(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		Data struct {
			Token string `json:"token"`
			Scope string `json:"scope"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if env.Data.Token == "" {
		t.Error("expected a non-empty plaintext token in the response")
	}
	if env.Data.Scope != "read" {
		t.Errorf("response scope = %q, want read", env.Data.Scope)
	}

	tokens, _ := tokenService.ListTokens(context.Background(), "user", user.ID)
	if len(tokens) != 1 {
		t.Fatalf("expected 1 stored token, got %d", len(tokens))
	}
	if tokens[0].Scope != "read" {
		t.Errorf("stored token scope = %q, want read", tokens[0].Scope)
	}
}

func TestAPICreateTokenRejectsAgentScope(t *testing.T) {
	h, authService, tokenService, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "api-scope-user", "api-scope-user@caslink.test")
	r := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens", strings.NewReader(`{"name":"agent-token","scope":"agent"}`)), user)
	w := httptest.NewRecorder()
	h.APICreateToken(w, r)
	assertAPIErrorStatus(t, w, http.StatusBadRequest)
	tokens, err := tokenService.ListTokens(context.Background(), "user", user.ID)
	if err != nil || len(tokens) != 0 {
		t.Fatalf("tokens = %+v, err = %v; invalid agent scope must not create a token", tokens, err)
	}
}

func TestAPICreateTokenUsesConfiguredDefaultAndMaximum(t *testing.T) {
	h, authService, tokenService, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "vicky", "vicky@caslink.test")
	tokenService.SetExpiryPolicy(30*24*time.Hour, 60*24*time.Hour, 90*24*time.Hour)

	r := withUser(httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens", strings.NewReader(`{"name":"default-token"}`)), user)
	w := httptest.NewRecorder()
	h.APICreateToken(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("default expiry response = %d: %s", w.Code, w.Body.String())
	}
	tokens, err := tokenService.ListTokens(context.Background(), "user", user.ID)
	if err != nil || len(tokens) != 1 || tokens[0].ExpiresAt == nil {
		t.Fatalf("stored tokens = %+v, err = %v; want one token with default expiry", tokens, err)
	}

	tooLong := `{"name":"too-long","expires_in_days":61}`
	r = withUser(httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens", strings.NewReader(tooLong)), user)
	w = httptest.NewRecorder()
	h.APICreateToken(w, r)
	assertAPIErrorStatus(t, w, http.StatusBadRequest)

	noExpiry := `{"name":"never-expires","expires_in_days":0}`
	r = withUser(httptest.NewRequest(http.MethodPost, "/api/v1/users/tokens", strings.NewReader(noExpiry)), user)
	w = httptest.NewRecorder()
	h.APICreateToken(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("explicit no-expiry response = %d: %s", w.Code, w.Body.String())
	}
	tokens, err = tokenService.ListTokens(context.Background(), "user", user.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range tokens {
		if token.Name == "never-expires" && token.ExpiresAt != nil {
			t.Fatalf("explicit no-expiry token expires at %s", token.ExpiresAt)
		}
	}
}

// ---- APIRevokeToken ----

func TestAPIRevokeTokenUnauthorized(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)

	r := httptest.NewRequest(http.MethodDelete, "/api/v1/users/tokens/1", nil)
	w := httptest.NewRecorder()
	h.APIRevokeToken(w, r)

	assertAPIErrorStatus(t, w, http.StatusUnauthorized)
}

func TestAPIRevokeTokenInvalidID(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "vic", "vic@caslink.test")

	r := withChiURLParam(withUser(httptest.NewRequest(http.MethodDelete, "/api/v1/users/tokens/abc", nil), user), "id", "abc")
	w := httptest.NewRecorder()
	h.APIRevokeToken(w, r)

	assertAPIErrorStatus(t, w, http.StatusBadRequest)
}

func TestAPIRevokeTokenNotFound(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "wade", "wade@caslink.test")

	r := withChiURLParam(withUser(httptest.NewRequest(http.MethodDelete, "/api/v1/users/tokens/999999", nil), user), "id", "999999")
	w := httptest.NewRecorder()
	h.APIRevokeToken(w, r)

	assertAPIErrorStatus(t, w, http.StatusNotFound)
}

func TestAPIRevokeTokenSuccess(t *testing.T) {
	h, authService, tokenService, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "xena", "xena@caslink.test")

	_, err := tokenService.CreateToken(context.Background(), user.ID, "user", "api-token", nil, nil)
	if err != nil {
		t.Fatalf("seed CreateToken failed: %v", err)
	}
	tokens, _ := tokenService.ListTokens(context.Background(), "user", user.ID)

	r := withChiURLParam(withUser(httptest.NewRequest(http.MethodDelete, "/api/v1/users/tokens/"+itoa64(tokens[0].ID), nil), user), "id", itoa64(tokens[0].ID))
	w := httptest.NewRecorder()
	h.APIRevokeToken(w, r)

	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d: %s", w.Code, w.Body.String())
	}

	remaining, _ := tokenService.ListTokens(context.Background(), "user", user.ID)
	if len(remaining) != 0 {
		t.Errorf("expected token to be revoked, got %d remaining", len(remaining))
	}
}

// ---- APITokens / APISettings / APISecurity ----

func TestAPITokensUnauthorized(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/users/tokens", nil)
	w := httptest.NewRecorder()
	h.APITokens(w, r)

	assertAPIErrorStatus(t, w, http.StatusUnauthorized)
}

func TestAPITokensEmptySuccess(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "yuki", "yuki@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodGet, "/api/v1/users/tokens", nil), user)
	w := httptest.NewRecorder()
	h.APITokens(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		Data []interface{} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if len(env.Data) != 0 {
		t.Errorf("expected empty token list, got %d", len(env.Data))
	}
}

func TestAPIGetTokenReturnsOwnerScopedMetadataOnly(t *testing.T) {
	h, authService, tokenService, _, _ := newUserTestHandler(t)
	owner := seedUser(t, authService, "tokenowner", "tokenowner@caslink.test")
	other := seedUser(t, authService, "tokenother", "tokenother@caslink.test")
	plaintext, err := tokenService.CreateToken(context.Background(), owner.ID, "user", "cli", []string{"global"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := tokenService.ListTokens(context.Background(), "user", owner.ID)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("ListTokens = %v, %v", tokens, err)
	}
	tokenID := itoa64(tokens[0].ID)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users/tokens/"+tokenID, nil)
	request = withBearer(request, &service.TokenRecord{ID: 10, OwnerType: "user", OwnerID: owner.ID})
	request = withChiURLParam(request, "token_id", tokenID)
	response := httptest.NewRecorder()
	h.APIGetToken(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("owner detail status = %d: %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), plaintext) {
		t.Fatal("token detail exposed the plaintext bearer token")
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/users/tokens/"+tokenID, nil)
	request = withBearer(request, &service.TokenRecord{ID: 11, OwnerType: "user", OwnerID: other.ID})
	request = withChiURLParam(request, "token_id", tokenID)
	response = httptest.NewRecorder()
	h.APIGetToken(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("cross-owner detail status = %d: %s", response.Code, response.Body.String())
	}
}

func TestAPISettingsUnauthorized(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/users/settings", nil)
	w := httptest.NewRecorder()
	h.APISettings(w, r)

	assertAPIErrorStatus(t, w, http.StatusUnauthorized)
}

func TestAPISettingsSuccess(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "zack", "zack@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodGet, "/api/v1/users/settings", nil), user)
	w := httptest.NewRecorder()
	h.APISettings(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	for _, omitted := range []string{`"show_activity"`, `"searchable"`, `"account":`, `"privacy":`, `"notifications":`, `"appearance":`} {
		if strings.Contains(w.Body.String(), omitted) {
			t.Errorf("account settings API exposed unexpected field %s", omitted)
		}
	}
	for _, key := range []string{`"display_name"`, `"bio"`, `"location"`, `"website"`, `"timezone"`} {
		if !strings.Contains(w.Body.String(), key) {
			t.Errorf("account settings response omitted %s: %s", key, w.Body.String())
		}
	}
}

func TestAPIPublicProfileHonorsVisibilityAndEmailChoice(t *testing.T) {
	h, authService, _, _, st := newUserTestHandler(t)
	user := seedUser(t, authService, "public-user", "public-user@caslink.test")
	requestProfile := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/users/public-user", nil)
		r = withChiURLParam(r, "username", "public-user")
		w := httptest.NewRecorder()
		h.APIPublicProfile(w, r)
		return w
	}
	public := requestProfile()
	if public.Code != http.StatusOK || strings.Contains(public.Body.String(), user.Email) {
		t.Fatalf("public profile status/body exposed a private email: %d %s", public.Code, public.Body.String())
	}
	if _, err := st.UsersDB.Exec(`UPDATE users SET show_email=1 WHERE id=?`, user.ID); err != nil {
		t.Fatalf("enable public email: %v", err)
	}
	withEmail := requestProfile()
	if withEmail.Code != http.StatusOK || !strings.Contains(withEmail.Body.String(), user.Email) {
		t.Fatalf("public email choice not applied: %d %s", withEmail.Code, withEmail.Body.String())
	}
	if _, err := st.UsersDB.Exec(`UPDATE users SET searchable=0 WHERE id=?`, user.ID); err != nil {
		t.Fatalf("disable legacy directory preference: %v", err)
	}
	if stillPublic := requestProfile(); stillPublic.Code != http.StatusOK {
		t.Fatalf("public profile was hidden by a directory-only preference: %d %s", stillPublic.Code, stillPublic.Body.String())
	}
	if _, err := st.UsersDB.Exec(`UPDATE users SET visibility='private' WHERE id=?`, user.ID); err != nil {
		t.Fatalf("make profile private: %v", err)
	}
	if hidden := requestProfile(); hidden.Code != http.StatusNotFound {
		t.Fatalf("private public-profile lookup status = %d, want 404", hidden.Code)
	}
}

func TestPublicProfileIgnoresLegacyDirectoryPreference(t *testing.T) {
	h, authService, _, _, st := newUserTestHandler(t)
	user := seedUser(t, authService, "public-page-user", "public-page@caslink.test")
	if _, err := st.UsersDB.Exec(`UPDATE users SET searchable=0 WHERE id=?`, user.ID); err != nil {
		t.Fatalf("disable legacy directory preference: %v", err)
	}
	r := httptest.NewRequest(http.MethodGet, "/public-page-user", nil)
	r = withChiURLParam(r, "username", user.Username)
	w := httptest.NewRecorder()
	h.PublicProfile(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("public profile was hidden by a directory-only preference: %d %s", w.Code, w.Body.String())
	}
}

func TestAPIUpdateSettingsPersistsTimezone(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "timezone-api-user", "timezone-api@caslink.test")
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings", strings.NewReader(`{"location":"Tokyo","website":"https://example.test/profile","timezone":"Asia/Tokyo"}`))
	request.Header.Set("Content-Type", "application/json")
	request = withUser(request, user)
	response := httptest.NewRecorder()
	h.APIUpdateSettings(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH settings status = %d: %s", response.Code, response.Body.String())
	}
	updated, err := authService.GetUserAccountSettings(context.Background(), user.ID)
	if err != nil || updated.Timezone == nil || *updated.Timezone != "Asia/Tokyo" || updated.Location != "Tokyo" || updated.Website != "https://example.test/profile" {
		t.Fatalf("stored account settings = %+v, err = %v", updated, err)
	}
}

func TestAPIUpdateSettingsRejectsAppearanceSection(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "appearance-api", "appearance-api@caslink.test")
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings", strings.NewReader(`{"appearance":{"theme":"light","font_size":"large","reduce_motion":true,"date_format":"DD/MM/YYYY","time_format":"12h"}}`))
	request.Header.Set("Content-Type", "application/json")
	request = withUser(request, user)
	response := httptest.NewRecorder()
	h.APIUpdateSettings(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("nested appearance update status = %d, want 400: %s", response.Code, response.Body.String())
	}
}

func TestAPIAppearanceSettingsUseFlatPartialResource(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "appearance-resource", "appearance-resource@caslink.test")
	get := withUser(httptest.NewRequest(http.MethodGet, "/api/v1/users/settings/appearance", nil), user)
	response := httptest.NewRecorder()
	h.APIAppearanceSettings(response, get)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"appearance":`) {
		t.Fatalf("GET appearance settings = %d %s", response.Code, response.Body.String())
	}
	patch := withUser(httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings/appearance", strings.NewReader(`{"theme":"light"}`)), user)
	response = httptest.NewRecorder()
	h.APIUpdateAppearanceSettings(response, patch)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH appearance settings = %d %s", response.Code, response.Body.String())
	}
	updated, err := authService.GetUserByID(context.Background(), user.ID)
	if err != nil || updated.Theme != "light" || updated.FontSize != "medium" || updated.DateFormat != "auto" || updated.TimeFormat != "auto" {
		t.Fatalf("partial appearance update = %+v, err=%v", updated, err)
	}
	unknown := withUser(httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings/appearance", strings.NewReader(`{"unknown":true}`)), user)
	response = httptest.NewRecorder()
	h.APIUpdateAppearanceSettings(response, unknown)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown appearance field status = %d, want 400", response.Code)
	}
}

func TestAPIPrivacySettingsUseFlatPartialResource(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "privacy-resource", "privacy-resource@caslink.test")
	patch := withUser(httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings/privacy", strings.NewReader(`{"visibility":"private"}`)), user)
	response := httptest.NewRecorder()
	h.APIUpdatePrivacySettings(response, patch)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"privacy":`) {
		t.Fatalf("PATCH privacy settings = %d %s", response.Code, response.Body.String())
	}
	updated, err := authService.GetUserByID(context.Background(), user.ID)
	if err != nil || updated.Visibility != "private" || updated.OrgVisibility != user.OrgVisibility {
		t.Fatalf("partial privacy update = %+v, err=%v", updated, err)
	}
	unknown := withUser(httptest.NewRequest(http.MethodPatch, "/api/v1/users/settings/privacy", strings.NewReader(`{"unknown":true}`)), user)
	response = httptest.NewRecorder()
	h.APIUpdatePrivacySettings(response, unknown)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unknown privacy field status = %d, want 400", response.Code)
	}
}

func TestAPISecurityUnauthorized(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/users/security", nil)
	w := httptest.NewRecorder()
	h.APISecurity(w, r)

	assertAPIErrorStatus(t, w, http.StatusUnauthorized)
}

func TestAPISecurityReflectsTOTPState(t *testing.T) {
	h, authService, _, _, st := newUserTestHandler(t)
	user := seedUser(t, authService, "abel", "abel@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodGet, "/api/v1/users/security", nil), user)
	w := httptest.NewRecorder()
	h.APISecurity(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	var env struct {
		Data struct {
			TOTPEnabled bool `json:"totp_enabled"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if env.Data.TOTPEnabled {
		t.Error("expected totp_enabled=false before TOTP is enabled")
	}

	totpService := service.NewTOTPService(st, []byte("0123456789abcdef0123456789abcdef"), 1)
	secret, err := totpService.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	if _, err := totpService.EnableTOTP(user.ID, secret); err != nil {
		t.Fatalf("EnableTOTP failed: %v", err)
	}

	// getUserFromRequest returns the *same* pre-fetched user struct that was
	// attached to the context, so it will NOT reflect the TOTP change made
	// after that context was built. Re-fetch a fresh user via GetUserByID to
	// exercise the up-to-date value through the Bearer path instead.
	fresh, err := authService.GetUserByID(context.Background(), user.ID)
	if err != nil {
		t.Fatalf("GetUserByID failed: %v", err)
	}
	if !fresh.TOTPEnabled {
		t.Fatal("expected TOTPEnabled=true after EnableTOTP on a freshly-fetched user")
	}

	rec := &service.TokenRecord{OwnerType: "user", OwnerID: user.ID}
	r2 := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/users/security", nil), rec)
	w2 := httptest.NewRecorder()
	h.APISecurity(w2, r2)

	var env2 struct {
		Data struct {
			TOTPEnabled bool `json:"totp_enabled"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w2.Body.Bytes(), &env2); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if !env2.Data.TOTPEnabled {
		t.Error("expected totp_enabled=true after EnableTOTP, resolved via Bearer -> GetUserByID")
	}
}

// ---- Dashboard ----

func TestUserDashboardUnauthenticatedRedirects(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	w := httptest.NewRecorder()
	h.Dashboard(w, r)

	if w.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/server/auth/login" {
		t.Errorf("expected redirect to /server/auth/login, got %q", loc)
	}
}

func TestDashboardAuthorizedEmptyURLs(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "bea", "bea@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodGet, "/dashboard", nil), user)
	w := httptest.NewRecorder()
	h.Dashboard(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDashboardCreatedFlash(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "cid", "cid@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodGet, "/dashboard?created=abc123", nil), user)
	w := httptest.NewRecorder()
	h.Dashboard(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestDashboardDeletedFlash(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "dot", "dot@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodGet, "/dashboard?deleted=abc123", nil), user)
	w := httptest.NewRecorder()
	h.Dashboard(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

// ---- Bulk ----

func TestBulkUnauthenticatedRedirects(t *testing.T) {
	h, _, _, _, _ := newUserTestHandler(t)

	r := httptest.NewRequest(http.MethodGet, "/users/bulk", nil)
	w := httptest.NewRecorder()
	h.Bulk(w, r)

	if w.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/server/auth/login" {
		t.Errorf("expected redirect to /server/auth/login, got %q", loc)
	}
}

func TestBulkAuthorized(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "eli", "eli@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodGet, "/users/bulk", nil), user)
	w := httptest.NewRecorder()
	h.Bulk(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestBulkImportErrorFlash(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "fay", "fay@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodGet, "/users/bulk?import_error=bad+file", nil), user)
	w := httptest.NewRecorder()
	h.Bulk(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestBulkImportedSuccessWithErrorsFlash(t *testing.T) {
	h, authService, _, _, _ := newUserTestHandler(t)
	user := seedUser(t, authService, "gus", "gus@caslink.test")

	r := withUser(httptest.NewRequest(http.MethodGet, "/users/bulk?imported=1&success=5&errors=2", nil), user)
	w := httptest.NewRecorder()
	h.Bulk(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

// ---- shared assertion helper ----

// assertAPIErrorStatus verifies the canonical error envelope shape and the
// expected HTTP status.
func assertAPIErrorStatus(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("expected %d, got %d: %s", status, w.Code, w.Body.String())
	}
	var env struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if env.OK {
		t.Error("expected ok=false in the canonical error envelope")
	}
}

func TestUserNotificationPreferencesPageAndNoJavaScriptSave(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	h.SetNotificationService(service.NewNotificationService(st))
	user := seedUser(t, auth, "notify-prefs", "notify-prefs@caslink.test")
	get := withUser(httptest.NewRequest(http.MethodGet, "/users/settings/notifications", nil), user)
	getResponse := httptest.NewRecorder()
	h.NotificationPreferences(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), `name="webui_profile_updated" checked`) || strings.Contains(getResponse.Body.String(), `name="email_api_token_created"`) || strings.Contains(getResponse.Body.String(), `name="email_api_token_revoked"`) || !strings.Contains(getResponse.Body.String(), "Two-factor authentication changed") || !strings.Contains(getResponse.Body.String(), "Security (required)") {
		t.Fatalf("preferences page status=%d body=%s", getResponse.Code, getResponse.Body.String())
	}
	post := withUser(httptest.NewRequest(http.MethodPost, "/users/settings/notifications", strings.NewReader("webui_api_token_created=on&email_api_token_created=on&webui_api_token_revoked=on")), user)
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postResponse := httptest.NewRecorder()
	h.NotificationPreferences(postResponse, post)
	if postResponse.Code != http.StatusSeeOther || !strings.Contains(postResponse.Header().Get("Location"), "/users/settings/notifications?saved=1") {
		t.Fatalf("preferences POST status=%d location=%q", postResponse.Code, postResponse.Header().Get("Location"))
	}
	prefs, err := h.notificationService.UserPreferences(context.Background(), user.ID)
	if err != nil || prefs.WebUI["profile_updated"] || !prefs.WebUI["api_token_created"] || !prefs.WebUI["api_token_revoked"] || prefs.Email["api_token_created"] || prefs.Email["api_token_revoked"] {
		t.Fatalf("saved preferences=%+v err=%v", prefs, err)
	}
}

func TestUserNotificationCenterClearNoJSAndAPI(t *testing.T) {
	h, auth, _, _, st := newUserTestHandler(t)
	notifications := service.NewNotificationService(st)
	h.SetNotificationService(notifications)
	user := seedUser(t, auth, "notify-clear", "notify-clear@caslink.test")
	if _, err := notifications.CreateUserNotification(context.Background(), user.ID, "info", "Clear me", "Owned notification", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := notifications.CreateUserNotification(context.Background(), user.ID+1000, "info", "Keep me", "Other owner's notification", ""); err != nil {
		t.Fatal(err)
	}
	readItem, err := notifications.CreateUserNotification(context.Background(), user.ID, "info", "Read me", "Owner-scoped read", "")
	if err != nil {
		t.Fatal(err)
	}
	readRequest := withBearer(httptest.NewRequest(http.MethodPost, "/api/v1/users/notifications/"+readItem.ID+"/read", nil), &service.TokenRecord{OwnerType: "user", OwnerID: user.ID})
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("notification_id", readItem.ID)
	readRequest = readRequest.WithContext(context.WithValue(readRequest.Context(), chi.RouteCtxKey, routeContext))
	readResponse := httptest.NewRecorder()
	h.APINotifications(readResponse, readRequest)
	compact := compactJSONForTest(t, readResponse.Body.String())
	if readResponse.Code != http.StatusOK || !strings.Contains(compact, `"id":"`+readItem.ID+`"`) || !strings.Contains(compact, `"read":true`) {
		t.Fatalf("notification read POST status=%d body=%s", readResponse.Code, readResponse.Body.String())
	}
	patchRequest := withBearer(httptest.NewRequest(http.MethodPatch, "/api/v1/users/notifications/"+readItem.ID, nil), &service.TokenRecord{OwnerType: "user", OwnerID: user.ID})
	patchResponse := httptest.NewRecorder()
	h.APINotifications(patchResponse, patchRequest)
	if patchResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("legacy notification PATCH status=%d, want %d", patchResponse.Code, http.StatusMethodNotAllowed)
	}
	page := withUser(httptest.NewRequest(http.MethodGet, "/users/notifications", nil), user)
	pageResponse := httptest.NewRecorder()
	h.Notifications(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `<dialog open`) || !strings.Contains(pageResponse.Body.String(), `action="/users/notifications/clear"`) || strings.Contains(pageResponse.Body.String(), `http-equiv="refresh"`) {
		t.Fatalf("notification page status=%d body=%s", pageResponse.Code, pageResponse.Body.String())
	}
	history := withUser(httptest.NewRequest(http.MethodGet, "/users/notifications", nil), user)
	history.Header.Set("Accept", "application/json")
	historyResponse := httptest.NewRecorder()
	h.Notifications(historyResponse, history)
	historyJSON := compactJSONForTest(t, historyResponse.Body.String())
	if historyResponse.Code != http.StatusOK || !strings.Contains(historyJSON, `"unread_count":1`) || !strings.Contains(historyJSON, `"title":"Clear me"`) || strings.Contains(historyJSON, `"title":"Keep me"`) {
		t.Fatalf("notification JSON history status=%d body=%s", historyResponse.Code, historyResponse.Body.String())
	}
	post := withUser(httptest.NewRequest(http.MethodPost, "/users/notifications/clear", strings.NewReader("action=clear_all")), user)
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postResponse := httptest.NewRecorder()
	h.Notifications(postResponse, post)
	if postResponse.Code != http.StatusSeeOther || postResponse.Header().Get("Location") != "/users/notifications" {
		t.Fatalf("clear POST status=%d location=%q body=%s", postResponse.Code, postResponse.Header().Get("Location"), postResponse.Body.String())
	}
	owned, err := notifications.ListUserNotifications(context.Background(), user.ID, 10)
	if err != nil || len(owned) != 0 {
		t.Fatalf("cleared notifications=%d err=%v", len(owned), err)
	}
	other, err := notifications.ListUserNotifications(context.Background(), user.ID+1000, 10)
	if err != nil || len(other) != 1 || other[0].Title != "Keep me" {
		t.Fatalf("other owner's notifications=%+v err=%v", other, err)
	}
	api := withBearer(httptest.NewRequest(http.MethodDelete, "/api/v1/users/notifications", nil), &service.TokenRecord{OwnerType: "user", OwnerID: user.ID + 1000})
	apiResponse := httptest.NewRecorder()
	h.APINotifications(apiResponse, api)
	if apiResponse.Code != http.StatusNoContent {
		t.Fatalf("API clear status=%d body=%s", apiResponse.Code, apiResponse.Body.String())
	}
	other, err = notifications.ListUserNotifications(context.Background(), user.ID+1000, 10)
	if err != nil || len(other) != 0 {
		t.Fatalf("API-cleared notifications=%d err=%v", len(other), err)
	}
}
