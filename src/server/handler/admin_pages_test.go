package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

func TestAdminPagesHelpResetConfirmationIsLocalized(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	for _, lang := range i18n.SupportedLanguages() {
		request := httptest.NewRequest(http.MethodGet, "/server/admin/pages/help?lang="+lang, nil)
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		i18n.LanguageMiddleware(http.HandlerFunc(h.AdminPagesHelp)).ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("language=%s status=%d body=%s", lang, response.Code, response.Body.String())
		}
		if want := i18n.Tf(lang, "admin.operator_pages.reset_confirmation", "page", "help"); !strings.Contains(response.Body.String(), want) {
			t.Errorf("language=%s reset confirmation missing %q", lang, want)
		}
	}
}

func TestAdminOperatorPageResetConfirmationUsesLocalizedPageNames(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	for _, lang := range i18n.SupportedLanguages() {
		for _, page := range []string{"about", "privacy", "terms"} {
			request := httptest.NewRequest(http.MethodGet, "/server/admin/pages/"+page+"?lang="+lang, nil)
			request.AddCookie(cookie)
			request.SetPathValue("page", page)
			response := httptest.NewRecorder()
			i18n.LanguageMiddleware(http.HandlerFunc(h.AdminOperatorPage)).ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("language=%s page=%s status=%d body=%s", lang, page, response.Code, response.Body.String())
			}
			if want := i18n.Tf(lang, "admin.operator_pages.reset_confirmation", "page", page); !strings.Contains(response.Body.String(), want) {
				t.Errorf("language=%s page=%s reset confirmation missing %q", lang, page, want)
			}
		}
	}
}

func TestAdminOperatorPagePreviewControlsAreLocalized(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	for _, lang := range i18n.SupportedLanguages() {
		request := httptest.NewRequest(http.MethodPost, "/server/admin/pages/about/preview?lang="+lang, strings.NewReader("format=md&content=About+the+service"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.SetPathValue("page", "about")
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		i18n.LanguageMiddleware(http.HandlerFunc(h.AdminOperatorPagePreview)).ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("language=%s status=%d body=%s", lang, response.Code, response.Body.String())
		}
		for _, key := range []string{"admin.operator_pages.preview_heading", "admin.operator_pages.return_to_editor"} {
			if want := i18n.T(lang, key); !strings.Contains(response.Body.String(), want) {
				t.Errorf("language=%s preview control %s missing %q", lang, key, want)
			}
		}
	}
}

func TestAPIAdminPagesHelpReadsAndPersistsMarkdown(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	h := &AdminHandler{cfg: cfg, configDir: dir}

	get := httptest.NewRecorder()
	h.APIAdminPagesHelp(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/pages/help", nil))
	if get.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body = %s", get.Code, get.Body.String())
	}
	var envelope struct {
		OK   bool              `json:"ok"`
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(get.Body.Bytes(), &envelope); err != nil || !envelope.OK || envelope.Data["format"] != "markdown" {
		t.Fatalf("GET help response = %+v, err = %v", envelope, err)
	}

	content := "# Caslink help\n\nCreate and manage short links.\n"
	body := `{"content":"# Caslink help\n\nCreate and manage short links.\n"}`
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/pages/help", strings.NewReader(body))
	patch.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	h.APIAdminPagesHelp(updated, patch)
	if updated.Code != http.StatusOK || h.cfg.Server.Pages.Help.Content != content {
		t.Fatalf("PATCH status = %d, configured content = %q, body = %s", updated.Code, h.cfg.Server.Pages.Help.Content, updated.Body.String())
	}

	reloaded, err := config.LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("reload configuration: %v", err)
	}
	if reloaded.Server.Pages.Help.Content != content {
		t.Fatalf("persisted content = %q, want %q", reloaded.Server.Pages.Help.Content, content)
	}
}

func TestAPIAdminPagesHelpSanitizesAndPreservesUnchangedContent(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig(), configDir: t.TempDir()}
	stored := "Read https://example.test/?token=qzhelp123&keep=yes from /etc/caslink and 10.0.0.8"
	h.cfg.Server.Pages.Help.Content = stored
	get := httptest.NewRecorder()
	h.APIAdminPagesHelp(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/pages/help", nil))
	var envelope struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(get.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	shown := envelope.Data["content"]
	for _, forbidden := range []string{"qzhelp123", "/etc/caslink", "10.0.0.8"} {
		if strings.Contains(shown, forbidden) {
			t.Errorf("help API exposed %q", forbidden)
		}
	}
	body, err := json.Marshal(map[string]string{"content": shown})
	if err != nil {
		t.Fatal(err)
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/pages/help", strings.NewReader(string(body)))
	patch.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminPagesHelp(response, patch)
	if response.Code != http.StatusOK || h.cfg.Server.Pages.Help.Content != stored {
		t.Fatalf("unchanged sanitized content was not preserved: status=%d content=%q", response.Code, h.cfg.Server.Pages.Help.Content)
	}
}

func TestAPIAdminPagesHelpRejectsUnknownFields(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig(), configDir: t.TempDir()}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/pages/help", strings.NewReader(`{"content":"ok","enabled":true}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminPagesHelp(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body = %s", response.Code, response.Body.String())
	}
}

func TestAPIAdminPagesHelpLocalizesMalformedJSONError(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig(), configDir: t.TempDir()}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/pages/help?lang=fr", strings.NewReader("{"))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.APIAdminPagesHelp)).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "errors.bad_request")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French help API error missing translated message %q: %s", want, response.Body.String())
	}
}

func TestAPIAdminOperatorPagePersistsAndResetsBrandingContent(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	h := &AdminHandler{cfg: cfg, configDir: dir}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/pages/about", strings.NewReader(`{"format":"md","body":"About this service"}`))
	request.SetPathValue("page", "about")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminOperatorPage(response, request)
	if response.Code != http.StatusOK || cfg.Server.Branding.Content.About.Format != "md" || cfg.Server.Branding.Content.About.Body != "About this service" {
		t.Fatalf("PATCH status = %d, config = %#v, body = %s", response.Code, cfg.Server.Branding.Content.About, response.Body.String())
	}
	reloaded, err := config.LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("reload configuration: %v", err)
	}
	if reloaded.Server.Branding.Content.About.Format != "md" || reloaded.Server.Branding.Content.About.Body != "About this service" {
		t.Fatalf("persisted about content = %#v", reloaded.Server.Branding.Content.About)
	}

	if err := h.resetOperatorPage("about"); err != nil {
		t.Fatalf("reset content: %v", err)
	}
	reloaded, err = config.LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("reload after reset: %v", err)
	}
	if reloaded.Server.Branding.Content.About.Format != "" || reloaded.Server.Branding.Content.About.Body != nil {
		t.Fatalf("reset left content configured: %#v", reloaded.Server.Branding.Content.About)
	}
}

func TestAPIAdminFooterPersistsHTMLAndReturnsSanitizedPreview(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig(), configDir: t.TempDir()}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/footer", strings.NewReader(`{"html":"<p>Custom footer</p><script>alert(1)</script>"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminFooter(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d, body = %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "<script") || !strings.Contains(response.Body.String(), "Custom footer") {
		t.Fatalf("footer response did not return a sanitized preview: %s", response.Body.String())
	}
	if got := h.cfg.Server.Branding.Content.Footer.Body; got != `<p>Custom footer</p><script>alert(1)</script>` {
		t.Fatalf("stored footer = %#v", got)
	}
}

func TestAPIAdminOperatorPageLocalizesMalformedJSONError(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig(), configDir: t.TempDir()}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/pages/about?lang=fr", strings.NewReader("{"))
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("page", "about")
	response := httptest.NewRecorder()
	i18n.LanguageMiddleware(http.HandlerFunc(h.APIAdminOperatorPage)).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
	}
	want := i18n.T("fr", "errors.bad_request")
	if !strings.Contains(response.Body.String(), want) {
		t.Fatalf("French page API error missing translated message %q: %s", want, response.Body.String())
	}
}

func TestAPIAdminOperatorPageRejectsInvalidHeaderFormat(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig(), configDir: t.TempDir()}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/pages/header", strings.NewReader(`{"format":"md","body":"<b>hello</b>"}`))
	request.SetPathValue("page", "header")
	response := httptest.NewRecorder()
	h.APIAdminOperatorPage(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body = %s", response.Code, response.Body.String())
	}
}

func TestAdminOperatorPageLanguageSavePreservesOtherLocales(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Branding.Content.About = config.OperatorContentConfig{
		Format: "md",
		Body:   map[string]any{"default": "English", "fr": "Français"},
	}
	h := &AdminHandler{cfg: cfg, configDir: t.TempDir()}
	if err := h.saveOperatorPageLanguage("about", "md", "fr", "Contenu français"); err != nil {
		t.Fatalf("save localized page: %v", err)
	}
	localized, ok := h.cfg.Server.Branding.Content.About.Body.(map[string]any)
	if !ok || localized["default"] != "English" || localized["fr"] != "Contenu français" {
		t.Fatalf("localized body = %#v", h.cfg.Server.Branding.Content.About.Body)
	}
	reloaded, err := config.LoadServerConfigFromDir(h.configDir)
	if err != nil {
		t.Fatalf("reload configuration: %v", err)
	}
	localized, ok = reloaded.Server.Branding.Content.About.Body.(map[string]any)
	if !ok || localized["default"] != "English" || localized["fr"] != "Contenu français" {
		t.Fatalf("persisted localized body = %#v", reloaded.Server.Branding.Content.About.Body)
	}
}

func TestAdminOperatorPagesAndEditorRenderNoJavaScriptForms(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/pages", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminOperatorPages(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "/server/admin/pages/about") || !strings.Contains(response.Body.String(), "/server/admin/pages/contact") || !strings.Contains(response.Body.String(), "/server/admin/footer") || strings.Contains(response.Body.String(), "/server/admin/pages/header") || strings.Contains(response.Body.String(), "/server/admin/pages/footer") {
		t.Fatalf("pages index status=%d body=%s", response.Code, response.Body.String())
	}

	editRequest := httptest.NewRequest(http.MethodGet, "/server/admin/pages/about", nil)
	editRequest.SetPathValue("page", "about")
	editRequest.AddCookie(cookie)
	editResponse := httptest.NewRecorder()
	h.AdminOperatorPage(editResponse, editRequest)
	if editResponse.Code != http.StatusOK || !strings.Contains(editResponse.Body.String(), `method="post"`) || !strings.Contains(editResponse.Body.String(), `/pages/about/delete`) || !strings.Contains(editResponse.Body.String(), `name="content"`) || !strings.Contains(editResponse.Body.String(), `/pages/about/preview`) {
		t.Fatalf("editor status=%d body=%s", editResponse.Code, editResponse.Body.String())
	}
}

func TestAdminOperatorPageSaveAndResetUsePostRedirectGet(t *testing.T) {
	h, authService, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	post := func(values url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/server/admin/pages/about", strings.NewReader(values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("page", "about")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.AdminOperatorPageSave(w, r)
		return w
	}
	saved := post(url.Values{"action": {"save"}, "format": {"md"}, "language": {"default"}, "content": {"Operator update"}})
	savedBody, _ := h.cfg.Server.Branding.Content.About.Body.(map[string]any)
	if saved.Code != http.StatusSeeOther || savedBody["default"] != "Operator update" {
		t.Fatalf("save status=%d content=%#v", saved.Code, h.cfg.Server.Branding.Content.About.Body)
	}
	resetRequest := httptest.NewRequest(http.MethodPost, "/server/admin/pages/about/delete", strings.NewReader(url.Values{"confirm": {"about"}}.Encode()))
	resetRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resetRequest.SetPathValue("page", "about")
	resetRequest.AddCookie(cookie)
	reset := httptest.NewRecorder()
	h.AdminOperatorPageDelete(reset, resetRequest)
	if reset.Code != http.StatusSeeOther || h.cfg.Server.Branding.Content.About.Body != nil {
		t.Fatalf("reset status=%d content=%#v", reset.Code, h.cfg.Server.Branding.Content.About.Body)
	}
}

func TestAPIAdminPagePreviewSanitizesWithoutSaving(t *testing.T) {
	cfg := config.DefaultConfig()
	h := &AdminHandler{cfg: cfg, configDir: t.TempDir()}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/pages/about/preview", strings.NewReader(`{"format":"html","body":"<script>alert(1)</script><p>Safe text</p>"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminPagePreview(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<script>") || !strings.Contains(response.Body.String(), "Safe text") {
		t.Fatalf("preview status=%d body=%s", response.Code, response.Body.String())
	}
	if cfg.Server.Branding.Content.About.Body != nil {
		t.Fatalf("preview changed saved content: %#v", cfg.Server.Branding.Content.About)
	}
}

func TestAPIAdminPageResetRemovesHelpOverride(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	h := &AdminHandler{cfg: cfg, configDir: dir}
	if err := h.saveHelpContent("Customized help"); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/server/admin/pages/help", nil)
	response := httptest.NewRecorder()
	h.APIAdminPageReset(response, request)
	if response.Code != http.StatusOK || cfg.Server.Pages.Help.Content != "" {
		t.Fatalf("reset status=%d content=%q body=%s", response.Code, cfg.Server.Pages.Help.Content, response.Body.String())
	}
	reloaded, err := config.LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if reloaded.Server.Pages.Help.Content != "" {
		t.Fatalf("help override remained after reset: %q", reloaded.Server.Pages.Help.Content)
	}
}
