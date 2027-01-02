package handler

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

const maxOperatorPageBytes = 256 << 10

var operatorPageNames = []string{"about", "privacy", "terms"}

func (h *AdminHandler) AdminOperatorPages(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	var links strings.Builder
	fmt.Fprintf(&links, "<h1 class=\"page-title\">%s</h1><p>%s</p><ul>", template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.title")), template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.description")))
	for _, name := range operatorPageNames {
		fmt.Fprintf(&links, `<li><a href="%s/pages/%s">%s</a></li>`, template.HTMLEscapeString(h.basePath()), name, template.HTMLEscapeString(operatorPageTitle(lang, name)))
	}
	fmt.Fprintf(&links, `<li><a href="%s/footer">%s</a></li>`, template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(operatorPageTitle(lang, "footer")))
	fmt.Fprintf(&links, `</ul><p><a href="%s/pages/contact">%s</a></p><p><a href="%s/pages/help">%s</a></p>`, template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.contact")), template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.help")))
	title := i18n.T(lang, "admin.operator_pages.title")
	h.adminLayout(w, r, title, "/pages", template.HTML(links.String()), "", "")
}

func (h *AdminHandler) APIAdminOperatorPages(w http.ResponseWriter, r *http.Request) {
	content := h.cfg.Server.Branding.Content
	jsonAdminOK(w, map[string]any{
		"header": content.Header,
		"about":  content.About,
		"terms":  content.Terms,
		"footer": content.Footer,
		"help":   h.cfg.Server.Pages.Help,
		"contact": map[string]any{
			"enabled":          h.cfg.Server.Pages.Contact.Enabled,
			"recipient_email":  h.cfg.Server.Contact.General.Email,
			"captcha":          h.cfg.Server.Pages.Contact.Captcha,
			"captcha_site_key": h.cfg.Server.Pages.Contact.CaptchaSiteKey,
			"success_message":  h.cfg.Server.Pages.Contact.SuccessMessage,
		},
		"privacy": map[string]any{"content": content.Privacy, "settings": h.cfg.Server.Privacy},
	})
}

func operatorPageTitle(lang, name string) string {
	switch name {
	case "header":
		return i18n.T(lang, "admin.operator_pages.header")
	case "about":
		return i18n.T(lang, "admin.operator_pages.about")
	case "privacy":
		return i18n.T(lang, "admin.operator_pages.privacy")
	case "terms":
		return i18n.T(lang, "admin.operator_pages.terms")
	case "footer":
		return i18n.T(lang, "admin.operator_pages.footer")
	default:
		return cases.Title(language.Und).String(name)
	}
}

func (h *AdminHandler) operatorPage(name string) *config.OperatorContentConfig {
	content := &h.cfg.Server.Branding.Content
	switch name {
	case "header":
		return &content.Header
	case "about":
		return &content.About
	case "privacy":
		return &content.Privacy
	case "terms":
		return &content.Terms
	case "footer":
		return &content.Footer
	default:
		return nil
	}
}

func (h *AdminHandler) AdminOperatorPage(w http.ResponseWriter, r *http.Request) {
	name := operatorPageName(r)
	entry := h.operatorPage(name)
	if entry == nil {
		http.NotFound(w, r)
		return
	}
	lang := i18n.LangFromContext(r.Context())
	format := entry.Format
	if format == "" {
		format = "md"
	}
	content := operatorPageBody(entry.Body, lang)
	base := h.basePath() + "/pages/" + name
	if name == "footer" {
		base = h.basePath() + "/footer"
	}
	pageTitle := operatorPageTitle(lang, name)
	form := fmt.Sprintf(`<h1 class="page-title">%s</h1>
<p>%s</p>
<form method="post" action="%s">
<input type="hidden" name="csrf_token" value="%s">
<input type="hidden" name="language" value="%s">
<label for="format">%s</label><select id="format" name="format">%s</select>
<label for="content">%s</label><textarea id="content" name="content" rows="24" maxlength="262144">%s</textarea>
<button class="btn btn-primary" type="submit" name="action" value="save">%s</button>
<button class="btn btn-outline" type="submit" formaction="%s/preview">%s</button>
</form>`, template.HTMLEscapeString(pageTitle), template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.description")), template.HTMLEscapeString(base), template.HTMLEscapeString(csrfTokenFromRequest(r)), template.HTMLEscapeString(lang), template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.format")), operatorFormatOptions(name, format), template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.content")), template.HTMLEscapeString(content), template.HTMLEscapeString(i18n.T(lang, "common.save")), template.HTMLEscapeString(base), template.HTMLEscapeString(i18n.T(lang, "admin.pages_help.preview")))
	if name == "about" || name == "privacy" || name == "terms" {
		form += fmt.Sprintf(`<form method="post" action="%s/delete"><input type="hidden" name="csrf_token" value="%s"><label for="confirm-reset">%s</label><input id="confirm-reset" name="confirm" required><button class="btn btn-danger" type="submit">%s</button></form>`, template.HTMLEscapeString(base), template.HTMLEscapeString(csrfTokenFromRequest(r)), template.HTMLEscapeString(i18n.Tf(lang, "admin.operator_pages.reset_confirmation", "page", name)), template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.reset")))
	}
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.T(lang, "admin.operator_pages.saved")
	}
	h.adminLayout(w, r, pageTitle, "/pages/"+name, template.HTML(form), flash, "")
}

func (h *AdminHandler) AdminOperatorPageSave(w http.ResponseWriter, r *http.Request) {
	name := operatorPageName(r)
	entry := h.operatorPage(name)
	if entry == nil {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOperatorPageBytes)
	lang := i18n.LangFromContext(r.Context())
	title := operatorPageTitle(lang, name)
	activePath := "/pages/" + name
	if name == "footer" {
		activePath = "/footer"
	}
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		h.adminLayout(w, r, title, activePath, "", "", i18n.T(lang, "admin.i2p.invalid_form"))
		return
	}
	if r.FormValue("action") == "reset" {
		if err := h.resetOperatorPage(name); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			h.adminLayout(w, r, title, activePath, "", "", i18n.T(lang, "admin.operator_pages.save_failed"))
			return
		}
	} else if err := h.saveOperatorPageLanguage(name, r.FormValue("format"), r.FormValue("language"), r.FormValue("content")); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		h.adminLayout(w, r, title, activePath, "", "", i18n.T(lang, "admin.operator_pages.invalid_content"))
		return
	}
	h.recordAudit(r, nil, "admin.pages.content_updated", "branding.content."+name, "")
	http.Redirect(w, r, h.basePath()+activePath+"?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) AdminOperatorPageDelete(w http.ResponseWriter, r *http.Request) {
	name := operatorPageName(r)
	if name != "help" && h.operatorPage(name) == nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil || r.FormValue("confirm") != name {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	if name == "help" {
		if err := config.DeleteDropInValue(h.configDir, "pages.yml", []string{"page", "help", "content"}); err != nil {
			http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
			return
		}
		h.cfg.Server.Pages.Help.Content = ""
	} else if err := h.resetOperatorPage(name); err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	h.recordAudit(r, nil, "admin.pages.content_reset", "server.pages."+name, "")
	http.Redirect(w, r, h.basePath()+"/pages/"+name+"?reset=1", http.StatusSeeOther)
}

func (h *AdminHandler) AdminOperatorPagePreview(w http.ResponseWriter, r *http.Request) {
	name := operatorPageName(r)
	if name != "help" && name != "about" && name != "privacy" && name != "terms" {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOperatorPageBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	format, content := strings.ToLower(strings.TrimSpace(r.FormValue("format"))), any(r.FormValue("content"))
	if name == "help" {
		format = "md"
	}
	if format == "" {
		format = "md"
	}
	if (format != "md" && format != "html" && format != "txt") || validateOperatorBody(content) != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	renderer := &PagesHandler{cfg: h.cfg}
	localized := operatorPageBody(content, i18n.LangFromContext(r.Context()))
	preview := renderer.renderOperatorContent(r, name, renderer.replaceOperatorVariables(r, localized), format)
	lang := i18n.LangFromContext(r.Context())
	body := template.HTML("<h1>" + template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.preview_heading")) + "</h1>" + string(preview) + "<p><a href=\"" + template.HTMLEscapeString(h.basePath()+"/pages/"+name) + "\">" + template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.return_to_editor")) + "</a></p>")
	h.adminLayout(w, r, operatorPageTitle(lang, name), "/pages/"+name, body, "", "")
}

func (h *AdminHandler) APIAdminOperatorPage(w http.ResponseWriter, r *http.Request) {
	name := operatorPageName(r)
	entry := h.operatorPage(name)
	if entry == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		jsonAdminOK(w, map[string]any{"format": entry.Format, "body": entry.Body})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOperatorPageBytes)
	var body struct {
		Format string `json:"format"`
		Body   any    `json:"body"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "errors.bad_request"))
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "errors.bad_request"))
		return
	}
	if validateOperatorBody(body.Body) != nil || !validOperatorFormat(name, body.Format) {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_CONTENT", i18n.Tr(r, "admin.operator_pages.invalid_content"))
		return
	}
	if err := h.saveOperatorPage(name, body.Format, body.Body); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", i18n.Tr(r, "admin.operator_pages.save_failed"))
		return
	}
	h.recordAudit(r, nil, "admin.pages.content_updated", "branding.content."+name, "")
	jsonAdminOK(w, map[string]any{"saved": true})
}

func (h *AdminHandler) APIAdminFooter(w http.ResponseWriter, r *http.Request) {
	entry := h.operatorPage("footer")
	if entry == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		renderer := &PagesHandler{cfg: h.cfg}
		content := operatorPageBody(entry.Body, i18n.LangFromContext(r.Context()))
		preview := renderer.renderOperatorContent(r, "footer", renderer.replaceOperatorVariables(r, content), "html")
		jsonAdminOK(w, map[string]any{"html": entry.Body, "preview": string(preview)})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOperatorPageBytes)
	var body struct {
		HTML string `json:"html"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "errors.bad_request"))
		return
	}
	if decoder.Decode(new(any)) != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "errors.bad_request"))
		return
	}
	if validateOperatorBody(body.HTML) != nil {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_CONTENT", i18n.Tr(r, "admin.operator_pages.invalid_content"))
		return
	}
	if err := h.saveOperatorPage("footer", "html", body.HTML); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", i18n.Tr(r, "admin.operator_pages.save_failed"))
		return
	}
	h.recordAudit(r, nil, "admin.pages.content_updated", "branding.content.footer", "")
	renderer := &PagesHandler{cfg: h.cfg}
	preview := renderer.renderOperatorContent(r, "footer", body.HTML, "html")
	jsonAdminOK(w, map[string]any{"html": body.HTML, "preview": string(preview)})
}

func (h *AdminHandler) APIAdminPageReset(w http.ResponseWriter, r *http.Request) {
	name := operatorPageName(r)
	var err error
	switch name {
	case "help":
		err = config.DeleteDropInValue(h.configDir, "pages.yml", []string{"page", "help", "content"})
		if err == nil {
			h.cfg.Server.Pages.Help.Content = ""
		}
	case "about", "privacy", "terms":
		err = h.resetOperatorPage(name)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "RESET_FAILED", i18n.Tr(r, "admin.operator_pages.save_failed"))
		return
	}
	h.recordAudit(r, nil, "admin.pages.content_reset", "server.pages."+name, "")
	jsonAdminOK(w, map[string]string{"reset": name})
}

func (h *AdminHandler) APIAdminPagePreview(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "page")
	if name == "" {
		name = r.PathValue("page")
	}
	if name == "" {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) > 1 && parts[len(parts)-1] == "preview" {
			name = parts[len(parts)-2]
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOperatorPageBytes)
	var body struct {
		Format  string `json:"format"`
		Content string `json:"content"`
		Body    any    `json:"body"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "errors.bad_request"))
		return
	}
	if decoder.Decode(new(any)) != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "errors.bad_request"))
		return
	}
	format, content := strings.ToLower(strings.TrimSpace(body.Format)), body.Body
	if name == "help" {
		format, content = "md", body.Content
	} else if name != "about" && name != "privacy" && name != "terms" {
		http.NotFound(w, r)
		return
	}
	if format == "" {
		format = "md"
	}
	if (format != "md" && format != "html" && format != "txt") || validateOperatorBody(content) != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_CONTENT", i18n.Tr(r, "admin.operator_pages.invalid_content"))
		return
	}
	renderer := &PagesHandler{cfg: h.cfg}
	localized := operatorPageBody(content, i18n.LangFromContext(r.Context()))
	rendered := renderer.renderOperatorContent(r, name, renderer.replaceOperatorVariables(r, localized), format)
	jsonAdminOK(w, map[string]string{"html": string(rendered)})
}

func operatorPageName(r *http.Request) string {
	if name := chi.URLParam(r, "page"); name != "" {
		return name
	}
	if name := r.PathValue("page"); name != "" {
		return name
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}
	return ""
}

func operatorPageBody(value any, language string) string {
	if body, ok := value.(string); ok {
		return body
	}
	localized, ok := value.(map[string]any)
	if !ok {
		return ""
	}
	if body, ok := localized[language].(string); ok {
		return body
	}
	if body, ok := localized["default"].(string); ok {
		return body
	}
	return ""
}

func operatorFormatOptions(name, selected string) string {
	formats := []string{"md", "html", "txt"}
	if name == "header" || name == "footer" {
		formats = []string{"html"}
	}
	var result strings.Builder
	for _, format := range formats {
		selectedAttr := ""
		if format == selected {
			selectedAttr = " selected"
		}
		fmt.Fprintf(&result, `<option value="%s"%s>%s</option>`, format, selectedAttr, format)
	}
	return result.String()
}

func validOperatorFormat(name, format string) bool {
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "md"
	}
	if name == "header" || name == "footer" {
		return format == "html"
	}
	return format == "md" || format == "html" || format == "txt"
}

func (h *AdminHandler) saveOperatorPage(name, format string, body any) error {
	entry := h.operatorPage(name)
	if entry == nil {
		return fmt.Errorf("unknown page content entry")
	}
	if err := validateOperatorBody(body); err != nil {
		return err
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "md"
	}
	if !validOperatorFormat(name, format) {
		return fmt.Errorf("unsupported page content format")
	}
	entryValue := map[string]any{"format": format, "body": body}
	if err := config.SetDropInValue(h.configDir, "branding.yml", []string{"branding", "content", name}, entryValue); err != nil {
		return err
	}
	entry.Format, entry.Body = format, body
	return nil
}

func (h *AdminHandler) saveOperatorPageLanguage(name, format, language, body string) error {
	entry := h.operatorPage(name)
	if entry == nil {
		return fmt.Errorf("unknown page content entry")
	}
	localized, ok := entry.Body.(map[string]any)
	if !ok {
		localized = make(map[string]any)
		if previous, ok := entry.Body.(string); ok && previous != "" {
			localized["default"] = previous
		}
	}
	if language == "" {
		language = "default"
	}
	localized[language] = body
	return h.saveOperatorPage(name, format, localized)
}

func validateOperatorBody(body any) error {
	switch value := body.(type) {
	case string:
		if len(value) > maxOperatorPageBytes {
			return fmt.Errorf("page content exceeds 256 KiB")
		}
	case map[string]any:
		if len(value) == 0 {
			return fmt.Errorf("localized page body must not be empty")
		}
		for language, localized := range value {
			if strings.TrimSpace(language) == "" || strings.ContainsAny(language, " ./\\") {
				return fmt.Errorf("invalid page content language")
			}
			if _, ok := localized.(string); !ok {
				return fmt.Errorf("localized page body values must be text")
			}
			if err := validateOperatorBody(localized); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("page body must be text or a language map")
	}
	return nil
}

func (h *AdminHandler) resetOperatorPage(name string) error {
	if h.operatorPage(name) == nil {
		return fmt.Errorf("unknown page content entry")
	}
	if err := config.DeleteDropInValue(h.configDir, "branding.yml", []string{"branding", "content", name}); err != nil {
		return err
	}
	*h.operatorPage(name) = config.OperatorContentConfig{}
	return nil
}
