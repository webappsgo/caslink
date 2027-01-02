package handler

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
)

const maxHelpContentBytes = 256 << 10

// AdminPagesHelp renders the no-JavaScript editor for public help content.
func (h *AdminHandler) AdminPagesHelp(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromContext(r.Context())
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1>
<p>%s</p>
<form method="post" action="%s/pages/help">
<input type="hidden" name="csrf_token" value="%s">
<label for="help-content">%s</label>
<textarea id="help-content" name="content" rows="24" maxlength="262144">%s</textarea>
<p class="help-text">%s</p>
<button class="btn btn-primary" type="submit">%s</button>
<button class="btn btn-secondary" type="submit" formaction="%s/pages/help/preview">%s</button>
</form>
<form method="post" action="%s/pages/help/delete"><input type="hidden" name="csrf_token" value="%s"><label for="confirm-help-reset">%s</label><input id="confirm-help-reset" name="confirm" required><button class="btn btn-danger" type="submit">%s</button></form>`,
		template.HTMLEscapeString(i18n.T(lang, "admin.nav.help")),
		template.HTMLEscapeString(i18n.T(lang, "admin.pages_help.description")),
		template.HTMLEscapeString(h.basePath()),
		template.HTMLEscapeString(csrfTokenFromRequest(r)),
		template.HTMLEscapeString(i18n.T(lang, "admin.pages_help.content_label")),
		template.HTMLEscapeString(jsonutil.SanitizeText(h.cfg.Server.Pages.Help.Content, "")),
		template.HTMLEscapeString(i18n.T(lang, "admin.pages_help.markdown_hint")),
		template.HTMLEscapeString(i18n.T(lang, "common.save")),
		template.HTMLEscapeString(h.basePath()),
		template.HTMLEscapeString(i18n.T(lang, "admin.pages_help.preview")),
		template.HTMLEscapeString(h.basePath()),
		template.HTMLEscapeString(csrfTokenFromRequest(r)),
		template.HTMLEscapeString(i18n.Tf(lang, "admin.operator_pages.reset_confirmation", "page", "help")),
		template.HTMLEscapeString(i18n.T(lang, "admin.operator_pages.reset")),
	)
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.T(lang, "admin.pages_help.saved")
	}
	h.adminLayout(w, r, i18n.T(lang, "admin.nav.help"), "/pages/help", template.HTML(content), flash, "")
}

// AdminPagesHelpSave stores the canonical Markdown help source.
func (h *AdminHandler) AdminPagesHelpSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxHelpContentBytes)
	if err := r.ParseForm(); err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.help"), "/pages/help", "", "", i18n.Tr(r, "errors.bad_request"))
		return
	}
	contentValue := r.FormValue("content")
	stored := h.cfg.Server.Pages.Help.Content
	if contentValue != stored && contentValue == jsonutil.SanitizeText(stored, "") {
		contentValue = stored
	}
	if err := h.saveHelpContent(contentValue); err != nil {
		key := "admin.operator_pages.save_failed"
		if len(contentValue) > maxHelpContentBytes {
			key = "admin.operator_pages.invalid_content"
		}
		h.adminLayout(w, r, i18n.Tr(r, "admin.nav.help"), "/pages/help", "", "", i18n.Tr(r, key))
		return
	}
	h.recordAudit(r, nil, "admin.pages.help_updated", "server.pages.help.content", "")
	http.Redirect(w, r, h.basePath()+"/pages/help?saved=1", http.StatusSeeOther)
}

// APIAdminPagesHelp serves the machine-readable help page settings endpoint.
func (h *AdminHandler) APIAdminPagesHelp(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		jsonAdminOK(w, map[string]any{"content": jsonutil.SanitizeText(h.cfg.Server.Pages.Help.Content, ""), "format": "markdown"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxHelpContentBytes)
	var body struct {
		Content string `json:"content"`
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
	if body.Content != h.cfg.Server.Pages.Help.Content && body.Content == jsonutil.SanitizeText(h.cfg.Server.Pages.Help.Content, "") {
		body.Content = h.cfg.Server.Pages.Help.Content
	}
	if err := h.saveHelpContent(body.Content); err != nil {
		if len(body.Content) > maxHelpContentBytes {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_CONTENT", i18n.Tr(r, "admin.operator_pages.invalid_content"))
		} else {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", i18n.Tr(r, "admin.operator_pages.save_failed"))
		}
		return
	}
	h.recordAudit(r, nil, "admin.pages.help_updated", "server.pages.help.content", "")
	jsonAdminOK(w, map[string]any{"saved": true})
}

func (h *AdminHandler) saveHelpContent(content string) error {
	if len(content) > maxHelpContentBytes {
		return fmt.Errorf("help content must be at most %d bytes", maxHelpContentBytes)
	}
	if err := config.SetDropInValue(h.configDir, "pages.yml", []string{"page", "help", "content"}, content); err != nil {
		return err
	}
	h.cfg.Server.Pages.Help.Content = content
	return nil
}
