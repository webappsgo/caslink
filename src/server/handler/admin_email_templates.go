package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
)

func (h *AdminHandler) AdminEmailTemplates(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
			return
		}
		if name == "" {
			http.NotFound(w, r)
			return
		}
		content := r.FormValue("template")
		if r.Form.Has("subject") || r.Form.Has("body") {
			content = "Subject: " + strings.TrimSpace(r.FormValue("subject")) + "\n---\n" + r.FormValue("body")
		}
		if stored, _, getErr := h.emailTemplates.Get(name); getErr == nil && content == sanitizedEmailTemplate(stored) {
			content = stored
		}
		if strings.HasSuffix(r.URL.Path, "/reset") {
			if r.FormValue("confirm") != name {
				h.emailTemplatePage(w, r, name, content, te(r, "reset_confirm"))
				return
			}
			if err := h.emailTemplates.Reset(name); err != nil {
				h.emailTemplatePage(w, r, name, content, te(r, "reset_failed"))
				return
			}
			h.recordAudit(r, nil, "admin.email.template_reset", "server.notifications.email.templates."+name, "")
			http.Redirect(w, r, h.basePath()+"/email/templates/"+url.PathEscape(name)+"?saved=reset", http.StatusSeeOther)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/preview") {
			subject, body, err := h.emailTemplates.RenderContent(name, content, emailSampleData(h.cfg, requestTimestamp(r, time.Now())))
			if err != nil {
				h.emailTemplatePage(w, r, name, content, te(r, "preview_failed"))
				return
			}
			h.emailTemplatePage(w, r, name, content, i18n.Tf(i18n.LangFromContext(r.Context()), "admin.email_templates.preview_subject", "subject", subject)+"\n\n"+body)
			return
		}
		if err := h.emailTemplates.Save(name, content); err != nil {
			h.emailTemplatePage(w, r, name, content, te(r, "save_failed"))
			return
		}
		h.recordAudit(r, nil, "admin.email.template_updated", "server.notifications.email.templates."+name, "")
		http.Redirect(w, r, h.basePath()+"/email/templates/"+url.PathEscape(name)+"?saved=1", http.StatusSeeOther)
		return
	}
	if name == "" {
		h.emailTemplateList(w, r)
		return
	}
	value, _, err := h.emailTemplates.Get(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	h.emailTemplatePage(w, r, name, value, "")
}

func (h *AdminHandler) AdminEmailTemplateTest(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	recipient := strings.TrimSpace(r.FormValue("to"))
	if recipient == "" {
		recipient = strings.TrimSpace(admin.Email)
	}
	address, err := mail.ParseAddress(recipient)
	if recipient == "" || err != nil || address.Address != recipient {
		h.emailTemplatePage(w, r, name, "", te(r, "invalid_test_recipient"))
		return
	}
	content, _, err := h.emailTemplates.Get(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if r.Form.Has("subject") || r.Form.Has("body") {
		content = "Subject: " + strings.TrimSpace(r.FormValue("subject")) + "\n---\n" + r.FormValue("body")
	}
	mailer := h.emailService
	if mailer == nil {
		mailer = service.NewEmailService(h.cfg)
	}
	if mailer == nil || !mailer.SMTPConfigured() {
		h.emailTemplatePage(w, r, name, content, te(r, "delivery_unavailable"))
		return
	}
	subject, err := mailer.SendTemplateTest(recipient, name, content, emailSampleData(h.cfg, requestTimestamp(r, time.Now())))
	if err != nil {
		h.recordAudit(r, &admin.ID, "admin.email.template_test_failed", "server.notifications.email.templates."+name, "recipient="+maskEmailForAudit(recipient))
		h.emailTemplatePage(w, r, name, content, te(r, "test_failed"))
		return
	}
	h.recordAudit(r, &admin.ID, "admin.email.template_test_sent", "server.notifications.email.templates."+name, "recipient="+maskEmailForAudit(recipient))
	h.emailTemplatePage(w, r, name, content, i18n.Tf(i18n.LangFromContext(r.Context()), "admin.email_templates.test_sent", "recipient", maskEmailForAudit(recipient), "name", name, "subject", subject))
}

func (h *AdminHandler) APIAdminEmailTemplateTestAPI(w http.ResponseWriter, r *http.Request) {
	record, ok := getBearerFromRequest(r)
	if !ok || record == nil || !strings.EqualFold(record.OwnerType, "admin") || h.store == nil {
		jsonAdminErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authenticated administrator not found.")
		return
	}
	var admin service.Admin
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := h.store.UsersDB.QueryRowContext(ctx, `SELECT id, username, email FROM admins WHERE id=?`, record.OwnerID).Scan(&admin.ID, &admin.Username, &admin.Email); err != nil {
		jsonAdminErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authenticated administrator not found.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input struct {
		To      string  `json:"to"`
		Subject *string `json:"subject"`
		Body    *string `json:"body"`
	}
	if err := decoder.Decode(&input); err != nil || decoder.Decode(new(any)) != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid email template test request.")
		return
	}
	address, err := mail.ParseAddress(strings.TrimSpace(input.To))
	if input.To == "" || err != nil || address.Address != input.To {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_FIELD", "A valid recipient address is required.")
		return
	}
	name := chi.URLParam(r, "name")
	content, _, err := h.emailTemplates.Get(name)
	if err != nil {
		jsonAdminErr(w, http.StatusNotFound, "NOT_FOUND", "Template not found.")
		return
	}
	subject, body := splitEmailTemplate(content)
	if input.Subject != nil {
		subject = *input.Subject
	}
	if input.Body != nil {
		body = *input.Body
	}
	content = "Subject: " + subject + "\n---\n" + body
	mailer := h.emailService
	if mailer == nil {
		mailer = service.NewEmailService(h.cfg)
	}
	if mailer == nil || !mailer.SMTPConfigured() {
		jsonAdminErr(w, http.StatusServiceUnavailable, "SMTP_UNAVAILABLE", "Email delivery is not configured.")
		return
	}
	sentSubject, err := mailer.SendTemplateTest(input.To, name, content, emailSampleData(h.cfg, requestTimestamp(r, time.Now())))
	if err != nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "DELIVERY_FAILED", "The test email could not be sent.")
		return
	}
	masked := maskEmailForAudit(input.To)
	h.recordAudit(r, &admin.ID, "email.template_test", "server.notifications.email.templates."+name, "recipient="+masked)
	jsonAdminOK(w, map[string]string{"sent_to": input.To, "template": name, "subject": sentSubject})
}

func (h *AdminHandler) emailTemplateList(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	fmt.Fprintf(&b, "<h1 class=\"page-title\">%s</h1><table><thead><tr><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>", te(r, "title"), te(r, "template_name"), te(r, "status"), te(r, "edit"))
	for _, name := range h.emailTemplates.Names() {
		_, custom, _ := h.emailTemplates.Get(name)
		status := te(r, "status_default")
		if custom {
			status = te(r, "status_custom")
		}
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td><a href=\"%s/email/templates/%s\">%s</a></td></tr>", template.HTMLEscapeString(name), template.HTMLEscapeString(status), template.HTMLEscapeString(h.basePath()), url.PathEscape(name), te(r, "edit"))
	}
	b.WriteString("</tbody></table>")
	if h.emailService == nil || !h.emailService.SMTPConfigured() {
		fmt.Fprintf(&b, "<p role=\"status\">%s <a href=\"%s/email\">%s</a></p>", te(r, "smtp_disabled"), template.HTMLEscapeString(h.basePath()), te(r, "configure_smtp"))
	}
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = te(r, "saved")
	}
	if r.URL.Query().Get("saved") == "reset" {
		flash = te(r, "reset_done")
	}
	h.adminLayout(w, r, te(r, "title"), "/email/templates", template.HTML(b.String()), flash, "")
}

func (h *AdminHandler) emailTemplatePage(w http.ResponseWriter, r *http.Request, name, value, message string) {
	var b strings.Builder
	lang := i18n.LangFromContext(r.Context())
	pageTitle := i18n.Tf(lang, "admin.email_templates.edit_title", "name", jsonutil.SanitizeText(name, ""))
	fmt.Fprintf(&b, "<h1 class=\"page-title\">%s</h1>", template.HTMLEscapeString(pageTitle))
	if message != "" {
		fmt.Fprintf(&b, "<p role=\"alert\">%s</p>", template.HTMLEscapeString(jsonutil.SanitizeText(message, "message")))
	}
	subject, body := splitEmailTemplate(value)
	subject = jsonutil.SanitizeText(subject, "message")
	body = jsonutil.SanitizeText(body, "message")
	base := template.HTMLEscapeString(h.basePath() + "/email/templates/" + url.PathEscape(name))
	adminEmail := ""
	if admin := h.getAdminFromSession(r); admin != nil {
		adminEmail = jsonutil.SanitizeText(admin.Email, "email")
	}
	fmt.Fprintf(&b, "<form method=\"post\" action=\"%s\"><input type=\"hidden\" name=\"csrf_token\" value=\"%s\"><label for=\"email-subject\">%s</label><input id=\"email-subject\" name=\"subject\" value=\"%s\" required maxlength=\"998\"><label for=\"email-body\">%s</label><textarea id=\"email-body\" name=\"body\" rows=\"24\" required spellcheck=\"false\">%s</textarea><div id=\"email-highlight\" aria-hidden=\"true\"></div><div id=\"email-autocomplete\" role=\"listbox\"></div><button formaction=\"%s/preview\" formnovalidate>%s</button><button type=\"submit\">%s</button><label for=\"email-test-to\">%s</label><input id=\"email-test-to\" name=\"to\" type=\"email\" value=\"%s\"><button formaction=\"%s/test\" formnovalidate>%s</button></form><form method=\"post\" action=\"%s/reset\"><input type=\"hidden\" name=\"csrf_token\" value=\"%s\"><p>%s</p><label>%s <input name=\"confirm\" required autocomplete=\"off\"></label><button type=\"submit\">%s</button></form><h2>%s</h2><ul>", base, template.HTMLEscapeString(csrfTokenFromRequest(r)), te(r, "subject"), template.HTMLEscapeString(subject), te(r, "body"), template.HTMLEscapeString(body), base, te(r, "preview"), te(r, "save"), te(r, "test_recipient"), template.HTMLEscapeString(adminEmail), base, te(r, "send_test"), base, template.HTMLEscapeString(csrfTokenFromRequest(r)), te(r, "reset_confirm"), te(r, "template_name"), te(r, "reset"), te(r, "variables"))
	warnings := service.ValidateEmailTemplateWarnings(name, value)
	for _, warning := range warnings {
		key := map[string]string{
			"Subject exceeds 78 characters":                       "subject_long",
			"Recommended account email disclaimer may be missing": "missing_disclaimer",
		}[warning]
		if key == "" {
			key = "warning_generic"
		}
		fmt.Fprintf(&b, "<p role=\"status\">%s</p>", te(r, key))
	}
	for _, variable := range service.EmailTemplateVariables() {
		fmt.Fprintf(&b, "<li><code>{%s}</code> <button type=\"button\" class=\"email-variable\" data-variable=\"{%s}\">%s</button></li>", template.HTMLEscapeString(variable), template.HTMLEscapeString(variable), te(r, "insert"))
	}
	b.WriteString("</ul><script>(function(){var body=document.getElementById('email-body');var highlight=document.getElementById('email-highlight');var list=document.getElementById('email-autocomplete');var vars=Array.prototype.map.call(document.querySelectorAll('.email-variable'),function(b){return b.dataset.variable;});function update(){var escaped=body.value.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');highlight.innerHTML=escaped.replace(/\\{[A-Za-z][A-Za-z0-9_]*\\}/g,function(v){return '<mark>'+v+'</mark>';});var before=body.value.slice(0,body.selectionStart);var match=before.match(/\\{([A-Za-z0-9_]*)$/);list.innerHTML='';if(!match){return;}vars.filter(function(v){return v.toLowerCase().indexOf('{'+match[1].toLowerCase())===0;}).slice(0,8).forEach(function(v){var b=document.createElement('button');b.type='button';b.textContent=v;b.setAttribute('role','option');b.addEventListener('click',function(){var start=body.selectionStart;body.setRangeText(v,start,start,'end');body.focus();update();});list.appendChild(b);});}document.querySelectorAll('.email-variable').forEach(function(button){button.addEventListener('click',function(){var start=body.selectionStart,end=body.selectionEnd,value=button.dataset.variable;body.setRangeText(value,start,end,'end');body.focus();update();});});body.addEventListener('input',update);body.addEventListener('keyup',update);update();}());</script><style>#email-highlight{white-space:pre-wrap;overflow-wrap:anywhere;color:#64748b}#email-highlight mark{background:#dbeafe;color:#1d4ed8}#email-autocomplete button{margin:.2rem}</style>")
	h.adminLayout(w, r, pageTitle, "/email/templates", template.HTML(b.String()), "", "")
}

func sanitizedEmailTemplate(value string) string {
	subject, body := splitEmailTemplate(value)
	return "Subject: " + jsonutil.SanitizeText(subject, "message") + "\n---\n" + jsonutil.SanitizeText(body, "message")
}

func te(r *http.Request, key string) string { return i18n.Tr(r, "admin.email_templates."+key) }

func splitEmailTemplate(value string) (string, string) {
	parts := strings.SplitN(value, "---", 2)
	if len(parts) != 2 {
		return "", ""
	}
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(parts[0]), "Subject:")), strings.TrimSpace(parts[1])
}

func maskEmailForAudit(address string) string {
	local, domain, ok := strings.Cut(address, "@")
	if !ok || local == "" || domain == "" {
		return "***"
	}
	localRunes := []rune(local)
	if len(localRunes) > 1 {
		local = string(localRunes[:1]) + "***" + string(localRunes[len(localRunes)-1:])
	} else {
		local += "***"
	}
	labels := strings.Split(domain, ".")
	if labels[0] != "" {
		labels[0] = string([]rune(labels[0])[:1]) + "***"
	}
	return local + "@" + strings.Join(labels, ".")
}

func emailSampleData(cfg *config.ServerConfig, timestamp string) map[string]string {
	appName := "Caslink"
	fqdn := "example.com"
	appURL := "https://example.com"
	adminEmail := "admin@example.com"
	if cfg != nil {
		if cfg.Server.Branding.Title != "" {
			appName = cfg.Server.Branding.Title
		}
		fqdn = config.StartupFQDN(cfg.Server.Domains, cfg.Server.Mode)
		proto := "http"
		if cfg.Server.SSL.Enabled {
			proto = "https"
		}
		if fqdn != "" {
			appURL = proto + "://" + fqdn
		}
		if cfg.Server.Contact.Admin.Email != "" {
			adminEmail = cfg.Server.Contact.Admin.Email
		}
	}
	return map[string]string{"app_name": appName, "app_url": appURL, "fqdn": fqdn, "recipient_email": "user@example.com", "recipient_username": "sampleuser", "reset_link": appURL + "/server/auth/reset/sample123...", "verify_link": appURL + "/server/auth/verify/sample123...", "expires": "24 hours", "ip": "192.168.1.100", "timestamp": timestamp, "admin_email": adminEmail}
}

func (h *AdminHandler) APIAdminEmailTemplates(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if name == "" && r.Method == http.MethodGet {
		var list []map[string]any
		for _, n := range h.emailTemplates.Names() {
			v, c, _ := h.emailTemplates.Get(n)
			list = append(list, map[string]any{"name": n, "custom": c, "template": v})
		}
		jsonAdminOK(w, map[string]any{"templates": list})
		return
	}
	switch r.Method {
	case http.MethodGet:
		v, c, e := h.emailTemplates.Get(name)
		if e != nil {
			jsonAdminErr(w, 404, "NOT_FOUND", "Template not found.")
			return
		}
		jsonAdminOK(w, map[string]any{"name": name, "custom": c, "template": v})
	case http.MethodPut:
		var body struct {
			Template string `json:"template"`
		}
		d := json.NewDecoder(r.Body)
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil {
			jsonAdminErr(w, 400, "INVALID_JSON", "Invalid template.")
			return
		}
		if e := h.emailTemplates.Save(name, body.Template); e != nil {
			jsonAdminErr(w, 400, "INVALID_TEMPLATE", e.Error())
			return
		}
		jsonAdminOK(w, map[string]any{"saved": true})
	case http.MethodPost:
		if strings.HasSuffix(r.URL.Path, "/reset") {
			if e := h.emailTemplates.Reset(name); e != nil {
				jsonAdminErr(w, 404, "NOT_FOUND", "Template not found.")
				return
			}
			jsonAdminOK(w, map[string]any{"reset": true})
			return
		}
		var body struct {
			Template string `json:"template"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			jsonAdminErr(w, 400, "INVALID_JSON", "Invalid template.")
			return
		}
		subject, content, e := h.emailTemplates.RenderContent(name, body.Template, emailSampleData(h.cfg, requestTimestamp(r, time.Now())))
		if e != nil {
			jsonAdminErr(w, 400, "INVALID_TEMPLATE", e.Error())
			return
		}
		jsonAdminOK(w, map[string]any{"subject": subject, "body": content})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
