package handler

import (
	"fmt"
	"html/template"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
)

var contactWebhookTransports = []struct {
	key      string
	labelKey string
}{
	{key: "telegram", labelKey: "telegram"},
	{key: "discord", labelKey: "discord"},
	{key: "slack", labelKey: "slack"},
	{key: "generic", labelKey: "generic"},
}

var contactRoles = []struct {
	key      string
	labelKey string
	email    func(adminContactSettings) string
}{
	{key: "admin", labelKey: "admin", email: func(s adminContactSettings) string { return s.AdminEmail }},
	{key: "security", labelKey: "security", email: func(s adminContactSettings) string { return s.SecurityEmail }},
	{key: "abuse", labelKey: "abuse", email: func(s adminContactSettings) string { return s.AbuseEmail }},
	{key: "general", labelKey: "general", email: func(s adminContactSettings) string { return s.GeneralEmail }},
}

func contactSettingsContent(lang string, settings adminContactSettings, csrfToken string) template.HTML {
	var content strings.Builder
	sanitize := func(value, field string) string {
		return template.HTMLEscapeString(jsonutil.SanitizeText(value, field))
	}
	fmt.Fprintf(&content, `<h1 class="page-title">%s</h1>
<nav aria-label="%s"><ul class="cluster nav-links">`,
		contactText(lang, "title"), contactText(lang, "sections"))
	for _, role := range contactRoles {
		fmt.Fprintf(&content, `<li><a class="btn btn-secondary" href="#contact-%s">%s</a></li>`,
			template.HTMLEscapeString(role.key), contactText(lang, role.labelKey))
	}
	content.WriteString(`</ul></nav>`)
	for _, role := range contactRoles {
		fmt.Fprintf(&content, `<form id="contact-test-%s" method="POST" action="test">
<input type="hidden" name="csrf_token" value="%s">
<input type="hidden" name="role" value="%s">
</form>`, template.HTMLEscapeString(role.key), template.HTMLEscapeString(csrfToken), template.HTMLEscapeString(role.key))
	}
	content.WriteString(`
<form method="POST">
<input type="hidden" name="csrf_token" value="`)
	content.WriteString(template.HTMLEscapeString(csrfToken))
	content.WriteString(`">`)

	for _, role := range contactRoles {
		roleLabel := contactText(lang, role.labelKey)
		fmt.Fprintf(&content, `<section class="section-card" id="contact-%s" aria-labelledby="contact-%s-title">
<h2 id="contact-%s-title">%s</h2>
<div class="form-group"><label for="contact-%s-email">%s</label>
<input class="input" id="contact-%s-email" name="contact.%s.email" type="email" autocomplete="email" value="%s"></div>`,
			template.HTMLEscapeString(role.key), template.HTMLEscapeString(role.key), template.HTMLEscapeString(role.key),
			roleLabel, template.HTMLEscapeString(role.key), contactText(lang, "email"),
			template.HTMLEscapeString(role.key), template.HTMLEscapeString(role.key),
			sanitize(role.email(settings), "email"))

		for _, transport := range contactWebhookTransports {
			id := "contact-" + role.key + "-webhook-" + transport.key
			value := ""
			if roleHooks := settings.Webhooks[role.key]; roleHooks != nil {
				value = roleHooks[transport.key]
			}
			fmt.Fprintf(&content, `<div class="form-group"><label for="%s">%s</label>
<input class="input long-string" id="%s" name="contact.%s.webhooks_%s" type="url" inputmode="url" value="%s"></div>`,
				template.HTMLEscapeString(id), contactText(lang, "webhook_"+transport.labelKey),
				template.HTMLEscapeString(id), template.HTMLEscapeString(role.key), template.HTMLEscapeString(transport.key),
				sanitize(value, "url"))
		}
		fmt.Fprintf(&content, `<div class="form-actions"><button class="btn btn-secondary" type="submit" form="contact-test-%s">%s</button></div>`,
			template.HTMLEscapeString(role.key), contactText(lang, "test_webhooks"))
		if role.key == "admin" {
			fmt.Fprintf(&content, `<div class="form-group"><label for="contact-postmaster-email">%s</label>
<input class="input" id="contact-postmaster-email" name="contact.postmaster.email" type="email" autocomplete="email" value="%s"></div>`,
				contactText(lang, "postmaster_email"), sanitize(settings.PostmasterEmail, "email"))
		}
		if role.key == "general" {
			fmt.Fprintf(&content, `<h3>%s</h3>
<div class="grid">
<div class="form-group"><label for="contact-dpo-name">%s</label><input class="input" id="contact-dpo-name" name="contact.dpo.name" type="text" autocomplete="name" value="%s"></div>
<div class="form-group"><label for="contact-dpo-email">%s</label><input class="input" id="contact-dpo-email" name="contact.dpo.email" type="email" autocomplete="email" value="%s"></div>
			</div>`, contactText(lang, "dpo_title"), contactText(lang, "dpo_name"),
				sanitize(settings.DPOName, ""), contactText(lang, "dpo_email"), sanitize(settings.DPOEmail, "email"))
		}
		content.WriteString(`</section>`)
	}
	fmt.Fprintf(&content, `<p class="help-text">%s</p>
<div class="form-actions"><button class="btn btn-primary" type="submit">%s</button></div>
</form>`, contactText(lang, "webhook_secret_note"), contactText(lang, "save"))
	return template.HTML(content.String())
}

func contactText(lang, key string) string {
	return template.HTMLEscapeString(i18n.T(lang, "admin.contact."+key))
}
