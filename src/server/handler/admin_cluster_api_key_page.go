package handler

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

func (h *AdminHandler) clusterAPIKeyPanel(r *http.Request) string {
	tr := func(key string) string { return template.HTMLEscapeString(i18n.Tr(r, "admin_config."+key)) }
	admin := h.getAdminFromSession(r)
	if admin == nil {
		return ""
	}
	reauthURL := h.basePath() + "/" + url.PathEscape(admin.Username) + "/profile/security/reauthenticate/passkey/challenge"
	configured := false
	if h.clusterService != nil {
		configured, _ = h.clusterService.ClusterAPIKeyConfigured(r.Context())
	}
	var content strings.Builder
	content.WriteString(`<section class="card" id="cluster-api-key-reauth" data-reauth-url="` + template.HTMLEscapeString(reauthURL) + `" data-csrf-token="` + template.HTMLEscapeString(csrfToken(r)) + `" data-unsupported-label="` + tr("cluster_api_key_passkey_unsupported") + `" data-waiting-label="` + tr("cluster_api_key_passkey_waiting") + `" data-error-label="` + tr("cluster_api_key_passkey_failed") + `"><h2>` + tr("cluster_api_key_title") + `</h2>`)
	if configured {
		content.WriteString(`<p class="break-anywhere" role="alert">` + tr("cluster_api_key_warning") + `</p>`)
	}
	content.WriteString(`<p>` + tr("cluster_api_key_description") + `</p>`)
	if error := r.URL.Query().Get("error"); error != "" {
		if strings.HasPrefix(error, "cluster_api_key_") {
			content.WriteString(`<p role="alert">` + tr(error) + `</p>`)
		}
	}
	if r.URL.Query().Get("cluster_api_key_updated") == "1" {
		content.WriteString(`<p role="status">` + tr("cluster_api_key_updated") + `</p>`)
	}
	fmt.Fprintf(&content, `<form data-cluster-api-key-form method="post" action="%s/nodes/api-key"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="reauth_challenge_id"><input type="hidden" name="reauth_assertion"><label for="cluster-api-key">%s</label><input id="cluster-api-key" name="key" type="password" minlength="64" maxlength="512" autocomplete="new-password" required><label for="cluster-api-key-password">%s</label><input id="cluster-api-key-password" name="password" type="password" autocomplete="current-password"><label for="cluster-api-key-token">%s</label><input id="cluster-api-key-token" name="server_token" type="password" autocomplete="off"><label for="cluster-api-key-totp">%s</label><input id="cluster-api-key-totp" name="totp_code" inputmode="numeric" autocomplete="one-time-code"><label for="cluster-api-key-reason">%s</label><textarea id="cluster-api-key-reason" name="reason" minlength="10" maxlength="500" required></textarea><label for="cluster-api-key-confirm">%s</label><input id="cluster-api-key-confirm" name="confirm" autocomplete="off" required><button class="btn btn-primary" type="submit">%s</button><button class="btn btn-secondary" type="button" data-cluster-api-key-passkey hidden>%s</button><p data-cluster-api-key-status role="status" aria-live="polite"></p></form>`,
		template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(csrfToken(r)), tr("cluster_api_key_key_label"), tr("cluster_api_key_auth_label"), tr("cluster_api_key_token_label"), tr("cluster_api_key_totp_label"), tr("cluster_api_key_reason_label"), tr("cluster_api_key_set_confirm_label"), tr("cluster_api_key_set_button"), tr("cluster_api_key_passkey_button"))
	if configured {
		fmt.Fprintf(&content, `<form data-cluster-api-key-form method="post" action="%s/nodes/api-key/remove"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="reauth_challenge_id"><input type="hidden" name="reauth_assertion"><label for="remove-cluster-api-key-password">%s</label><input id="remove-cluster-api-key-password" name="password" type="password" autocomplete="current-password"><label for="remove-cluster-api-key-token">%s</label><input id="remove-cluster-api-key-token" name="server_token" type="password" autocomplete="off"><label for="remove-cluster-api-key-totp">%s</label><input id="remove-cluster-api-key-totp" name="totp_code" inputmode="numeric" autocomplete="one-time-code"><label for="remove-cluster-api-key-reason">%s</label><textarea id="remove-cluster-api-key-reason" name="reason" minlength="10" maxlength="500" required></textarea><label for="remove-cluster-api-key-confirm">%s</label><input id="remove-cluster-api-key-confirm" name="confirm" autocomplete="off" required><button class="btn btn-danger" type="submit">%s</button><button class="btn btn-secondary" type="button" data-cluster-api-key-passkey hidden>%s</button><p data-cluster-api-key-status role="status" aria-live="polite"></p></form>`,
			template.HTMLEscapeString(h.basePath()), template.HTMLEscapeString(csrfToken(r)), tr("cluster_api_key_auth_label"), tr("cluster_api_key_token_label"), tr("cluster_api_key_totp_label"), tr("cluster_api_key_reason_label"), tr("cluster_api_key_remove_confirm_label"), tr("cluster_api_key_remove_button"), tr("cluster_api_key_passkey_button"))
	}
	content.WriteString(`</section>`)
	return content.String()
}

func (h *AdminHandler) ConfigClusterAPIKeySet(w http.ResponseWriter, r *http.Request) {
	h.configClusterAPIKeyAction(w, r, false)
}

func (h *AdminHandler) ConfigClusterAPIKeyRemove(w http.ResponseWriter, r *http.Request) {
	h.configClusterAPIKeyAction(w, r, true)
}

func (h *AdminHandler) configClusterAPIKeyAction(w http.ResponseWriter, r *http.Request, remove bool) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, i18n.Tr(r, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
		return
	}
	key := r.FormValue("key")
	confirm := "SET CLUSTER API KEY"
	event := "cluster.api_key_set"
	if remove {
		confirm = "REMOVE CLUSTER API KEY"
		event = "cluster.api_key_removed"
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if r.FormValue("confirm") != confirm || utf8.RuneCountInString(reason) < 10 || utf8.RuneCountInString(reason) > 500 || (!remove && !service.ValidClusterAPIKeyFormat(key)) {
		http.Redirect(w, r, h.basePath()+"/nodes?error=cluster_api_key_invalid", http.StatusSeeOther)
		return
	}
	if h.clusterAPIKeyAction == nil {
		http.Redirect(w, r, h.basePath()+"/nodes?error=cluster_api_key_unavailable", http.StatusSeeOther)
		return
	}
	currentPassword := r.FormValue("current_password")
	if currentPassword == "" {
		currentPassword = r.FormValue("password")
	}
	if err := h.clusterAPIKeyAction(r.Context(), admin, r, remove, key, reason, currentPassword, r.FormValue("server_token"), strings.TrimSpace(r.FormValue("totp_code")), strings.TrimSpace(r.FormValue("reauth_challenge_id")), strings.TrimSpace(r.FormValue("reauth_assertion"))); err != nil {
		_, _ = h.authService.RecordAuthenticationFailure(r.Context(), "admin", admin.ID, realClientIP(r), r.UserAgent(), "cluster_api_key_reauthentication_failed")
		http.Redirect(w, r, h.basePath()+"/nodes?error=cluster_api_key_reauthentication_failed", http.StatusSeeOther)
		return
	}
	if h.auditService == nil || h.auditService.RecordEvent(r.Context(), &admin.ID, "admin", event, "cluster API key", "reason="+reason, realClientIP(r), r.UserAgent()) != nil {
		http.Redirect(w, r, h.basePath()+"/nodes?error=cluster_api_key_audit_failed", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, h.basePath()+"/nodes?cluster_api_key_updated=1", http.StatusSeeOther)
}
