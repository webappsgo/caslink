package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	i2psvc "github.com/webappsgo/caslink/src/server/service/i2p"
)

const maxSecurityPolicyBytes = 65536

type adminSecurityPolicyPageData struct {
	adminPageData
	Policy    string
	IsDefault bool
	Saved     bool
	Reset     bool
}

func defaultSecurityPolicy(lang string, hosts []string) string {
	scope := i18n.T(lang, "security.scope_text")
	if len(hosts) > 0 {
		entries := make([]string, 0, len(hosts))
		for _, host := range hosts {
			entries = append(entries, "- `"+host+"`")
		}
		scope += "\n\n" + strings.Join(entries, "\n")
	}
	return fmt.Sprintf("## %s\n%s\n\n## %s\n%s\n\n## %s\n%s\n\n## %s\n%s\n\n## %s\n%s",
		i18n.T(lang, "security.scope"), scope,
		i18n.T(lang, "security.out"), i18n.T(lang, "security.out_text"),
		i18n.T(lang, "security.coord"), i18n.T(lang, "security.coord_text"),
		i18n.T(lang, "security.harbor"), i18n.T(lang, "security.harbor_text"),
		i18n.T(lang, "security.report"), i18n.T(lang, "security.report_link"))
}

func securityPolicyHosts(cfg *config.ServerConfig, r *http.Request, torAddress, i2pAddress string) []string {
	if cfg == nil {
		return nil
	}
	values := []string{config.RequestFQDNConfigured(r, cfg)}
	values = append(values, cfg.Server.Domains...)
	if cfg.Server.Tor.Expose {
		values = append(values, torAddress)
	}
	if cfg.Server.I2P.Expose {
		values = append(values, i2pAddress)
	}
	seen := make(map[string]struct{}, len(values))
	hosts := make([]string, 0, len(values))
	for _, value := range values {
		host := strings.TrimSpace(value)
		key := strings.ToLower(strings.TrimSuffix(host, "."))
		if key == "" {
			continue
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		hosts = append(hosts, host)
	}
	return hosts
}

func expandSecurityPolicyPlaceholders(value, appName, fqdn string) string {
	value = strings.ReplaceAll(value, "{app_name}", appName)
	return strings.ReplaceAll(value, "{fqdn}", fqdn)
}

func (h *PagesHandler) securityPolicyMarkdown() (string, bool, error) {
	if h.store == nil {
		return h.cfg.Web.Security.Policy, strings.TrimSpace(h.cfg.Web.Security.Policy) != "", nil
	}
	value, found, err := h.store.GetConfigValue("web.security.policy")
	if err != nil {
		return "", false, err
	}
	if !found {
		value = h.cfg.Web.Security.Policy
	}
	return value, strings.TrimSpace(value) != "", nil
}

func (h *AdminHandler) securityPolicyValue(lang string, r *http.Request) (string, bool, error) {
	if h.store == nil {
		return "", false, fmt.Errorf("configuration store unavailable")
	}
	value, found, err := h.store.GetConfigValue("web.security.policy")
	if err != nil {
		return "", false, err
	}
	if !found {
		value = h.cfg.Web.Security.Policy
	}
	if strings.TrimSpace(value) == "" {
		torAddress, i2pAddress := "", ""
		if h.cfg.Server.Tor.Expose && h.getTorManager != nil {
			if manager := h.getTorManager(); manager != nil && manager.IsRunning() {
				torAddress = manager.OnionAddress()
			}
		}
		if h.cfg.Server.I2P.Expose && h.getI2PManager != nil {
			if manager := h.getI2PManager(); manager != nil {
				status := manager.Status()
				if status.State == i2psvc.StateRunning {
					i2pAddress = status.EepsiteAddress
				}
			}
		}
		return defaultSecurityPolicy(lang, securityPolicyHosts(h.cfg, r, torAddress, i2pAddress)), true, nil
	}
	return value, false, nil
}

func (h *PagesHandler) securityPolicyScopeHosts(r *http.Request) []string {
	torAddress, i2pAddress := "", ""
	if h.cfg.Server.Tor.Expose && h.getTorManager != nil {
		if manager := h.getTorManager(); manager != nil && manager.IsRunning() {
			torAddress = manager.OnionAddress()
		}
	}
	if h.cfg.Server.I2P.Expose && h.getI2PManager != nil {
		if manager := h.getI2PManager(); manager != nil {
			status := manager.Status()
			if status.State == i2psvc.StateRunning {
				i2pAddress = status.EepsiteAddress
			}
		}
	}
	return securityPolicyHosts(h.cfg, r, torAddress, i2pAddress)
}

func (h *PagesHandler) defaultSecurityPolicy(lang string, r *http.Request) string {
	return defaultSecurityPolicy(lang, h.securityPolicyScopeHosts(r))
}

func (h *AdminHandler) saveSecurityPolicy(value, actor string) error {
	if !utf8.ValidString(value) || len(value) > maxSecurityPolicyBytes {
		return fmt.Errorf("invalid security policy")
	}
	if h.store == nil {
		return fmt.Errorf("configuration store unavailable")
	}
	if err := config.SetConfigValues(h.configDir, map[string]any{"web.security.policy": value}); err != nil {
		return err
	}
	if err := h.store.SetConfigValue("web.security.policy", value, actor); err != nil {
		return err
	}
	h.cfg.Web.Security.Policy = value
	return nil
}

func (h *AdminHandler) AdminSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	policy, isDefault, err := h.securityPolicyValue(i18n.LangFromContext(r.Context()), r)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	data := adminSecurityPolicyPageData{
		adminPageData: h.adminTemplateData(r, admin, i18n.Tr(r, "security.policy_title"), "security/policy"),
		Policy:        policy, IsDefault: isDefault, Saved: r.URL.Query().Get("saved") == "1", Reset: r.URL.Query().Get("reset") == "1",
	}
	h.renderer.Render(w, "template/admin/security/policy.tmpl", data)
}

func (h *AdminHandler) AdminSecurityPolicySave(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSecurityPolicyBytes+1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "admin.operator_pages.invalid_content"), http.StatusBadRequest)
		return
	}
	for key := range r.PostForm {
		if key != "csrf_token" && key != "policy" {
			http.Error(w, i18n.Tr(r, "admin.operator_pages.invalid_content"), http.StatusBadRequest)
			return
		}
	}
	values := r.PostForm["policy"]
	if len(values) != 1 || !utf8.ValidString(values[0]) || len(values[0]) > maxSecurityPolicyBytes {
		http.Error(w, i18n.Tr(r, "admin.operator_pages.invalid_content"), http.StatusUnprocessableEntity)
		return
	}
	if err := h.saveSecurityPolicy(values[0], admin.Username); err != nil {
		http.Error(w, i18n.Tr(r, "admin.operator_pages.save_failed"), http.StatusInternalServerError)
		return
	}
	h.recordAudit(r, &admin.ID, "config.updated", "web.security.policy", fmt.Sprintf("bytes=%d", len(values[0])))
	http.Redirect(w, r, h.basePath()+"/security/policy?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) AdminSecurityPolicyReset(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Error(w, i18n.Tr(r, "errors.unauthorized"), http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 1 || len(r.PostForm["csrf_token"]) != 1 {
		http.Error(w, i18n.Tr(r, "admin.operator_pages.invalid_content"), http.StatusBadRequest)
		return
	}
	if err := h.saveSecurityPolicy("", admin.Username); err != nil {
		http.Error(w, i18n.Tr(r, "admin.operator_pages.save_failed"), http.StatusInternalServerError)
		return
	}
	h.recordAudit(r, &admin.ID, "config.updated", "web.security.policy", "bytes=0")
	http.Redirect(w, r, h.basePath()+"/security/policy?reset=1", http.StatusSeeOther)
}

func (h *AdminHandler) APIServerSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		policy, isDefault, err := h.securityPolicyValue(i18n.LangFromContext(r.Context()), r)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		jsonAdminOK(w, map[string]any{"policy": policy, "is_default": isDefault})
	case http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, maxSecurityPolicyBytes+1024)
		var body struct {
			Policy string `json:"policy"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF {
			respondError(w, http.StatusBadRequest, i18n.Tr(r, "errors.bad_request"))
			return
		}
		if !utf8.ValidString(body.Policy) || len(body.Policy) > maxSecurityPolicyBytes {
			respondError(w, http.StatusUnprocessableEntity, i18n.Tr(r, "admin.operator_pages.invalid_content"))
			return
		}
		actor := "admin"
		if admin := h.getAdminFromSession(r); admin != nil {
			actor = admin.Username
		}
		if err := h.saveSecurityPolicy(body.Policy, actor); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin.operator_pages.save_failed"))
			return
		}
		h.recordAudit(r, nil, "config.updated", "web.security.policy", fmt.Sprintf("bytes=%d", len(body.Policy)))
		policy, isDefault, err := h.securityPolicyValue(i18n.LangFromContext(r.Context()), r)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		jsonAdminOK(w, map[string]any{"policy": policy, "is_default": isDefault})
	case http.MethodDelete:
		actor := "admin"
		if admin := h.getAdminFromSession(r); admin != nil {
			actor = admin.Username
		}
		if err := h.saveSecurityPolicy("", actor); err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "admin.operator_pages.save_failed"))
			return
		}
		h.recordAudit(r, nil, "config.updated", "web.security.policy", "bytes=0")
		policy, isDefault, err := h.securityPolicyValue(i18n.LangFromContext(r.Context()), r)
		if err != nil {
			respondError(w, http.StatusInternalServerError, i18n.Tr(r, "errors.server_error"))
			return
		}
		jsonAdminOK(w, map[string]any{"policy": policy, "is_default": isDefault})
	default:
		adminWebMethodNotAllowed(w)
	}
}
