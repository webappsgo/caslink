package handler

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	i2psvc "github.com/webappsgo/caslink/src/server/service/i2p"
)

type i2pAdminResponse struct {
	Status i2psvc.Status    `json:"status"`
	Config config.I2PConfig `json:"config"`
}

func (h *AdminHandler) SetI2PManager(getter func() *i2psvc.Manager) { h.getI2PManager = getter }

func (h *AdminHandler) i2pManager() *i2psvc.Manager {
	if h.getI2PManager == nil {
		return nil
	}
	return h.getI2PManager()
}

func ValidateI2PConfig(candidate config.I2PConfig) map[string]string {
	errors := map[string]string{}
	if address := strings.TrimSpace(candidate.SAMAddress); address != "" {
		if host, portText, err := net.SplitHostPort(address); err != nil || host == "" {
			errors["sam_address"] = "invalid_address"
		} else if port, err := strconv.Atoi(portText); err != nil || port < 1 || port > 65535 {
			errors["sam_address"] = "invalid_port"
		}
	}
	if candidate.Binary != "" {
		if info, err := os.Stat(candidate.Binary); err != nil || info.IsDir() {
			errors["binary"] = "invalid_binary"
		}
	}
	return errors
}

func (h *AdminHandler) i2pPage(w http.ResponseWriter, r *http.Request, flash, errorText string, errors map[string]string) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
		return
	}
	manager := h.i2pManager()
	status := i2psvc.Status{State: i2psvc.StateDisabled, Provider: i2psvc.ProviderNone}
	if manager != nil {
		status = manager.Status()
	}
	data := h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.title"), "/network/i2p")
	data.Flash, data.Error = flash, errorText
	page := struct {
		adminPageData
		Status i2psvc.Status
		Config config.I2PConfig
		Errors map[string]string
	}{data, status, h.cfg.Server.I2P, errors}
	h.renderer.Render(w, "template/admin/network_i2p.tmpl", page)
}

func (h *AdminHandler) ConfigNetworkI2P(w http.ResponseWriter, r *http.Request) {
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.saved")
	}
	h.i2pPage(w, r, flash, "", nil)
}

func (h *AdminHandler) ConfigNetworkI2PSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.i2pPage(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.invalid_form"), nil)
		return
	}
	candidate := h.cfg.Server.I2P
	var parseErr error
	candidate.Enabled, parseErr = config.ParseBool(r.FormValue("enabled"), false)
	candidate.SetEnabled(candidate.Enabled, true)
	if parseErr != nil {
		h.i2pPage(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.invalid_form"), map[string]string{"enabled": "invalid_boolean"})
		return
	}
	candidate.Expose, parseErr = config.ParseBool(r.FormValue("expose"), false)
	if parseErr != nil {
		h.i2pPage(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.invalid_form"), map[string]string{"expose": "invalid_boolean"})
		return
	}
	candidate.Binary = strings.TrimSpace(r.FormValue("binary"))
	candidate.SAMAddress = strings.TrimSpace(r.FormValue("sam_address"))
	if errors := ValidateI2PConfig(candidate); len(errors) > 0 {
		h.i2pPage(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.invalid_config"), localizeI2PValidation(r, errors))
		return
	}
	if err := h.saveI2PConfig(candidate); err != nil {
		h.i2pPage(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.save_failed"), nil)
		return
	}
	h.recordAudit(r, nil, "i2p_config_updated", "server.i2p", "")
	http.Redirect(w, r, h.basePath()+"/network/i2p?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) ConfigNetworkI2PValidatePage(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		h.i2pPage(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.invalid_form"), nil)
		return
	}
	candidate := h.cfg.Server.I2P
	var err error
	candidate.Enabled, err = config.ParseBool(r.FormValue("enabled"), false)
	candidate.SetEnabled(candidate.Enabled, true)
	if err != nil {
		h.i2pPage(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.invalid_form"), localizeI2PValidation(r, map[string]string{"enabled": "invalid_boolean"}))
		return
	}
	candidate.Expose, err = config.ParseBool(r.FormValue("expose"), false)
	if err != nil {
		h.i2pPage(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.invalid_form"), localizeI2PValidation(r, map[string]string{"expose": "invalid_boolean"}))
		return
	}
	candidate.Binary = strings.TrimSpace(r.FormValue("binary"))
	candidate.SAMAddress = strings.TrimSpace(r.FormValue("sam_address"))
	if issues := ValidateI2PConfig(candidate); len(issues) > 0 {
		h.i2pPage(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.invalid_config"), localizeI2PValidation(r, issues))
		return
	}
	h.i2pPage(w, r, i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.validation_passed"), "", nil)
}

func localizeI2PValidation(r *http.Request, errors map[string]string) map[string]string {
	localized := make(map[string]string, len(errors))
	lang := i18n.LangFromContext(r.Context())
	for field, code := range errors {
		localized[field] = i18n.T(lang, "admin.i2p.validation."+code)
	}
	return localized
}

func (h *AdminHandler) saveI2PConfig(candidate config.I2PConfig) error {
	candidate.SetEnabled(candidate.Enabled, true)
	next := *h.cfg
	next.Server.I2P = candidate
	if err := config.SetConfigValues(h.configDir, map[string]any{"server.i2p": candidate}); err != nil {
		return err
	}
	*h.cfg = next
	if manager := h.i2pManager(); manager != nil {
		return manager.UpdateConfig(i2pServiceConfig(candidate))
	}
	return nil
}

func i2pServiceConfig(cfg config.I2PConfig) i2psvc.Config {
	return i2psvc.NewConfig(cfg.Enabled, cfg.Binary, cfg.SAMAddress)
}

func (h *AdminHandler) APIConfigNetworkI2P(w http.ResponseWriter, r *http.Request) {
	status := i2psvc.Status{State: i2psvc.StateDisabled, Provider: i2psvc.ProviderNone}
	if manager := h.i2pManager(); manager != nil {
		status = manager.Status()
	}
	jsonAdminOK(w, i2pAdminResponse{Status: status, Config: h.cfg.Server.I2P})
}

func (h *AdminHandler) APIConfigNetworkI2PValidate(w http.ResponseWriter, r *http.Request) {
	candidate := h.cfg.Server.I2P
	if err := json.NewDecoder(r.Body).Decode(&candidate); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.invalid_json"))
		return
	}
	errors := localizeI2PValidation(r, ValidateI2PConfig(candidate))
	jsonAdminOK(w, map[string]any{"valid": len(errors) == 0, "errors": errors})
}

func (h *AdminHandler) APIConfigNetworkI2PSave(w http.ResponseWriter, r *http.Request) {
	candidate := h.cfg.Server.I2P
	if err := json.NewDecoder(r.Body).Decode(&candidate); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.invalid_json"))
		return
	}
	if errors := ValidateI2PConfig(candidate); len(errors) > 0 {
		w.WriteHeader(http.StatusUnprocessableEntity)
		jsonAdminOK(w, map[string]any{"valid": false, "errors": localizeI2PValidation(r, errors)})
		return
	}
	if err := h.saveI2PConfig(candidate); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.save_failed"))
		return
	}
	h.recordAudit(r, nil, "i2p_config_updated", "server.i2p", "")
	jsonAdminOK(w, map[string]any{"success": true, "message": i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.saved"), "status": h.i2pStatus()})
}

func (h *AdminHandler) i2pStatus() i2psvc.Status {
	if m := h.i2pManager(); m != nil {
		return m.Status()
	}
	return i2psvc.Status{State: i2psvc.StateDisabled, Provider: i2psvc.ProviderNone}
}

func (h *AdminHandler) APIConfigNetworkI2PRestart(w http.ResponseWriter, r *http.Request) {
	manager := h.i2pManager()
	if manager == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "I2P_UNAVAILABLE", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.unavailable"))
		return
	}
	if err := manager.UpdateConfig(i2pServiceConfig(h.cfg.Server.I2P)); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "RESTART_FAILED", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.restart_failed"))
		return
	}
	h.recordAudit(r, nil, "i2p_restarted", "server.i2p", "")
	jsonAdminOK(w, map[string]any{"success": true, "status": manager.Status()})
}

func (h *AdminHandler) APIConfigNetworkI2PRegenerate(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Confirm bool `json:"confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil || !request.Confirm {
		jsonAdminErr(w, http.StatusBadRequest, "CONFIRMATION_REQUIRED", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.confirm_required"))
		return
	}
	manager := h.i2pManager()
	if manager == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "I2P_UNAVAILABLE", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.unavailable"))
		return
	}
	address, err := manager.RegenerateAddress(r.Context())
	if err != nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "REGENERATE_FAILED", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.regenerate_failed"))
		return
	}
	h.recordAudit(r, nil, "i2p_address_regenerated", "server.i2p", "")
	jsonAdminOK(w, map[string]any{"success": true, "eepsite_address": address, "status": manager.Status()})
}

func (h *AdminHandler) ConfigNetworkI2PRestartPage(w http.ResponseWriter, r *http.Request) {
	h.configNetworkI2PPageAction(w, r, false)
}

func (h *AdminHandler) ConfigNetworkI2PRegeneratePage(w http.ResponseWriter, r *http.Request) {
	h.configNetworkI2PPageAction(w, r, true)
}

func (h *AdminHandler) configNetworkI2PPageAction(w http.ResponseWriter, r *http.Request, regenerate bool) {
	manager := h.i2pManager()
	if manager == nil {
		h.i2pPage(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.unavailable"), nil)
		return
	}
	if regenerate {
		if r.FormValue("confirm") != "REGENERATE" {
			h.i2pPage(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.confirm_required"), nil)
			return
		}
		if _, err := manager.RegenerateAddress(r.Context()); err != nil {
			h.i2pPage(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.regenerate_failed"), nil)
			return
		}
		h.recordAudit(r, nil, "i2p_address_regenerated", "server.i2p", "")
	} else {
		if err := manager.UpdateConfig(i2pServiceConfig(h.cfg.Server.I2P)); err != nil {
			h.i2pPage(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.i2p.restart_failed"), nil)
			return
		}
		h.recordAudit(r, nil, "i2p_restarted", "server.i2p", "")
	}
	http.Redirect(w, r, h.basePath()+"/network/i2p?saved=1", http.StatusSeeOther)
}
