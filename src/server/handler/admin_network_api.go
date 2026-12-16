package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

var networkProxyHostnamePattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

func (h *AdminHandler) APIAdminNetwork(w http.ResponseWriter, r *http.Request) {
	if h.cfg == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	settings := h.cfg.Server
	listeners := []map[string]any{{"address": settings.Address, "port": settings.EffectivePort(), "protocol": "http"}}
	if settings.HTTPSPort > 0 {
		listeners = append(listeners, map[string]any{"address": settings.Address, "port": settings.HTTPSPort, "protocol": "https"})
	}
	jsonAdminOK(w, map[string]any{
		"listeners":       listeners,
		"tls_enabled":     settings.SSL.Enabled,
		"trusted_proxies": settings.TrustedProxies.Additional,
		"tor":             h.torStatus(),
		"i2p":             h.i2pStatus(),
	})
}

func (h *AdminHandler) APIAdminNetworkUpdate(w http.ResponseWriter, r *http.Request) {
	var body map[string]json.RawMessage
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	if err := decoder.Decode(&body); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "admin_config.invalid_json"))
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "admin_config.invalid_json"))
		return
	}
	values := make(map[string]any, len(body))
	for key, raw := range body {
		switch key {
		case "server.address", "server.port":
			var value string
			if err := json.Unmarshal(raw, &value); err != nil {
				jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
				return
			}
			values[key] = strings.TrimSpace(value)
		case "server.trusted_proxies":
			if strings.TrimSpace(string(raw)) == "null" {
				jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
				return
			}
			var proxies []string
			if err := json.Unmarshal(raw, &proxies); err != nil {
				jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
				return
			}
			values[key] = proxies
		default:
			jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_SETTING", i18n.Tr(r, "admin_config.unknown_setting"))
			return
		}
	}
	if len(values) == 0 {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	validated, err := validateNetworkSettings(values)
	if err != nil {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	restartRequired, err := h.persistNetworkSettings(validated, networkActorID(h, r))
	if err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	jsonAdminOK(w, map[string]any{"saved": true, "restart_required": restartRequired})
	if restartRequired {
		h.scheduleServerRestart()
	}
}

func (h *AdminHandler) AdminNetworkSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, h.basePath()+"/network?error=1", http.StatusSeeOther)
		return
	}
	values := map[string]any{
		"server.address":         strings.TrimSpace(r.FormValue("server.address")),
		"server.port":            strings.TrimSpace(r.FormValue("server.port")),
		"server.trusted_proxies": strings.Split(r.FormValue("server.trusted_proxies"), "\n"),
	}
	validated, err := validateNetworkSettings(values)
	if err != nil {
		http.Redirect(w, r, h.basePath()+"/network?error=1", http.StatusSeeOther)
		return
	}
	restartRequired, err := h.persistNetworkSettings(validated, networkActorID(h, r))
	if err != nil {
		http.Redirect(w, r, h.basePath()+"/network?error=1", http.StatusSeeOther)
		return
	}
	location := h.basePath() + "/network?saved=1"
	if restartRequired {
		location += "&restart_required=1"
	}
	http.Redirect(w, r, location, http.StatusSeeOther)
	if restartRequired {
		h.scheduleServerRestart()
	}
}

func validateNetworkSettings(values map[string]any) (map[string]any, error) {
	validated := make(map[string]any, len(values))
	for key, value := range values {
		switch key {
		case "server.address":
			address, ok := value.(string)
			if !ok || !validNetworkAddress(address) {
				return nil, fmt.Errorf("invalid server address")
			}
			validated[key] = address
		case "server.port":
			port, ok := value.(string)
			if !ok || !validNetworkPort(port) {
				return nil, fmt.Errorf("invalid server port")
			}
			validated[key] = port
		case "server.trusted_proxies":
			proxies, ok := value.([]string)
			if !ok {
				return nil, fmt.Errorf("invalid trusted proxies")
			}
			clean := make([]string, 0, len(proxies))
			seen := make(map[string]struct{}, len(proxies))
			for _, proxy := range proxies {
				proxy = strings.TrimSpace(proxy)
				if proxy == "" {
					continue
				}
				if !validNetworkProxy(proxy) {
					return nil, fmt.Errorf("invalid trusted proxy")
				}
				if _, exists := seen[proxy]; exists {
					continue
				}
				seen[proxy] = struct{}{}
				clean = append(clean, proxy)
			}
			validated[key] = clean
		default:
			return nil, fmt.Errorf("unsupported network setting %q", key)
		}
	}
	return validated, nil
}

func validNetworkAddress(address string) bool {
	address = strings.TrimSpace(strings.Trim(address, "[]"))
	return address == "localhost" || net.ParseIP(address) != nil
}

func validNetworkPort(value string) bool {
	parts := strings.Split(value, ",")
	if len(parts) < 1 || len(parts) > 2 {
		return false
	}
	for _, part := range parts {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	return true
}

func validNetworkProxy(value string) bool {
	if _, err := netip.ParseAddr(value); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(value); err == nil {
		return true
	}
	if !networkProxyHostnamePattern.MatchString(value) {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(value, "."), ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

func (h *AdminHandler) persistNetworkSettings(values map[string]any, actor *int64) (bool, error) {
	if h.cfg == nil || h.store == nil {
		return false, fmt.Errorf("network settings are unavailable")
	}
	current := h.cfg.Server
	restartRequired := false
	var restartKeys []string
	persisted := make(map[string]any, len(values))
	storeValues := make(map[string]string, len(values))
	for key, value := range values {
		switch key {
		case "server.address":
			address := value.(string)
			if current.Address != address {
				restartRequired = true
				restartKeys = append(restartKeys, key)
			}
			persisted[key], storeValues[key] = address, address
		case "server.port":
			port := value.(string)
			if adminPortValue(current.Port, current.HTTPSPort) != port {
				restartRequired = true
				restartKeys = append(restartKeys, key)
			}
			persisted[key], storeValues[key] = port, port
		case "server.trusted_proxies":
			proxies := value.([]string)
			persisted["server.trusted_proxies.additional"] = proxies
			storeValues[key] = strings.Join(proxies, "\n")
		}
	}
	if err := config.SetDropInValues(h.configDir, "admin-settings.yml", persisted); err != nil {
		return false, err
	}
	updatedBy := "api"
	if actor != nil {
		updatedBy = strconv.FormatInt(*actor, 10)
	}
	for key, value := range storeValues {
		if err := h.store.SetConfigValue(key, value, updatedBy); err != nil {
			return false, err
		}
	}
	if proxies, ok := validatedTrustedProxies(values); ok {
		h.cfg.Server.TrustedProxies.Additional = append([]string(nil), proxies...)
		if h.updateTrustedProxies != nil {
			h.updateTrustedProxies(proxies)
		}
	}
	h.markRestartSettings(restartKeys...)
	return restartRequired, nil
}

func validatedTrustedProxies(values map[string]any) ([]string, bool) {
	value, ok := values["server.trusted_proxies"]
	if !ok {
		return nil, false
	}
	proxies, ok := value.([]string)
	return proxies, ok
}

func networkActorID(h *AdminHandler, r *http.Request) *int64 {
	if h.authService != nil {
		if admin := h.getAdminFromSession(r); admin != nil {
			id := admin.ID
			return &id
		}
	}
	return adminActorID(r)
}
