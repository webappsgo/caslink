package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
)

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
		"trusted_proxies": map[string]any{"additional": settings.TrustedProxies.Additional, "client_ip_header": settings.TrustedProxies.ClientIPHeader},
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
	values := make(map[string]any, len(body)+2)
	for key, raw := range body {
		switch key {
		case "address", "port":
			var value string
			if err := json.Unmarshal(raw, &value); err != nil {
				jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
				return
			}
			values[key] = strings.TrimSpace(value)
		case "trusted_proxies":
			if strings.TrimSpace(string(raw)) == "null" {
				jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
				return
			}
			var proxySettings map[string]json.RawMessage
			if err := json.Unmarshal(raw, &proxySettings); err != nil || proxySettings == nil {
				jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
				return
			}
			for nestedKey, nestedRaw := range proxySettings {
				switch nestedKey {
				case "additional":
					var proxies []string
					if strings.TrimSpace(string(nestedRaw)) == "null" || json.Unmarshal(nestedRaw, &proxies) != nil {
						jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
						return
					}
					values["proxy.trusted"] = proxies
				case "client_ip_header":
					var header string
					if json.Unmarshal(nestedRaw, &header) != nil {
						jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
						return
					}
					values["proxy.ip_header"] = strings.TrimSpace(header)
				default:
					jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_SETTING", i18n.Tr(r, "admin_config.unknown_setting"))
					return
				}
			}
			if len(proxySettings) == 0 {
				jsonAdminErr(w, http.StatusBadRequest, "INVALID_SETTING", i18n.Tr(r, "admin_config.invalid_form"))
				return
			}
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
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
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
		"server.address":  strings.TrimSpace(r.FormValue("address")),
		"server.port":     strings.TrimSpace(r.FormValue("port")),
		"proxy.trusted":   strings.Split(r.FormValue("proxy.trusted"), "\n"),
		"proxy.ip_header": strings.TrimSpace(r.FormValue("proxy.ip_header")),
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
		case "server.address", "address":
			address, ok := value.(string)
			if !ok || !validNetworkAddress(address) {
				return nil, fmt.Errorf("invalid server address")
			}
			validated["server.address"] = address
		case "server.port", "port":
			port, ok := value.(string)
			if !ok || !validNetworkPort(port) {
				return nil, fmt.Errorf("invalid server port")
			}
			validated["server.port"] = port
		case "proxy.trusted":
			proxies, ok := value.([]string)
			if !ok {
				return nil, fmt.Errorf("invalid trusted proxies")
			}
			clean := make([]string, 0, len(proxies))
			seen := make(map[string]struct{}, len(proxies))
			if len(proxies) > 256 {
				return nil, fmt.Errorf("too many trusted proxies")
			}
			for index, proxy := range proxies {
				proxy = strings.TrimSpace(proxy)
				if proxy == "" {
					continue
				}
				normalized, valid := normalizeNetworkProxy(proxy)
				if !valid {
					return nil, fmt.Errorf("trusted_proxies.additional[%d] is invalid", index)
				}
				if _, exists := seen[normalized]; exists {
					continue
				}
				seen[normalized] = struct{}{}
				clean = append(clean, normalized)
			}
			validated[key] = clean
		case "proxy.ip_header":
			header, ok := value.(string)
			if !ok || strings.TrimSpace(header) == "" {
				return nil, fmt.Errorf("invalid client IP header")
			}
			normalized := config.NormalizeProxyHeader(header)
			if normalized == "" {
				return nil, fmt.Errorf("invalid client IP header")
			}
			validated[key] = normalized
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

func normalizeNetworkProxy(value string) (string, bool) {
	if address, err := netip.ParseAddr(value); err == nil {
		return address.String(), true
	}
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Masked().String(), true
	}
	return "", false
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
		case "server.address", "address":
			address := value.(string)
			if current.Address != address {
				restartRequired = true
				restartKeys = append(restartKeys, key)
			}
			persisted[key], storeValues[key] = address, address
		case "server.port", "port":
			port := value.(string)
			if adminPortValue(current.Port, current.HTTPSPort) != port {
				restartRequired = true
				restartKeys = append(restartKeys, key)
			}
			persisted[key], storeValues[key] = port, port
		case "proxy.trusted":
			proxies := value.([]string)
			persisted["proxy.trusted"] = proxies
			storeValues[key] = strings.Join(proxies, "\n")
		case "proxy.ip_header":
			header := value.(string)
			persisted[key], storeValues[key] = header, header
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
	updatedTrusted := h.cfg.Server.TrustedProxies
	if proxies, ok := validatedTrustedProxies(values); ok {
		updatedTrusted.Additional = append([]string(nil), proxies...)
	}
	if header, ok := values["proxy.ip_header"].(string); ok {
		updatedTrusted.ClientIPHeader = header
	}
	h.cfg.Server.TrustedProxies = updatedTrusted
	h.cfg.Proxy = config.ProxyConfigFromTrustedProxies(updatedTrusted)
	if _, hasProxies := values["proxy.trusted"]; hasProxies || values["proxy.ip_header"] != nil {
		if h.updateTrustedProxies != nil {
			h.updateTrustedProxies(updatedTrusted)
		}
	}
	h.markRestartSettings(restartKeys...)
	return restartRequired, nil
}

func validatedTrustedProxies(values map[string]any) ([]string, bool) {
	value, ok := values["proxy.trusted"]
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
