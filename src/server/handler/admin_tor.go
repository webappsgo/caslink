package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/mail"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	apktor "github.com/webappsgo/caslink/src/tor"
)

type torAdminSettings struct {
	Enabled             bool `json:"enabled"`
	UseNetwork          bool `json:"use_network"`
	AllowUserPreference bool `json:"allow_user_preference"`
}

type torAdminPage struct {
	adminPageData
	Status           apktor.TorAdminStatus
	Vanity           apktor.VanityStatus
	DefaultWorkers   int
	MaxWorkers       int
	Config           torAdminSettings
	Errors           map[string]string
	Notice           string
	BandwidthWarning string
}

var torBandwidthValue = regexp.MustCompile(`^\s*[0-9]+\s*(KB|MB)\s*$`)
var torMonthlyBandwidthValue = regexp.MustCompile(`^(\d+\s*(GB|TB)|unlimited)$`)

func torSettingsFromConfig(cfg config.TorConfig) torAdminSettings {
	return torAdminSettings{Enabled: cfg.Enabled, UseNetwork: cfg.UseNetwork, AllowUserPreference: cfg.AllowUserPreference}
}

func (s torAdminSettings) config(current config.TorConfig) config.TorConfig {
	current.Enabled = s.Enabled
	current.UseNetwork = s.UseNetwork
	current.AllowUserPreference = s.AllowUserPreference
	return current
}

func ValidateTorConfig(candidate config.TorConfig) map[string]string {
	issues := make(map[string]string)
	rangeCheck := func(field string, value, low, high int) {
		if value < low || value > high {
			issues[field] = fmt.Sprintf("Must be between %d and %d", low, high)
		}
	}
	rangeCheck("startup_timeout", candidate.StartupTimeout, 10, 300)
	rangeCheck("max_circuits", candidate.MaxCircuits, 1, 128)
	rangeCheck("circuit_timeout", candidate.CircuitTimeout, 10, 300)
	rangeCheck("bootstrap_timeout", candidate.BootstrapTimeout, 30, 600)
	rangeCheck("max_streams_per_circuit", candidate.MaxStreamsPerCircuit, 10, 500)
	rangeCheck("num_intro_points", candidate.NumIntroPoints, 3, 10)
	rangeCheck("virtual_port", candidate.VirtualPort, 1, 65535)
	for field, value := range map[string]string{"bandwidth_rate": candidate.BandwidthRate, "bandwidth_burst": candidate.BandwidthBurst} {
		if !torBandwidthValue.MatchString(value) {
			issues[field] = "Use a size such as 500 KB or 1 MB"
		}
	}
	if torBandwidthValue.MatchString(candidate.BandwidthRate) && torBandwidthValue.MatchString(candidate.BandwidthBurst) {
		if bandwidthBytes(candidate.BandwidthBurst) < bandwidthBytes(candidate.BandwidthRate) {
			issues["bandwidth_burst"] = "Must be greater than or equal to bandwidth rate"
		}
	}
	monthly := strings.TrimSpace(candidate.MaxMonthlyBandwidth)
	if !torMonthlyBandwidthValue.MatchString(monthly) {
		issues["max_monthly_bandwidth"] = "Use a number with GB or TB, or unlimited"
	}
	if candidate.Binary != "" {
		if info, err := os.Stat(candidate.Binary); err != nil || info.IsDir() {
			issues["binary"] = "Must name an existing Tor binary file"
		}
	}
	if candidate.ContactEmail != "" {
		if address, err := mail.ParseAddress(candidate.ContactEmail); err != nil || address.Address != candidate.ContactEmail {
			issues["contact_email"] = "Enter a valid email address or leave this empty"
		}
	}
	return issues
}

func bandwidthBytes(value string) uint64 {
	fields := strings.Fields(strings.ToUpper(strings.TrimSpace(value)))
	if len(fields) != 2 {
		return 0
	}
	n, _ := strconv.ParseUint(fields[0], 10, 64)
	powers := map[string]uint{"KB": 1, "MB": 2, "GB": 3, "TB": 4}
	multiplier := uint64(1) << (10 * powers[fields[1]])
	if n > ^uint64(0)/multiplier {
		return ^uint64(0)
	}
	return n * multiplier
}

func (h *AdminHandler) torManager() *apktor.TorManager {
	if h.getTorManager == nil {
		return nil
	}
	return h.getTorManager()
}

func (h *AdminHandler) torStatus() apktor.TorAdminStatus {
	if manager := h.torManager(); manager != nil {
		return manager.AdminStatus()
	}
	return apktor.TorAdminStatus{TorHealthStatus: apktor.TorHealthStatus{State: "error", Status: "unavailable"}}
}

func (h *AdminHandler) torVanityReady(adminID int64, lang string) func(string) {
	if adminID <= 0 || h.notificationService == nil {
		return nil
	}
	return func(address string) {
		title := i18n.T(lang, "admin.tor.notification.vanity_title")
		message := i18n.Tf(lang, "admin.tor.notification.vanity_ready", "address", address)
		if _, err := h.notificationService.CreateAdminNotification(context.Background(), adminID, "info", title, message, h.basePath()+"/network/tor"); err != nil {
			log.Printf("[tor] failed to create vanity-ready admin notification: %v", err)
		}
	}
}

func (h *AdminHandler) notifyTorBandwidthWarnings(r *http.Request, status apktor.TorAdminStatus) {
	manager := h.torManager()
	if manager == nil || h.notificationService == nil || h.store == nil || h.store.UsersDB == nil || status.BandwidthLimitBytes == 0 {
		return
	}
	thresholds := manager.BandwidthWarnings(status.BandwidthPercent)
	if len(thresholds) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	rows, err := h.store.UsersDB.QueryContext(ctx, `SELECT id FROM admins`)
	if err != nil {
		log.Printf("[tor] failed to list admins for bandwidth warning: %v", err)
		return
	}
	var adminIDs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			log.Printf("[tor] failed to scan admin for bandwidth warning: %v", err)
			if closeErr := rows.Close(); closeErr != nil {
				log.Printf("[tor] failed to close admin rows after scan error: %v", closeErr)
			}
			return
		}
		adminIDs = append(adminIDs, id)
	}
	if err := rows.Err(); err != nil {
		log.Printf("[tor] failed to read admins for bandwidth warning: %v", err)
		if closeErr := rows.Close(); closeErr != nil {
			log.Printf("[tor] failed to close admin rows after iteration error: %v", closeErr)
		}
		return
	}
	if err := rows.Close(); err != nil {
		log.Printf("[tor] failed to close admins for bandwidth warning: %v", err)
		return
	}
	lang := i18n.LangFromContext(r.Context())
	for _, threshold := range thresholds {
		title := i18n.Tf(lang, "admin.tor.notification.bandwidth_title", "percent", strconv.Itoa(threshold))
		message := i18n.Tf(lang, "admin.tor.notification.bandwidth_message", "percent", strconv.Itoa(threshold))
		for _, adminID := range adminIDs {
			if _, err := h.notificationService.CreateAdminNotification(r.Context(), adminID, "warning", title, message, h.basePath()+"/network/tor"); err != nil {
				log.Printf("[tor] failed to create bandwidth admin notification: %v", err)
			}
		}
	}
}

func torLocalizedIssues(r *http.Request, issues map[string]string) map[string]string {
	localized := make(map[string]string, len(issues))
	lang := i18n.LangFromContext(r.Context())
	for field, message := range issues {
		key := "admin.tor.validation.range"
		switch field {
		case "enabled", "use_network", "allow_user_preference":
			key = "admin.tor.message.invalid_boolean"
		case "bandwidth_rate", "bandwidth_burst":
			key = "admin.tor.validation.bandwidth_format"
		case "max_monthly_bandwidth":
			key = "admin.tor.validation.monthly_format"
		case "binary":
			key = "admin.tor.validation.binary_path"
		case "contact_email":
			key = "admin.tor.validation.contact_email"
		}
		if field == "bandwidth_burst" && strings.Contains(strings.ToLower(message), "greater") {
			key = "admin.tor.validation.bandwidth_burst_greater"
		}
		localized[field] = i18n.T(lang, key)
	}
	return localized
}

func torMessage(r *http.Request, key string) string {
	return i18n.T(i18n.LangFromContext(r.Context()), "admin.tor.message."+key)
}

func torVanityStartMessage(r *http.Request, err error) string {
	if strings.Contains(err.Error(), "already running") {
		return torMessage(r, "vanity_running")
	}
	if strings.Contains(err.Error(), "workers must") {
		return torMessage(r, "vanity_workers")
	}
	return torMessage(r, "vanity_prefix")
}

func (h *AdminHandler) torPage(w http.ResponseWriter, r *http.Request, notice string, issues map[string]string) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusSeeOther)
		return
	}
	vanity := apktor.VanityStatus{State: "idle", Candidates: []string{}}
	if manager := h.torManager(); manager != nil {
		vanity = manager.VanityStatus()
	}
	data := h.adminTemplateData(r, admin, i18n.T(i18n.LangFromContext(r.Context()), "admin.tor.title"), "/network/tor")
	status := h.torStatus()
	h.notifyTorBandwidthWarnings(r, status)
	bandwidthWarning := ""
	for _, threshold := range []int{95, 90, 80} {
		if status.BandwidthLimitBytes > 0 && status.BandwidthPercent >= threshold {
			bandwidthWarning = i18n.Tf(i18n.LangFromContext(r.Context()), "admin.tor.bandwidth_warning", "percent", strconv.Itoa(threshold))
			break
		}
	}
	switch status.Status {
	case "healthy":
		status.Status = i18n.T(i18n.LangFromContext(r.Context()), "admin.tor.state_connected")
	case "disabled":
		status.Status = i18n.T(i18n.LangFromContext(r.Context()), "admin.tor.state_not_installed")
	case "starting":
		status.Status = i18n.T(i18n.LangFromContext(r.Context()), "admin.tor.state_starting")
	case "unavailable":
		status.Status = i18n.T(i18n.LangFromContext(r.Context()), "admin.tor.state_error")
	}
	workers := maxTorWorkers() - 1
	if workers < 1 {
		workers = 1
	}
	page := torAdminPage{adminPageData: data, Status: status, Vanity: vanity, DefaultWorkers: workers, MaxWorkers: maxTorWorkers(), Config: torSettingsFromConfig(h.cfg.Server.Tor), Errors: issues, Notice: notice, BandwidthWarning: bandwidthWarning}
	h.renderer.Render(w, "template/admin/network_tor.tmpl", page)
}

func (h *AdminHandler) ConfigTorPage(w http.ResponseWriter, r *http.Request) {
	h.torPage(w, r, "", nil)
}

func (h *AdminHandler) saveTorConfig(candidate config.TorConfig) error {
	next := *h.cfg
	next.Server.Tor = candidate
	if err := config.SetConfigValues(h.configDir, map[string]any{
		"tor.enabled":               candidate.Enabled,
		"tor.use_network":           candidate.UseNetwork,
		"tor.allow_user_preference": candidate.AllowUserPreference,
	}); err != nil {
		return err
	}
	*h.cfg = next
	if manager := h.torManager(); manager != nil {
		return manager.UpdateConfig(&candidate)
	}
	return nil
}

func (h *AdminHandler) TorSettingsSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.torPage(w, r, torMessage(r, "invalid_form"), nil)
		return
	}
	old := torSettingsFromConfig(h.cfg.Server.Tor)
	candidate := old
	var err error
	parseBool := func(name string, target *bool) bool {
		*target, err = config.ParseBool(r.FormValue(name), false)
		return err == nil
	}
	if !parseBool("enabled", &candidate.Enabled) || !parseBool("use_network", &candidate.UseNetwork) || !parseBool("allow_user_preference", &candidate.AllowUserPreference) {
		field := "enabled"
		if _, err := config.ParseBool(r.FormValue("enabled"), false); err == nil {
			if _, err := config.ParseBool(r.FormValue("use_network"), false); err == nil {
				field = "allow_user_preference"
			} else {
				field = "use_network"
			}
		}
		h.torPage(w, r, torMessage(r, "invalid_boolean"), map[string]string{field: torMessage(r, "invalid_boolean")})
		return
	}
	if err := h.saveTorConfig(candidate.config(h.cfg.Server.Tor)); err != nil {
		h.torPage(w, r, torMessage(r, "save_failed"), nil)
		return
	}
	h.recordAudit(r, nil, "tor_config_updated", "tor", "")
	h.torPage(w, r, torMessage(r, "saved_restarting"), nil)
}

func (h *AdminHandler) TorSettingsValidatePageAction(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		h.torPage(w, r, torMessage(r, "invalid_form"), nil)
		return
	}
	candidate := torSettingsFromConfig(h.cfg.Server.Tor)
	for name, target := range map[string]*bool{"enabled": &candidate.Enabled, "use_network": &candidate.UseNetwork, "allow_user_preference": &candidate.AllowUserPreference} {
		value, err := config.ParseBool(r.FormValue(name), false)
		if err != nil {
			h.torPage(w, r, torMessage(r, "invalid_boolean"), map[string]string{name: torMessage(r, "invalid_boolean")})
			return
		}
		*target = value
	}
	h.torPage(w, r, torMessage(r, "validation_passed"), nil)
}

func (h *AdminHandler) TorRegeneratePageAction(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("confirm") != "REGENERATE" {
		h.torPage(w, r, torMessage(r, "confirm_required"), nil)
		return
	}
	manager := h.torManager()
	if manager == nil {
		h.torPage(w, r, torMessage(r, "unavailable"), nil)
		return
	}
	address, err := manager.RegenerateAddress()
	if err != nil {
		h.torPage(w, r, torMessage(r, "regenerate_failed"), nil)
		return
	}
	h.recordAudit(r, nil, "tor_address_regenerated", "tor", address)
	h.torPage(w, r, torMessage(r, "regenerated")+" "+address, nil)
}

func (h *AdminHandler) TorRestartPageAction(w http.ResponseWriter, r *http.Request) {
	manager := h.torManager()
	if manager == nil {
		h.torPage(w, r, torMessage(r, "unavailable"), nil)
		return
	}
	if err := manager.Restart(); err != nil {
		h.torPage(w, r, torMessage(r, "restart_failed"), nil)
		return
	}
	h.recordAudit(r, nil, "tor_restarted", "tor", "")
	h.torPage(w, r, torMessage(r, "saved_restarting"), nil)
}

func (h *AdminHandler) TorVanityStartPageAction(w http.ResponseWriter, r *http.Request) {
	manager := h.torManager()
	if manager == nil {
		h.torPage(w, r, torMessage(r, "unavailable"), nil)
		return
	}
	workers := 1
	admin := h.getAdminFromSession(r)
	var adminID int64
	if admin != nil {
		adminID = admin.ID
	}
	if err := manager.StartVanitySearch(r.FormValue("prefix"), workers, h.torVanityReady(adminID, i18n.LangFromContext(r.Context()))); err != nil {
		h.torPage(w, r, torVanityStartMessage(r, err), nil)
		return
	}
	h.torPage(w, r, torMessage(r, "vanity_started"), nil)
}

func (h *AdminHandler) TorVanityCancelPageAction(w http.ResponseWriter, r *http.Request) {
	if manager := h.torManager(); manager != nil {
		manager.CancelVanitySearch()
	}
	h.torPage(w, r, torMessage(r, "vanity_cancelled"), nil)
}

func (h *AdminHandler) TorVanityApplyPageAction(w http.ResponseWriter, r *http.Request) {
	manager := h.torManager()
	if manager == nil {
		h.torPage(w, r, torMessage(r, "unavailable"), nil)
		return
	}
	address, err := manager.ApplyCandidate(r.FormValue("address"))
	if err != nil {
		h.torPage(w, r, torMessage(r, "apply_failed"), nil)
		return
	}
	h.recordAudit(r, nil, "tor_vanity_applied", "tor", address)
	h.torPage(w, r, torMessage(r, "vanity_applied")+" "+address, nil)
}

func (h *AdminHandler) TorImportPageAction(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		h.torPage(w, r, torMessage(r, "invalid_upload"), nil)
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		h.torPage(w, r, torMessage(r, "file_required"), nil)
		return
	}
	defer func() { _ = file.Close() }()
	manager := h.torManager()
	if manager == nil {
		h.torPage(w, r, torMessage(r, "unavailable"), nil)
		return
	}
	address, err := manager.ImportKeyCandidate(file, header.Filename)
	if err != nil {
		h.torPage(w, r, torMessage(r, "invalid_keys"), nil)
		return
	}
	h.recordAudit(r, nil, "tor_keys_imported", "tor", address)
	h.torPage(w, r, torMessage(r, "import_ready")+" "+address, nil)
}

func (h *AdminHandler) APIConfigNetworkTorFull(w http.ResponseWriter, r *http.Request) {
	status := h.torStatus()
	h.notifyTorBandwidthWarnings(r, status)
	state := status.Status
	if state == "healthy" {
		state = "connected"
	}
	jsonAdminOK(w, map[string]any{"status": map[string]any{"state": state, "binary_path": status.BinaryPath, "binary_version": status.BinaryVersion,
		"onion_address": status.Hostname, "uptime_seconds": status.UptimeSeconds, "circuits_active": status.Circuits,
		"bandwidth_read_bytes": status.BandwidthReadBytes, "bandwidth_written_bytes": status.BandwidthWrittenBytes,
		"bandwidth_used_bytes": status.BandwidthUsedBytes, "bandwidth_limit_bytes": status.BandwidthLimitBytes,
		"bandwidth_percent": status.BandwidthPercent}, "config": torSettingsFromConfig(h.cfg.Server.Tor)})
}

func decodeTorSettings(r *http.Request, current config.TorConfig) (config.TorConfig, string, error) {
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&raw); err != nil {
		return config.TorConfig{}, "", err
	}
	candidate := torSettingsFromConfig(current)
	for name, target := range map[string]*bool{"enabled": &candidate.Enabled, "use_network": &candidate.UseNetwork, "allow_user_preference": &candidate.AllowUserPreference} {
		value, ok := raw[name]
		if !ok {
			continue
		}
		var boolean bool
		if err := json.Unmarshal(value, &boolean); err == nil {
			*target = boolean
			continue
		}
		var text string
		if err := json.Unmarshal(value, &text); err != nil {
			return config.TorConfig{}, name, fmt.Errorf("invalid boolean")
		}
		boolean, err := config.ParseBool(text, false)
		if err != nil {
			return config.TorConfig{}, name, err
		}
		*target = boolean
	}
	return candidate.config(current), "", nil
}

type torValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func torValidationErrors(issues map[string]string) []torValidationError {
	fields := make([]string, 0, len(issues))
	for field := range issues {
		fields = append(fields, field)
	}
	sort.Strings(fields)
	errors := make([]torValidationError, 0, len(fields))
	for _, field := range fields {
		errors = append(errors, torValidationError{Field: field, Message: issues[field]})
	}
	return errors
}

func (h *AdminHandler) APIConfigNetworkTorValidate(w http.ResponseWriter, r *http.Request) {
	_, field, err := decodeTorSettings(r, h.cfg.Server.Tor)
	if err != nil {
		if field != "" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			jsonAdminOK(w, map[string]any{"valid": false, "errors": torValidationErrors(torLocalizedIssues(r, map[string]string{field: "invalid_boolean"}))})
			return
		}
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", torMessage(r, "invalid_json"))
		return
	}
	jsonAdminOK(w, map[string]any{"valid": true, "errors": []torValidationError{}})
}

func (h *AdminHandler) APIConfigNetworkTorSave(w http.ResponseWriter, r *http.Request) {
	candidate, field, err := decodeTorSettings(r, h.cfg.Server.Tor)
	if err != nil {
		if field != "" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			jsonAdminOK(w, map[string]any{"valid": false, "errors": torValidationErrors(torLocalizedIssues(r, map[string]string{field: "invalid_boolean"}))})
			return
		}
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", torMessage(r, "invalid_json"))
		return
	}
	if err := h.saveTorConfig(candidate); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", torMessage(r, "save_failed"))
		return
	}
	h.recordAudit(r, nil, "tor_config_updated", "tor", "")
	jsonAdminOK(w, map[string]any{"success": true, "message": torMessage(r, "saved_restarting"), "status": map[string]any{"state": "restarting"}})
}

func (h *AdminHandler) APIConfigNetworkTorRegenerate(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Confirm bool `json:"confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil || !request.Confirm {
		jsonAdminErr(w, http.StatusBadRequest, "CONFIRMATION_REQUIRED", torMessage(r, "confirm_required"))
		return
	}
	manager := h.torManager()
	if manager == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "TOR_UNAVAILABLE", torMessage(r, "unavailable"))
		return
	}
	address, err := manager.RegenerateAddress()
	if err != nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "REGENERATE_FAILED", torMessage(r, "regenerate_failed"))
		return
	}
	h.recordAudit(r, nil, "tor_address_regenerated", "tor", "")
	jsonAdminOK(w, map[string]any{"success": true, "onion_address": address})
}

func (h *AdminHandler) APIConfigNetworkTorRestart(w http.ResponseWriter, r *http.Request) {
	manager := h.torManager()
	if manager == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "TOR_UNAVAILABLE", torMessage(r, "unavailable"))
		return
	}
	if err := manager.Restart(); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "RESTART_FAILED", torMessage(r, "restart_failed"))
		return
	}
	h.recordAudit(r, nil, "tor_restarted", "tor", "")
	jsonAdminOK(w, map[string]any{"success": true, "status": manager.AdminStatus()})
}

func (h *AdminHandler) APIConfigNetworkTorVanity(w http.ResponseWriter, r *http.Request) {
	manager := h.torManager()
	if manager == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "TOR_UNAVAILABLE", torMessage(r, "unavailable"))
		return
	}
	switch r.Method {
	case http.MethodGet:
		jsonAdminOK(w, manager.VanityStatus())
	case http.MethodDelete:
		manager.CancelVanitySearch()
		jsonAdminOK(w, manager.VanityStatus())
	case http.MethodPost:
		var request struct {
			Prefix  string `json:"prefix"`
			Workers int    `json:"workers"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&request); err != nil {
			jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", torMessage(r, "invalid_vanity_json"))
			return
		}
		if request.Workers == 0 {
			request.Workers = maxTorWorkers() - 1
			if request.Workers < 1 {
				request.Workers = 1
			}
		}
		admin := h.getAdminFromSession(r)
		var adminID int64
		if admin != nil {
			adminID = admin.ID
		}
		if err := manager.StartVanitySearch(request.Prefix, request.Workers, h.torVanityReady(adminID, i18n.LangFromContext(r.Context()))); err != nil {
			status := http.StatusUnprocessableEntity
			if strings.Contains(err.Error(), "already running") {
				status = http.StatusConflict
			}
			jsonAdminErr(w, status, "VANITY_START_FAILED", torVanityStartMessage(r, err))
			return
		}
		jsonAdminOK(w, manager.VanityStatus())
	default:
		jsonAdminErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", torMessage(r, "method_not_allowed"))
	}
}

func maxTorWorkers() int { return runtime.NumCPU() }

func (h *AdminHandler) APIConfigNetworkTorApplyVanity(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Address string `json:"address"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&request); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", torMessage(r, "address_required"))
		return
	}
	manager := h.torManager()
	if manager == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "TOR_UNAVAILABLE", torMessage(r, "unavailable"))
		return
	}
	address, err := manager.ApplyCandidate(request.Address)
	if err != nil {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VANITY_APPLY_FAILED", torMessage(r, "apply_failed"))
		return
	}
	h.recordAudit(r, nil, "tor_vanity_applied", "tor", address)
	jsonAdminOK(w, map[string]any{"success": true, "onion_address": address})
}

func (h *AdminHandler) APIConfigNetworkTorImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_UPLOAD", torMessage(r, "invalid_upload"))
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_UPLOAD", torMessage(r, "file_required"))
		return
	}
	defer func() { _ = file.Close() }()
	manager := h.torManager()
	if manager == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "TOR_UNAVAILABLE", torMessage(r, "unavailable"))
		return
	}
	address, err := manager.ImportKeyCandidate(file, header.Filename)
	if err != nil {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_KEYS", torMessage(r, "invalid_keys"))
		return
	}
	h.recordAudit(r, nil, "tor_keys_imported", "tor", address)
	jsonAdminOK(w, map[string]any{"success": true, "candidate": address, "message": torMessage(r, "import_ready")})
}
