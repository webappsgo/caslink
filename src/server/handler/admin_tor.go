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

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	apktor "github.com/webappsgo/caslink/src/tor"
)

type torAdminSettings struct {
	Expose                    bool   `json:"expose"`
	Binary                    string `json:"binary"`
	ContactEmail              string `json:"contact_email"`
	StartupTimeout            int    `json:"startup_timeout"`
	UseNetwork                bool   `json:"use_network"`
	AllowUserPreference       bool   `json:"allow_user_preference"`
	MaxCircuits               int    `json:"max_circuits"`
	CircuitTimeout            int    `json:"circuit_timeout"`
	BootstrapTimeout          int    `json:"bootstrap_timeout"`
	SafeLogging               bool   `json:"safe_logging"`
	MaxStreamsPerCircuit      int    `json:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit bool   `json:"close_circuit_on_stream_limit"`
	BandwidthRate             string `json:"bandwidth_rate"`
	BandwidthBurst            string `json:"bandwidth_burst"`
	MaxMonthlyBandwidth       string `json:"max_monthly_bandwidth"`
	NumIntroPoints            int    `json:"num_intro_points"`
	VirtualPort               int    `json:"virtual_port"`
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
	return torAdminSettings{Expose: cfg.Expose, Binary: cfg.Binary, ContactEmail: cfg.ContactEmail, StartupTimeout: cfg.StartupTimeout, UseNetwork: cfg.UseNetwork,
		AllowUserPreference: cfg.AllowUserPreference, MaxCircuits: cfg.MaxCircuits, CircuitTimeout: cfg.CircuitTimeout,
		BootstrapTimeout: cfg.BootstrapTimeout, SafeLogging: cfg.SafeLogging, MaxStreamsPerCircuit: cfg.MaxStreamsPerCircuit,
		CloseCircuitOnStreamLimit: cfg.CloseCircuitOnStreamLimit, BandwidthRate: cfg.BandwidthRate, BandwidthBurst: cfg.BandwidthBurst,
		MaxMonthlyBandwidth: cfg.MaxMonthlyBandwidth, NumIntroPoints: cfg.NumIntroPoints, VirtualPort: cfg.VirtualPort}
}

func (s torAdminSettings) config() config.TorConfig {
	return config.TorConfig{Expose: s.Expose, Binary: strings.TrimSpace(s.Binary), ContactEmail: strings.TrimSpace(s.ContactEmail), StartupTimeout: s.StartupTimeout, UseNetwork: s.UseNetwork,
		AllowUserPreference: s.AllowUserPreference, MaxCircuits: s.MaxCircuits, CircuitTimeout: s.CircuitTimeout,
		BootstrapTimeout: s.BootstrapTimeout, SafeLogging: s.SafeLogging, MaxStreamsPerCircuit: s.MaxStreamsPerCircuit,
		CloseCircuitOnStreamLimit: s.CloseCircuitOnStreamLimit, BandwidthRate: strings.TrimSpace(s.BandwidthRate),
		BandwidthBurst: strings.TrimSpace(s.BandwidthBurst), MaxMonthlyBandwidth: strings.TrimSpace(s.MaxMonthlyBandwidth),
		NumIntroPoints: s.NumIntroPoints, VirtualPort: s.VirtualPort}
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
	rows, err := h.store.UsersDB.QueryContext(r.Context(), `SELECT id FROM admins`)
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
	if err := config.SetConfigValues(h.configDir, map[string]any{"server.tor": candidate}); err != nil {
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
	if !parseBool("expose", &candidate.Expose) || !parseBool("use_network", &candidate.UseNetwork) || !parseBool("allow_user_preference", &candidate.AllowUserPreference) || !parseBool("safe_logging", &candidate.SafeLogging) || !parseBool("close_circuit_on_stream_limit", &candidate.CloseCircuitOnStreamLimit) {
		h.torPage(w, r, torMessage(r, "invalid_boolean"), nil)
		return
	}
	candidate.Binary = r.FormValue("binary")
	candidate.ContactEmail = r.FormValue("contact_email")
	for name, target := range map[string]*int{"startup_timeout": &candidate.StartupTimeout, "max_circuits": &candidate.MaxCircuits, "circuit_timeout": &candidate.CircuitTimeout, "bootstrap_timeout": &candidate.BootstrapTimeout, "max_streams_per_circuit": &candidate.MaxStreamsPerCircuit, "num_intro_points": &candidate.NumIntroPoints, "virtual_port": &candidate.VirtualPort} {
		*target, err = strconv.Atoi(r.FormValue(name))
		if err != nil {
			h.torPage(w, r, torMessage(r, "invalid_number"), map[string]string{name: torMessage(r, "invalid_number_field")})
			return
		}
	}
	candidate.BandwidthRate, candidate.BandwidthBurst, candidate.MaxMonthlyBandwidth = r.FormValue("bandwidth_rate"), r.FormValue("bandwidth_burst"), r.FormValue("max_monthly_bandwidth")
	configCandidate := candidate.config()
	if issues := ValidateTorConfig(configCandidate); len(issues) > 0 {
		h.torPage(w, r, torMessage(r, "invalid_config"), torLocalizedIssues(r, issues))
		return
	}
	if err := h.saveTorConfig(configCandidate); err != nil {
		h.torPage(w, r, torMessage(r, "save_failed"), nil)
		return
	}
	h.recordAudit(r, nil, "tor_config_updated", "server.tor", "")
	h.torPage(w, r, torMessage(r, "saved_restarting"), nil)
}

func (h *AdminHandler) TorSettingsValidatePageAction(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		h.torPage(w, r, torMessage(r, "invalid_form"), nil)
		return
	}
	candidate := torSettingsFromConfig(h.cfg.Server.Tor)
	for name, target := range map[string]*bool{"expose": &candidate.Expose, "use_network": &candidate.UseNetwork, "allow_user_preference": &candidate.AllowUserPreference, "safe_logging": &candidate.SafeLogging, "close_circuit_on_stream_limit": &candidate.CloseCircuitOnStreamLimit} {
		value, err := config.ParseBool(r.FormValue(name), false)
		if err != nil {
			h.torPage(w, r, torMessage(r, "invalid_boolean"), nil)
			return
		}
		*target = value
	}
	candidate.Binary = r.FormValue("binary")
	candidate.ContactEmail = r.FormValue("contact_email")
	for name, target := range map[string]*int{"startup_timeout": &candidate.StartupTimeout, "max_circuits": &candidate.MaxCircuits, "circuit_timeout": &candidate.CircuitTimeout, "bootstrap_timeout": &candidate.BootstrapTimeout, "max_streams_per_circuit": &candidate.MaxStreamsPerCircuit, "num_intro_points": &candidate.NumIntroPoints, "virtual_port": &candidate.VirtualPort} {
		value, err := strconv.Atoi(r.FormValue(name))
		if err != nil {
			h.torPage(w, r, torMessage(r, "invalid_number"), map[string]string{name: torMessage(r, "invalid_number_field")})
			return
		}
		*target = value
	}
	candidate.BandwidthRate = r.FormValue("bandwidth_rate")
	candidate.BandwidthBurst = r.FormValue("bandwidth_burst")
	candidate.MaxMonthlyBandwidth = r.FormValue("max_monthly_bandwidth")
	if issues := ValidateTorConfig(candidate.config()); len(issues) > 0 {
		h.torPage(w, r, torMessage(r, "invalid_config"), torLocalizedIssues(r, issues))
		return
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
	h.recordAudit(r, nil, "tor_address_regenerated", "server.tor", address)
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
	h.recordAudit(r, nil, "tor_restarted", "server.tor", "")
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
	h.recordAudit(r, nil, "tor_vanity_applied", "server.tor", address)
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
	h.recordAudit(r, nil, "tor_keys_imported", "server.tor", address)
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

func decodeTorSettings(r *http.Request, current config.TorConfig) (config.TorConfig, error) {
	candidate := torSettingsFromConfig(current)
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&candidate); err != nil {
		return config.TorConfig{}, err
	}
	return candidate.config(), nil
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
	candidate, err := decodeTorSettings(r, h.cfg.Server.Tor)
	if err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", torMessage(r, "invalid_json"))
		return
	}
	issues := ValidateTorConfig(candidate)
	jsonAdminOK(w, map[string]any{"valid": len(issues) == 0, "errors": torValidationErrors(torLocalizedIssues(r, issues))})
}

func (h *AdminHandler) APIConfigNetworkTorSave(w http.ResponseWriter, r *http.Request) {
	candidate, err := decodeTorSettings(r, h.cfg.Server.Tor)
	if err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", torMessage(r, "invalid_json"))
		return
	}
	if issues := ValidateTorConfig(candidate); len(issues) > 0 {
		w.WriteHeader(http.StatusUnprocessableEntity)
		jsonAdminOK(w, map[string]any{"valid": false, "errors": torValidationErrors(torLocalizedIssues(r, issues))})
		return
	}
	if err := h.saveTorConfig(candidate); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", torMessage(r, "save_failed"))
		return
	}
	h.recordAudit(r, nil, "tor_config_updated", "server.tor", "")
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
	h.recordAudit(r, nil, "tor_address_regenerated", "server.tor", "")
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
	h.recordAudit(r, nil, "tor_restarted", "server.tor", "")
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
	h.recordAudit(r, nil, "tor_vanity_applied", "server.tor", address)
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
	h.recordAudit(r, nil, "tor_keys_imported", "server.tor", address)
	jsonAdminOK(w, map[string]any{"success": true, "candidate": address, "message": torMessage(r, "import_ready")})
}
