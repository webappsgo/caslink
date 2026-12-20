package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
)

type adminLogSettings struct {
	Log          adminLogSettingsLog `json:"log"`
	AllowedTypes map[string][]string `json:"allowed_types"`
}

type adminLogSettingsLog struct {
	Access   adminLogAccess `json:"access"`
	Custom   string         `json:"custom"`
	Compress bool           `json:"compress"`
	Server   adminLogType   `json:"server"`
	Error    adminLogType   `json:"error"`
	Audit    adminLogType   `json:"audit"`
	Security adminLogType   `json:"security"`
	Debug    adminLogType   `json:"debug"`
	Syslog   adminLogSyslog `json:"syslog"`
}

type adminLogAccess struct {
	Type   string `json:"type"`
	Custom string `json:"custom"`
}

type adminLogType struct {
	Type string `json:"type"`
}

type adminLogSyslog struct {
	Enabled           bool   `json:"enabled"`
	ForwardDebug      bool   `json:"forward_debug"`
	Address           string `json:"address"`
	Transport         string `json:"transport"`
	AppName           string `json:"app_name"`
	Facility          string `json:"facility"`
	TLSVerifyPeer     bool   `json:"tls_verify_peer"`
	TLSCAFile         string `json:"tls_ca_file"`
	TLSClientCertFile string `json:"tls_client_cert_file"`
	TLSClientKeyFile  string `json:"tls_client_key_file"`
}

type AdminLogSettingsPageData struct {
	Lang                 string
	BasePath             string
	CSRFToken            string
	Flash                string
	FieldErrors          map[string]string
	AccessType           string
	AccessCustom         string
	Custom               string
	GlobalCustom         string
	Compress             bool
	ServerType           string
	ErrorType            string
	AuditType            string
	SecurityType         string
	DebugType            string
	Syslog               adminLogSyslog
	AllowedAccessTypes   []string
	AllowedServerTypes   []string
	AllowedErrorTypes    []string
	AllowedAuditTypes    []string
	AllowedSecurityTypes []string
	AllowedDebugTypes    []string
	SampleLine           string
	Error                string
	TestKind             string
	TestType             string
	TestCustom           string
}

type adminLogSampleContextKey struct{}

// LogFormatSampleFromRequest returns the sample line placed in the page request
// context by AdminLogFormatTestPage.
func LogFormatSampleFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	line, _ := r.Context().Value(adminLogSampleContextKey{}).(string)
	return line
}

// AdminLogSettingsData returns the log format settings used by the log page.
func (h *AdminHandler) AdminLogSettingsData(r *http.Request) AdminLogSettingsPageData {
	settings := h.adminLogSettings()
	if saved, err := config.LoadServerConfigForReload(h.configDir); err == nil && saved != nil {
		settings = adminLogSettingsFromConfig(saved.Logs)
	}
	lang := i18n.LangFromContext(r.Context())
	fieldErrors := map[string]string{}
	pageError := ""
	if errorKey := LogFormatSampleErrorFromRequest(r); errorKey != "" {
		pageError = i18n.T(lang, errorKey)
		if errorKey == "admin.logs.format_invalid" {
			fieldErrors["type"] = pageError
		} else if key, _ := r.Context().Value(adminLogSettingsFieldContextKey{}).(string); key != "" {
			fieldErrors[key] = pageError
		}
	}
	testKind := r.Form.Get("kind")
	if testKind == "" {
		testKind = "access"
	}
	testType := r.Form.Get("sample_type")
	if testType == "" {
		allowed := config.LogFormatTypes(testKind)
		if len(allowed) > 0 {
			testType = allowed[0]
		}
	}
	flash := ""
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.T(lang, "admin.logs.settings_saved")
	}
	page := AdminLogSettingsPageData{
		Lang: lang, BasePath: h.basePath(), CSRFToken: csrfTokenFromRequest(r), Flash: flash,
		FieldErrors: fieldErrors,
		AccessType:  settings.Log.Access.Type, AccessCustom: settings.Log.Access.Custom,
		Custom: settings.Log.Custom, GlobalCustom: settings.Log.Custom, Compress: settings.Log.Compress, ServerType: settings.Log.Server.Type,
		ErrorType: settings.Log.Error.Type, AuditType: settings.Log.Audit.Type,
		SecurityType: settings.Log.Security.Type, DebugType: settings.Log.Debug.Type,
		Syslog:             settings.Log.Syslog,
		AllowedAccessTypes: config.LogFormatTypes("access"), AllowedServerTypes: config.LogFormatTypes("server"),
		AllowedErrorTypes: config.LogFormatTypes("error"), AllowedAuditTypes: config.LogFormatTypes("audit"),
		AllowedSecurityTypes: config.LogFormatTypes("security"), AllowedDebugTypes: config.LogFormatTypes("debug"),
		SampleLine: LogFormatSampleFromRequest(r), TestKind: testKind, TestType: testType,
		TestCustom: r.Form.Get("custom"),
		Error:      pageError,
	}
	if r.Method == http.MethodPost {
		page.applySubmittedForm(r)
	}
	return page
}

type adminLogSettingsFieldContextKey struct{}

func (page *AdminLogSettingsPageData) applySubmittedForm(r *http.Request) {
	if values, ok := r.Form["log.access.type"]; ok {
		page.AccessType = r.Form.Get("log.access.type")
		_ = values
	}
	if _, ok := r.Form["log.access.custom"]; ok {
		page.AccessCustom = r.Form.Get("log.access.custom")
	}
	if _, ok := r.Form["log.custom"]; ok {
		page.Custom = r.Form.Get("log.custom")
	}
	if _, ok := r.Form["log.server.type"]; ok {
		page.ServerType = r.Form.Get("log.server.type")
	}
	if _, ok := r.Form["log.error.type"]; ok {
		page.ErrorType = r.Form.Get("log.error.type")
	}
	if _, ok := r.Form["log.audit.type"]; ok {
		page.AuditType = r.Form.Get("log.audit.type")
	}
	if _, ok := r.Form["log.security.type"]; ok {
		page.SecurityType = r.Form.Get("log.security.type")
	}
	if _, ok := r.Form["log.debug.type"]; ok {
		page.DebugType = r.Form.Get("log.debug.type")
	}
	if value, err := config.ParseBool(r.Form.Get("log.compress"), page.Compress); err == nil {
		page.Compress = value
	}
	setBool := func(key string, target *bool) {
		if value, err := config.ParseBool(r.Form.Get(key), *target); err == nil {
			*target = value
		}
	}
	setString := func(key string, target *string) {
		if _, ok := r.Form[key]; ok {
			*target = r.Form.Get(key)
		}
	}
	setBool("log.syslog.enabled", &page.Syslog.Enabled)
	setBool("log.syslog.forward_debug", &page.Syslog.ForwardDebug)
	setString("log.syslog.address", &page.Syslog.Address)
	setString("log.syslog.transport", &page.Syslog.Transport)
	setString("log.syslog.app_name", &page.Syslog.AppName)
	setString("log.syslog.facility", &page.Syslog.Facility)
	setBool("log.syslog.tls_verify_peer", &page.Syslog.TLSVerifyPeer)
	setString("log.syslog.tls_ca_file", &page.Syslog.TLSCAFile)
	setString("log.syslog.tls_client_cert_file", &page.Syslog.TLSClientCertFile)
	setString("log.syslog.tls_client_key_file", &page.Syslog.TLSClientKeyFile)
	if _, ok := r.Form["kind"]; ok {
		page.TestKind = r.Form.Get("kind")
	}
	if _, ok := r.Form["sample_type"]; ok {
		page.TestType = r.Form.Get("sample_type")
	}
	if _, ok := r.Form["custom"]; ok {
		page.TestCustom = r.Form.Get("custom")
	}
}

func (h *AdminHandler) adminLogSettings() adminLogSettings {
	cfg := config.DefaultConfig().Logs
	if h.cfg != nil {
		cfg = h.cfg.Logs
	}
	return adminLogSettingsFromConfig(cfg)
}

func adminLogSettingsFromConfig(cfg config.LogsConfig) adminLogSettings {
	accessType := logSettingOr(cfg.Access.Type, "apache")
	serverType := logSettingOr(cfg.Server.Type, "text")
	errorType := logSettingOr(cfg.Error.Type, "text")
	auditType := logSettingOr(cfg.Audit.Format, "json")
	securityType := logSettingOr(cfg.Security.Type, "fail2ban")
	debugType := logSettingOr(cfg.Debug.Format, "text")
	return adminLogSettings{
		Log: adminLogSettingsLog{
			Access: adminLogAccess{Type: accessType, Custom: cfg.Access.Custom},
			Custom: cfg.Custom, Compress: cfg.Compress,
			Server: adminLogType{Type: serverType}, Error: adminLogType{Type: errorType},
			Audit: adminLogType{Type: auditType}, Security: adminLogType{Type: securityType}, Debug: adminLogType{Type: debugType},
			Syslog: adminLogSyslog{
				Enabled: cfg.Syslog.Enabled, ForwardDebug: cfg.Syslog.ForwardDebug,
				Address: cfg.Syslog.Address, Transport: logSettingOr(cfg.Syslog.Transport, "udp"),
				AppName: logSettingOr(cfg.Syslog.AppName, "caslink"), Facility: logSettingOr(cfg.Syslog.Facility, "user"),
				TLSVerifyPeer:     cfg.Syslog.TLSVerifyPeer,
				TLSCAFile:         safeLogTLSFilename(cfg.Syslog.TLSCAFile),
				TLSClientCertFile: safeLogTLSFilename(cfg.Syslog.TLSClientCertFile),
				TLSClientKeyFile:  safeLogTLSFilename(cfg.Syslog.TLSClientKeyFile),
			},
		},
		AllowedTypes: map[string][]string{
			"access": config.LogFormatTypes("access"), "server": config.LogFormatTypes("server"),
			"error": config.LogFormatTypes("error"), "audit": config.LogFormatTypes("audit"),
			"security": config.LogFormatTypes("security"), "debug": config.LogFormatTypes("debug"),
		},
	}
}

func logSettingOr(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

func safeLogTLSFilename(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	return filepath.Base(value)
}

func (h *AdminHandler) APIAdminLogSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		jsonAdminOK(w, h.adminLogSettings())
	case http.MethodPatch:
		keys, updates, err := h.saveAdminLogSettings(w, r)
		if err != nil {
			logSettingsAPIError(w, err)
			return
		}
		h.recordConfigUpdated(r, keys)
		updated := config.DefaultConfig().Logs
		if h.cfg != nil {
			updated = h.cfg.Logs
		}
		applyLogSettingsUpdate(&updated, updates)
		jsonAdminOK(w, adminLogSettingsFromConfig(updated))
	default:
		jsonAdminErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func (h *AdminHandler) AdminLogSettingsSave(w http.ResponseWriter, r *http.Request) {
	keys, _, err := h.saveAdminLogSettings(w, r)
	if err != nil {
		status := http.StatusUnprocessableEntity
		if errors.Is(err, errInvalidLogSettingsJSON) || errors.Is(err, errInvalidLogSettings) {
			status = http.StatusBadRequest
		}
		var validation *logSettingsValidationError
		ctx := r.Context()
		if errors.As(err, &validation) {
			ctx = context.WithValue(ctx, adminLogSettingsFieldContextKey{}, validation.key)
		}
		w.WriteHeader(status)
		h.AdminLogFilesWithSample(w, r.WithContext(ctx), "", "admin.logs.settings_invalid")
		return
	}
	h.recordConfigUpdated(r, keys)
	http.Redirect(w, r, h.basePath()+"/logs?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) AdminLogFormatTestPage(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		h.AdminLogFilesWithSample(w, r, "", "admin.logs.format_invalid")
		return
	}
	kind := strings.TrimSpace(r.Form.Get("kind"))
	format := strings.TrimSpace(r.Form.Get("sample_type"))
	custom := r.Form.Get("custom")
	line, err := logger.RenderSampleLog(kind, format, custom)
	if err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		h.AdminLogFilesWithSample(w, r, "", "admin.logs.format_invalid")
		return
	}
	h.AdminLogFilesWithSample(w, r, line, "")
}

func (h *AdminHandler) APIAdminLogFormatTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind   string `json:"kind"`
		Type   string `json:"type"`
		Custom string `json:"custom"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid log format test request.")
		return
	}
	line, err := logger.RenderSampleLog(body.Kind, body.Type, body.Custom)
	if err != nil {
		key := "type"
		if len(config.LogFormatTypes(body.Kind)) == 0 {
			key = "kind"
		} else if body.Type == "custom" {
			key = "custom"
		}
		jsonAdminErrWithDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Log format sample is invalid.", map[string]string{"key": key})
		return
	}
	jsonAdminOK(w, map[string]string{"kind": body.Kind, "type": body.Type, "line": line})
}

// AdminLogFilesWithSample renders the ordinary logs page with the format sample
// attached to its request context.
func (h *AdminHandler) AdminLogFilesWithSample(w http.ResponseWriter, r *http.Request, line, errorKey string) {
	ctx := context.WithValue(r.Context(), adminLogSampleContextKey{}, line)
	if errorKey != "" {
		ctx = context.WithValue(ctx, adminLogSampleErrorContextKey{}, errorKey)
	}
	h.AdminLogFiles(w, r.WithContext(ctx))
}

type adminLogSampleErrorContextKey struct{}

// LogFormatSampleErrorFromRequest returns the localization key for a failed
// sample request, if one was supplied by AdminLogFormatTestPage.
func LogFormatSampleErrorFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	key, _ := r.Context().Value(adminLogSampleErrorContextKey{}).(string)
	return key
}

var errInvalidLogSettings = errors.New("invalid log settings")
var errInvalidLogSettingsJSON = errors.New("invalid log settings JSON")

type logSettingsValidationError struct {
	key string
	why string
}

func (e *logSettingsValidationError) Error() string { return e.why }

func (h *AdminHandler) saveAdminLogSettings(w http.ResponseWriter, r *http.Request) ([]string, map[string]any, error) {
	updates, err := parseLogSettingsRequest(w, r)
	if err != nil {
		return nil, nil, err
	}
	current := h.adminLogSettings()
	updatedEnabled := current.Log.Syslog.Enabled
	updatedAddress := current.Log.Syslog.Address
	if value, ok := updates["log.syslog.enabled"]; ok {
		updatedEnabled = value.(bool)
	}
	if value, ok := updates["log.syslog.address"]; ok {
		updatedAddress = value.(string)
	}
	if updatedEnabled {
		if err := config.ValidateSyslogAddress(updatedAddress); err != nil {
			return nil, nil, &logSettingsValidationError{key: "log.syslog.address", why: err.Error()}
		}
	}
	if len(updates) == 0 {
		return nil, nil, errInvalidLogSettings
	}
	keys := make([]string, 0, len(updates))
	for key := range updates {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if err := config.SetConfigValues(h.configDir, updates); err != nil {
		return nil, nil, fmt.Errorf("save log settings: %w", err)
	}
	return keys, updates, nil
}

func parseLogSettingsRequest(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	allowed := map[string]string{
		"log.access.type": "string", "log.server.type": "string", "log.error.type": "string",
		"log.audit.type": "string", "log.security.type": "string", "log.debug.type": "string",
		"log.custom": "string", "log.access.custom": "string", "log.compress": "bool",
		"log.syslog.enabled": "bool", "log.syslog.forward_debug": "bool", "log.syslog.address": "string",
		"log.syslog.transport": "string", "log.syslog.app_name": "string", "log.syslog.facility": "string",
		"log.syslog.tls_verify_peer": "bool", "log.syslog.tls_ca_file": "filename",
		"log.syslog.tls_client_cert_file": "filename", "log.syslog.tls_client_key_file": "filename",
	}
	var raw map[string]json.RawMessage
	if r.Method == http.MethodPatch {
		var body map[string]json.RawMessage
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF || body == nil {
			return nil, errInvalidLogSettingsJSON
		}
		for key := range body {
			if key != "log" {
				return nil, &logSettingsValidationError{key: key, why: "unknown log setting"}
			}
		}
		var logValues map[string]json.RawMessage
		if json.Unmarshal(body["log"], &logValues) != nil || logValues == nil {
			return nil, errInvalidLogSettingsJSON
		}
		raw = make(map[string]json.RawMessage)
		if err := flattenLogSettingsJSON("log", logValues, raw); err != nil {
			return nil, err
		}
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			return nil, errInvalidLogSettings
		}
		raw = make(map[string]json.RawMessage)
		for key := range r.Form {
			if key == "csrf_token" || key == "csrf" {
				continue
			}
			encoded, _ := json.Marshal(r.Form.Get(key))
			raw[key] = encoded
		}
	}
	values := make(map[string]any, len(raw))
	for key, value := range raw {
		kind, ok := allowed[key]
		if !ok {
			return nil, &logSettingsValidationError{key: key, why: "unknown log setting"}
		}
		var text string
		var parsed any
		switch kind {
		case "bool":
			var boolean bool
			if json.Unmarshal(value, &boolean) == nil {
				parsed = boolean
			} else if json.Unmarshal(value, &text) == nil {
				boolean, err := config.ParseBool(text, false)
				if err != nil {
					return nil, &logSettingsValidationError{key: key, why: "must be a boolean"}
				}
				parsed = boolean
			} else {
				return nil, &logSettingsValidationError{key: key, why: "must be a boolean"}
			}
		case "string", "filename":
			if json.Unmarshal(value, &text) != nil {
				return nil, &logSettingsValidationError{key: key, why: "must be a string"}
			}
			text = strings.TrimSpace(text)
			if kind == "filename" && !validLogTLSFilename(text) {
				return nil, &logSettingsValidationError{key: key, why: "must be a filename inside the configured SSL directory"}
			}
			if strings.HasSuffix(key, ".type") {
				logKind := strings.TrimPrefix(strings.TrimSuffix(key, ".type"), "log.")
				if err := config.ValidateLogFormat(logKind, text); err != nil {
					return nil, &logSettingsValidationError{key: key, why: err.Error()}
				}
			}
			if key == "log.custom" || key == "log.access.custom" {
				if err := config.ValidateCustomLogFormat(text); err != nil {
					return nil, &logSettingsValidationError{key: key, why: err.Error()}
				}
			}
			if key == "log.syslog.transport" && text != "udp" && text != "tcp" && text != "tls" {
				return nil, &logSettingsValidationError{key: key, why: "must be udp, tcp, or tls"}
			}
			if key == "log.syslog.facility" && !validSyslogFacility(text) {
				return nil, &logSettingsValidationError{key: key, why: "must be a supported syslog facility"}
			}
			parsed = text
		default:
			return nil, errInvalidLogSettings
		}
		values[key] = parsed
	}
	return values, nil
}

func flattenLogSettingsJSON(prefix string, fields map[string]json.RawMessage, output map[string]json.RawMessage) error {
	for key, value := range fields {
		path := prefix + "." + key
		if len(value) > 0 && value[0] == '{' {
			var nested map[string]json.RawMessage
			if json.Unmarshal(value, &nested) != nil || nested == nil {
				return &logSettingsValidationError{key: path, why: "must be an object"}
			}
			if err := flattenLogSettingsJSON(path, nested, output); err != nil {
				return err
			}
			continue
		}
		output[path] = value
	}
	return nil
}

func applyLogSettingsUpdate(logs *config.LogsConfig, updates map[string]any) {
	for key, value := range updates {
		switch key {
		case "log.access.type":
			logs.Access.Type = value.(string)
		case "log.access.custom":
			logs.Access.Custom = value.(string)
		case "log.custom":
			logs.Custom = value.(string)
		case "log.compress":
			logs.Compress = value.(bool)
		case "log.server.type":
			logs.Server.Type = value.(string)
		case "log.error.type":
			logs.Error.Type = value.(string)
		case "log.audit.type":
			logs.Audit.Format = value.(string)
		case "log.security.type":
			logs.Security.Type = value.(string)
		case "log.debug.type":
			logs.Debug.Format = value.(string)
		case "log.syslog.enabled":
			logs.Syslog.Enabled = value.(bool)
		case "log.syslog.forward_debug":
			logs.Syslog.ForwardDebug = value.(bool)
		case "log.syslog.address":
			logs.Syslog.Address = value.(string)
		case "log.syslog.transport":
			logs.Syslog.Transport = value.(string)
		case "log.syslog.app_name":
			logs.Syslog.AppName = value.(string)
		case "log.syslog.facility":
			logs.Syslog.Facility = value.(string)
		case "log.syslog.tls_verify_peer":
			logs.Syslog.TLSVerifyPeer = value.(bool)
		case "log.syslog.tls_ca_file":
			logs.Syslog.TLSCAFile = value.(string)
		case "log.syslog.tls_client_cert_file":
			logs.Syslog.TLSClientCertFile = value.(string)
		case "log.syslog.tls_client_key_file":
			logs.Syslog.TLSClientKeyFile = value.(string)
		}
	}
}

func validLogTLSFilename(value string) bool {
	if value == "" {
		return true
	}
	if filepath.Base(value) != value || value == "." || value == ".." || strings.ContainsAny(value, `/\\`) {
		return false
	}
	return true
}

func validSyslogFacility(value string) bool {
	switch strings.ToLower(value) {
	case "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7":
		return true
	}
	number, err := strconv.Atoi(value)
	return err == nil && number >= 0 && number <= 23
}

func logSettingsAPIError(w http.ResponseWriter, err error) {
	var validation *logSettingsValidationError
	if errors.As(err, &validation) {
		jsonAdminErrWithDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Log setting is invalid.", map[string]string{"key": validation.key})
		return
	}
	if errors.Is(err, errInvalidLogSettingsJSON) {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Request body must contain a log settings object.")
		return
	}
	if errors.Is(err, errInvalidLogSettings) {
		jsonAdminErrWithDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Log settings are invalid.", map[string]string{"key": "log"})
		return
	}
	jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save log settings.")
}

func (h *AdminHandler) recordConfigUpdated(r *http.Request, keys []string) {
	var userID *int64
	if admin := h.getAdminFromSession(r); admin != nil {
		userID = &admin.ID
	} else if record, ok := getBearerFromRequest(r); ok && record != nil && strings.EqualFold(record.OwnerType, "admin") {
		userID = &record.OwnerID
	}
	h.recordAudit(r, userID, "config.updated", "log", "changed_keys="+strings.Join(keys, ","))
}

// ValidateLogSettingsAddress allows callers to validate the address after
// merging a partial update with the current syslog enabled state.
func ValidateLogSettingsAddress(settings config.LogsConfig) error {
	if settings.Syslog.Enabled {
		return config.ValidateSyslogAddress(settings.Syslog.Address)
	}
	return nil
}
