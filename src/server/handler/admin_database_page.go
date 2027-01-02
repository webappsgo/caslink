package handler

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/store"
)

type adminDatabasePageData struct {
	adminPageData
	CurrentDriver       string
	Driver              string
	URL                 string
	URLSecretConfigured bool
	Host                string
	Port                string
	Name                string
	DBUser              string
	TLSMode             string
	ShowLibSQL          bool
	ShowRemote          bool
	ShowSSL             bool
	TokenConfigured     bool
	PasswordConfigured  bool
	RestartRequired     bool
	TestResult          string
	FieldErrors         map[string]string
}

func (h *AdminHandler) AdminDatabasePage(w http.ResponseWriter, r *http.Request) {
	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if h.cfg == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	cfg, err := config.LoadServerConfigForReload(h.configDir)
	if err != nil || cfg == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	db := cfg.Database
	driver := strings.ToLower(strings.TrimSpace(db.Driver))
	if driver == "" {
		driver = "sqlite"
	}
	currentDriver := driver
	if h.cfg != nil && h.cfg.Database.Driver != "" {
		currentDriver = h.cfg.Database.Driver
	}
	if requestedDriver := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("driver"))); supportedDatabaseDriver(requestedDriver) {
		driver = requestedDriver
	}
	_, urlSecret, _ := config.GetSecretValue(h.configDir, "db.url")
	urlSecret = urlSecret || config.IsConnectionURLSecret(db.URL)
	password := hasDatabaseSecret(h.configDir, "db.password")
	token := hasDatabaseSecret(h.configDir, "db.token")
	if urlSecret {
		db.URL = ""
	}
	page := h.adminTemplateData(r, admin, i18n.Tr(r, "admin.database_settings.title"), "settings")
	contentData := adminDatabasePageData{
		adminPageData: page,
		CurrentDriver: currentDriver, Driver: driver, URL: db.URL, URLSecretConfigured: urlSecret,
		Host: db.Host, Port: databasePortText(db.Port), Name: db.Name, DBUser: db.Username,
		TLSMode: databaseTLSMode(db), ShowLibSQL: driver == "libsql", ShowRemote: driver != "sqlite",
		ShowSSL: driver != "sqlite" && driver != "libsql", TokenConfigured: token,
		PasswordConfigured: password, RestartRequired: r.URL.Query().Get("restart_required") == "1",
		FieldErrors: map[string]string{},
	}
	fragment, err := h.renderer.RenderContent("template/admin/database.tmpl", contentData)
	if err != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	data := h.adminTemplateData(r, admin, i18n.Tr(r, "admin.database_settings.title"), "settings")
	data.Content = applyAdminBreadcrumb(conformAdminContent(fragment, r, i18n.Tr(r, "admin.database_settings.title"), "", ""), data.Breadcrumb, data.Lang)
	h.renderer.Render(w, "template/admin/generic.tmpl", data)
}

func supportedDatabaseDriver(driver string) bool {
	switch driver {
	case "sqlite", "libsql", "postgres", "mysql", "mariadb", "mssql":
		return true
	default:
		return false
	}
}

func hasDatabaseSecret(configDir, key string) bool {
	_, found, err := config.GetSecretValue(configDir, key)
	return err == nil && found
}

func databasePortText(port int) string {
	if port <= 0 {
		return ""
	}
	return strconv.Itoa(port)
}

func databaseTLSMode(db config.DatabaseConfig) string {
	if db.TLS != nil {
		return db.TLS.Mode
	}
	return db.SSLMode
}

func (h *AdminHandler) AdminDatabaseSave(w http.ResponseWriter, r *http.Request) {
	input, err := h.databaseSettingsFromForm(w, r)
	if err != nil {
		h.renderDatabaseFormError(w, r, input, err, "")
		return
	}
	keys, err := h.saveDatabaseSettings(input)
	if err != nil {
		h.renderDatabaseFormError(w, r, input, err, "")
		return
	}
	h.recordAudit(r, adminActorID(r), "config.updated", "database", strings.Join(keys, ","))
	h.markRestartSettings(keys...)
	http.Redirect(w, r, h.basePath()+"/database?restart_required=1", http.StatusSeeOther)
}

func (h *AdminHandler) AdminDatabaseTest(w http.ResponseWriter, r *http.Request) {
	input, err := h.databaseSettingsFromForm(w, r)
	if err != nil {
		h.renderDatabaseFormError(w, r, input, err, "")
		return
	}
	probe := h.databaseConfigForInput(input)
	if h.cfg == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	if !input.URLSet {
		probe.URL = h.currentDatabaseURL()
	}
	if (input.Password == nil || *input.Password == "") && !input.PasswordClear {
		probe.Password = h.currentDatabaseSecret("db.password")
	}
	if (input.Token == nil || *input.Token == "") && !input.TokenClear {
		probe.Token = h.currentDatabaseSecret("db.token")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := store.ProbeDatabaseConnection(ctx, probe, h.cfg.Paths.Data); err != nil {
		h.renderDatabaseFormError(w, r, input, errors.New("connection failed"), i18n.Tr(r, "admin.database_settings.test_failed"))
		return
	}
	h.renderDatabaseFormError(w, r, input, nil, i18n.Tr(r, "admin.database_settings.test_succeeded"))
}

func (h *AdminHandler) databaseSettingsFromForm(w http.ResponseWriter, r *http.Request) (databaseSettingsInput, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxDatabaseSettingsBody)
	if err := r.ParseForm(); err != nil {
		return databaseSettingsInput{}, errors.New("invalid form")
	}
	if len(r.Form.Encode()) > maxDatabaseSettingsBody {
		return databaseSettingsInput{}, errors.New("form too large")
	}
	configured, configErr := config.LoadServerConfigForReload(h.configDir)
	if configErr != nil || configured == nil {
		return databaseSettingsInput{}, errors.New("database settings are unavailable")
	}
	saved := configured.Database
	port := 0
	var err error
	if _, exists := r.Form["port"]; !exists {
		port = saved.Port
	} else if r.Form.Get("port") != "" {
		port, err = strconv.Atoi(r.Form.Get("port"))
		if err != nil || port < 1 || port > 65535 {
			return databaseSettingsInput{}, &databaseFieldError{field: "port", err: errors.New("must be between 1 and 65535, or empty")}
		}
	}
	input := databaseSettingsInput{
		Driver: strings.TrimSpace(r.Form.Get("driver")), URL: strings.TrimSpace(r.Form.Get("url")),
		Host: databaseFormValue(r, "host", saved.Host), Port: port,
		Name: databaseFormValue(r, "name", saved.Name), User: databaseFormValue(r, "user", saved.Username),
		TLSMode: databaseFormValue(r, "tls_mode", databaseTLSMode(saved)), URLSet: true,
	}
	if input.Driver == "" {
		input.Driver = saved.Driver
	}
	if r.Form.Get("password") != "" {
		value := r.Form.Get("password")
		input.Password = &value
	} else {
		input.Password = new(string)
	}
	if r.Form.Get("token") != "" {
		value := r.Form.Get("token")
		input.Token = &value
	} else {
		input.Token = new(string)
	}
	input.PasswordClear = r.Form.Get("clear_password") == "true"
	input.TokenClear = r.Form.Get("clear_token") == "true"
	if r.Form.Get("clear_url") == "true" {
		input.URL = ""
	} else if input.URL == "" && h.persistedDatabaseURLIsSecret() {
		input.URLSet = false
	}
	validationInput := input
	if !input.URLSet {
		validationInput.URL = h.currentDatabaseURL()
	}
	return input, validateDatabaseSettings(validationInput)
}

func databaseFormValue(r *http.Request, key, fallback string) string {
	if _, exists := r.Form[key]; exists {
		return strings.TrimSpace(r.Form.Get(key))
	}
	return fallback
}

func (h *AdminHandler) persistedDatabaseURLIsSecret() bool {
	if hasDatabaseSecret(h.configDir, "db.url") {
		return true
	}
	cfg, err := config.LoadServerConfigForReload(h.configDir)
	return err == nil && cfg != nil && config.IsConnectionURLSecret(cfg.Database.URL)
}

func (h *AdminHandler) currentDatabaseURL() string {
	if value := h.currentDatabaseSecret("db.url"); value != "" {
		return value
	}
	cfg, err := config.LoadServerConfigForReload(h.configDir)
	if err != nil || cfg == nil || !config.IsConnectionURLSecret(cfg.Database.URL) {
		return ""
	}
	return cfg.Database.URL
}

func (h *AdminHandler) renderDatabaseFormError(w http.ResponseWriter, r *http.Request, input databaseSettingsInput, err error, result string) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
	}
	if h.renderer == nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	page := h.adminTemplateData(r, admin, i18n.Tr(r, "admin.database_settings.title"), "settings")
	fieldErrors := map[string]string{}
	var fieldError *databaseFieldError
	if errors.As(err, &fieldError) {
		fieldErrors[fieldError.field] = i18n.Tr(r, "admin.database_settings.validation_failed")
	}
	db := config.DatabaseConfig{Driver: input.Driver, URL: input.URL, Host: input.Host, Port: input.Port, Name: input.Name, Username: input.User, SSLMode: input.TLSMode}
	if db.Driver == "" {
		db.Driver = "sqlite"
	}
	pageData := adminDatabasePageData{
		adminPageData: page,
		CurrentDriver: databaseActiveDriver(h.cfg), Driver: db.Driver, URL: db.URL,
		Host: db.Host, Port: databasePortText(db.Port), Name: db.Name, DBUser: db.Username, TLSMode: databaseTLSMode(db),
		ShowLibSQL: db.Driver == "libsql", ShowRemote: db.Driver != "sqlite", ShowSSL: db.Driver != "sqlite" && db.Driver != "libsql",
		URLSecretConfigured: hasDatabaseSecret(h.configDir, "db.url"),
		TokenConfigured:     hasDatabaseSecret(h.configDir, "db.token"), PasswordConfigured: hasDatabaseSecret(h.configDir, "db.password"),
		TestResult: result, FieldErrors: fieldErrors,
	}
	if config.IsConnectionURLSecret(pageData.URL) {
		pageData.URL = ""
	}
	if pageData.URLSecretConfigured {
		pageData.URL = ""
	}
	if err != nil && result == "" {
		pageData.Error = i18n.Tr(r, "admin.database_settings.validation_failed")
	}
	fragment, renderErr := h.renderer.RenderContent("template/admin/database.tmpl", pageData)
	if renderErr != nil {
		http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	data := h.adminTemplateData(r, admin, i18n.Tr(r, "admin.database_settings.title"), "settings")
	data.Content = applyAdminBreadcrumb(conformAdminContent(fragment, r, i18n.Tr(r, "admin.database_settings.title"), "", ""), data.Breadcrumb, data.Lang)
	h.renderer.Render(w, "template/admin/generic.tmpl", data)
}

func databaseActiveDriver(cfg *config.ServerConfig) string {
	if cfg == nil || cfg.Database.Driver == "" {
		return "sqlite"
	}
	return cfg.Database.Driver
}
