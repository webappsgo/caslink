package handler

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"html/template"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

// Parsed once at package init instead of per-request.
var setupPageTmpl = template.Must(template.New("setup").Funcs(template.FuncMap{"path": func(parts ...any) string { return tmpl.TemplatePath("", parts...) }}).Parse(`<!DOCTYPE html>
<html lang="{{.Lang}}" dir="{{.Direction}}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{.PageTitle}}</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: #0d1117;
            color: #c9d1d9;
            display: flex;
            align-items: center;
            justify-content: center;
            min-height: 100vh;
        }
        .setup-card {
            background: #161b22;
            border: 1px solid #30363d;
            border-radius: 8px;
            padding: 40px;
            width: 100%%;
            max-width: 500px;
            box-shadow: 0 8px 24px rgba(0,0,0,0.3);
        }
        h1 { color: #58a6ff; margin-bottom: 8px; text-align: center; }
        .subtitle { color: #8b949e; text-align: center; margin-bottom: 30px; font-size: 14px; }
        .step-info {
            background: #0d1117;
            border: 1px solid #30363d;
            border-radius: 6px;
            padding: 16px;
            margin-bottom: 24px;
            color: #8b949e;
            font-size: 14px;
            line-height: 1.6;
        }
        .form-group { margin-bottom: 20px; }
        label { display: block; margin-bottom: 6px; color: #c9d1d9; font-size: 14px; font-weight: 500; }
        input[type="text"], input[type="password"], input[type="email"] {
            width: 100%%;
            padding: 10px;
            background: #0d1117;
            border: 1px solid #30363d;
            border-radius: 6px;
            color: #c9d1d9;
            font-size: 14px;
        }
        input:focus { outline: none; border-color: #58a6ff; }
        button {
            width: 100%%;
            padding: 12px;
            background: #238636;
            color: white;
            border: none;
            border-radius: 6px;
            font-size: 14px;
            cursor: pointer;
            font-weight: 600;
        }
        button:hover { background: #2ea043; }
        .error {
            background: #da3633;
            color: white;
            padding: 10px;
            border-radius: 6px;
            margin-bottom: 20px;
            font-size: 14px;
        }
        .help-text {
            color: #6e7681;
            font-size: 12px;
            margin-top: 4px;
        }
        .version { text-align: center; margin-top: 30px; color: #6e7681; font-size: 12px; }
    </style>
</head>
<body>
    <div class="setup-card">
        <h1>{{.Welcome}}</h1>
        <div class="subtitle">{{.Subtitle}}</div>

        <div class="step-info">
            {{.Intro}}
        </div>

        {{if .Error}}
        <div class="error">{{.Error}}</div>
        {{end}}

        <form method="POST" action="{{path .BasePath "/setup"}}">
            <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
            <div class="form-group">
                <label for="setup_token">{{.TokenLabel}}</label>
                <input type="password" id="setup_token" name="setup_token" autocomplete="off" required>
            </div>
            <div class="form-group">
                <label for="username">{{.UsernameLabel}}</label>
                <input type="text" id="username" name="username" value="{{.Username}}" required autofocus>
                <div class="help-text">{{.UsernameHint}}</div>
            </div>

            <div class="form-group">
                <label for="email">{{.EmailLabel}}</label>
                <input type="email" id="email" name="email" required>
                <div class="help-text">{{.EmailHint}}</div>
            </div>

            <div class="form-group">
                <label for="password">{{.PasswordLabel}}</label>
                <input type="password" id="password" name="password" required>
                <div class="help-text">{{.PasswordHint}}</div>
            </div>

            <div class="form-group">
                <label for="confirm_password">{{.ConfirmPasswordLabel}}</label>
                <input type="password" id="confirm_password" name="confirm_password" required>
            </div>

            <button type="submit">{{.CreateAccount}}</button>
        </form>

        <div class="version">{{.VersionLabel}} {{.Version}}</div>
    </div>
</body>
</html>`))

// SetupHandler handles first-run setup wizard
type SetupHandler struct {
	authService *service.AuthService
	cfg         *config.ServerConfig
	version     string
	configDir   string
	renderer    *tmpl.Renderer
	setupAPI    *SetupAPIHandler
}

type setupPageData struct {
	tmpl.Data
	APISetupPath      string
	AdminPath         string
	PasswordHint      string
	PasswordMin       int
	Password          string
	ConfirmPassword   string
	Username          string
	Email             string
	Error             string
	Step              string
	Stage             string
	APIToken          string
	TOTPSecret        string
	QRPayload         string
	RecoveryKeys      []string
	AcknowledgementID string
	SetupToken        string
	TokenAckRequired  bool
	HTTPSConfigured   bool
	LetsEncrypt       bool
	CertificateEmail  string
	Challenge         string
	Staging           bool
	PublicOrigin      string
}

// SetConfigDir sets the directory containing the one-time setup token hash.
func (h *SetupHandler) SetConfigDir(path string) { h.configDir = path }

// SetSetupAPI installs the ordered API workflow used by JavaScript and no-JS setup.
func (h *SetupHandler) SetSetupAPI(api *SetupAPIHandler) { h.setupAPI = api }

// NewSetupHandler creates a new setup handler
func NewSetupHandler(authService *service.AuthService, cfg *config.ServerConfig, version string) *SetupHandler {
	renderer, _ := tmpl.New()
	return &SetupHandler{
		authService: authService,
		cfg:         cfg,
		version:     version,
		renderer:    renderer,
	}
}

// SetupPage handles GET /setup - shows setup wizard if needed
func (h *SetupHandler) SetupPage(w http.ResponseWriter, r *http.Request) {
	adminPath := h.cfg.Server.AdminPath
	if adminPath == "" {
		adminPath = "administration"
	}
	data := setupPageData{
		Data:             newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.title"), nil),
		APISetupPath:     h.cfg.Server.APIBasePath() + "/server/" + adminPath + "/setup",
		AdminPath:        "/server/" + adminPath,
		PasswordHint:     h.passwordHint(i18n.LangFromContext(r.Context())),
		PasswordMin:      config.EffectivePasswordPolicy(h.cfg.Server.Security.Password, h.cfg.Server.Compliance).MinLength,
		Username:         "steward",
		PublicOrigin:     h.cfg.Server.PublicOrigin,
		HTTPSConfigured:  h.cfg.Server.SSL.Enabled,
		LetsEncrypt:      h.cfg.Server.SSL.LetsEncrypt.Enabled,
		CertificateEmail: h.cfg.Server.SSL.LetsEncrypt.Email,
		Challenge:        h.cfg.Server.SSL.LetsEncrypt.Challenge,
		Staging:          h.cfg.Server.SSL.LetsEncrypt.Staging,
	}
	data.Version = h.version
	if h.setupAPI != nil && (isTextBrowser(r) || r.URL.Query().Get("nojs") == "1") {
		data.Step = strings.TrimSpace(r.URL.Query().Get("step"))
		if data.Step == "" || data.Step == "token" {
			data.Step = h.setupPageStep(r)
		}
		data.PublicOrigin = h.cfg.Server.PublicOrigin
		if state := h.noJSState(r); state != nil {
			data.SetupToken = r.FormValue("setup_token")
		}
		if data.Step == "account" {
			password, err := generateSetupPassword(data.PasswordMin)
			if err != nil {
				http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.request_failed"), http.StatusInternalServerError)
				return
			}
			data.Password, data.ConfirmPassword = password, password
		}
		if h.renderer != nil {
			h.renderer.Render(w, "template/page/server/setup_nojs.tmpl", data)
			return
		}
	}
	if h.renderer != nil {
		h.renderer.Render(w, "template/page/server/setup.tmpl", data)
		return
	}
	h.renderSetupForm(w, r, "", "")
}

func (h *SetupHandler) setupPageStep(r *http.Request) string {
	if h.setupAPI == nil {
		return "verify"
	}
	if !h.setupAPI.setupTokenValid(r.Context(), r.FormValue("setup_token")) {
		return "verify"
	}
	h.setupAPI.mu.Lock()
	state := h.setupAPI.state
	step := "verify"
	if state != nil {
		step = setupStateStep(state)
	}
	h.setupAPI.mu.Unlock()
	return step
}

func (h *SetupHandler) noJSState(r *http.Request) *setupAPIState {
	if h.setupAPI == nil || !h.setupAPI.setupTokenValid(r.Context(), r.FormValue("setup_token")) {
		return nil
	}
	state, err := h.setupAPI.loadSetupState(r.Context())
	if err != nil {
		return nil
	}
	h.setupAPI.mu.Lock()
	defer h.setupAPI.mu.Unlock()
	if h.setupAPI.state == nil {
		h.setupAPI.state = state
	}
	return h.setupAPI.state
}

func (h *SetupHandler) setupAPIRequest(r *http.Request, handler http.HandlerFunc, payload any) (*httptest.ResponseRecorder, json.RawMessage, string) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.request_failed")
	}
	request := r.Clone(r.Context())
	request.Method = http.MethodPost
	request.URL = &url.URL{Path: h.cfg.Server.APIBasePath() + "/server/" + h.adminPath() + "/setup"}
	request.Header = r.Header.Clone()
	request.Header.Set("Content-Type", "application/json")
	if setupToken := r.FormValue("setup_token"); setupToken != "" {
		request.Header.Set("Authorization", "Bearer "+setupToken)
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	recorder := httptest.NewRecorder()
	handler(recorder, request)
	var envelope struct {
		Data    json.RawMessage `json:"data"`
		Error   string          `json:"error"`
		Message string          `json:"message"`
	}
	if json.Unmarshal(recorder.Body.Bytes(), &envelope) != nil {
		if recorder.Code < http.StatusOK || recorder.Code >= http.StatusMultipleChoices {
			return recorder, nil, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.request_failed")
		}
		return recorder, nil, ""
	}
	if recorder.Code < http.StatusOK || recorder.Code >= http.StatusMultipleChoices {
		message := envelope.Message
		if message == "" {
			message = envelope.Error
		}
		if message == "" {
			message = i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.request_failed")
		}
		return recorder, nil, message
	}
	return recorder, envelope.Data, ""
}

func (h *SetupHandler) setupAPIAdminTOTP(r *http.Request, endpoint string, payload map[string]any) (*httptest.ResponseRecorder, json.RawMessage, string) {
	if h.setupAPI == nil || h.setupAPI.adminHandler == nil || h.setupAPI.tokens == nil {
		return nil, nil, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.request_failed")
	}
	state := h.noJSState(r)
	if state == nil || !state.tokenCreated {
		return nil, nil, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.invalid_or_expired_token")
	}
	admin, err := h.setupAPI.auth.GetAdminByID(r.Context(), state.adminID)
	if err != nil {
		return nil, nil, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.request_failed")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.request_failed")
	}
	adminPath := h.adminPath()
	var handler http.HandlerFunc
	switch endpoint {
	case "totp/setup":
		handler = h.setupAPI.adminHandler.AdminTOTPSetup
	case "totp/verify":
		handler = h.setupAPI.adminHandler.AdminTOTPVerify
	case "recovery-keys/ack":
		handler = h.setupAPI.adminHandler.AdminAcknowledgeRecoveryKeys
	default:
		return nil, nil, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.request_failed")
	}
	request := r.Clone(r.Context())
	request.Method = http.MethodPost
	request.URL = &url.URL{Path: h.cfg.Server.APIBasePath() + "/server/" + adminPath + "/" + url.PathEscape(admin.Username) + "/profile/security/" + endpoint}
	request.Header = r.Header.Clone()
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer setup-token")
	request.Body = io.NopCloser(bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	routeCtx := chi.NewRouteContext()
	routeCtx.URLParams.Add("admin_username", admin.Username)
	requestContext := context.WithValue(request.Context(), chi.RouteCtxKey, routeCtx)
	requestContext = context.WithValue(requestContext, BearerContextKey, &service.TokenRecord{OwnerType: "admin", OwnerID: state.adminID})
	requestContext = context.WithValue(requestContext, setupTOTPContextKey{}, true)
	request = request.WithContext(requestContext)
	recorder := httptest.NewRecorder()
	handler(recorder, request)
	var envelope struct {
		Data    json.RawMessage `json:"data"`
		Error   string          `json:"error"`
		Message string          `json:"message"`
	}
	if json.Unmarshal(recorder.Body.Bytes(), &envelope) != nil {
		return recorder, nil, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.request_failed")
	}
	if recorder.Code < http.StatusOK || recorder.Code >= http.StatusMultipleChoices {
		message := envelope.Message
		if message == "" {
			message = envelope.Error
		}
		if message == "" {
			message = i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.request_failed")
		}
		return recorder, nil, message
	}
	return recorder, envelope.Data, ""
}

func (h *SetupHandler) adminPath() string {
	if h.cfg.Server.AdminPath != "" {
		return h.cfg.Server.AdminPath
	}
	return "administration"
}

func (h *SetupHandler) renderNoJSSetup(w http.ResponseWriter, r *http.Request, data setupPageData) {
	if h.renderer == nil {
		h.renderSetupForm(w, r, data.Username, data.Error)
		return
	}
	data.DisableScripts = true
	data.Version = h.version
	data.PublicOrigin = h.cfg.Server.PublicOrigin
	h.renderer.Render(w, "template/page/server/setup_nojs.tmpl", data)
}

func (h *SetupHandler) noJSFormData(r *http.Request, step, stage, errorMessage string) setupPageData {
	data := setupPageData{
		Data:             newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.title"), nil),
		APISetupPath:     h.cfg.Server.APIBasePath() + "/server/" + h.adminPath() + "/setup",
		AdminPath:        "/server/" + h.adminPath(),
		PasswordHint:     h.passwordHint(i18n.LangFromContext(r.Context())),
		PasswordMin:      config.EffectivePasswordPolicy(h.cfg.Server.Security.Password, h.cfg.Server.Compliance).MinLength,
		Step:             step,
		Stage:            stage,
		Error:            errorMessage,
		PublicOrigin:     h.cfg.Server.PublicOrigin,
		HTTPSConfigured:  h.cfg.Server.SSL.Enabled,
		LetsEncrypt:      h.cfg.Server.SSL.LetsEncrypt.Enabled,
		CertificateEmail: h.cfg.Server.SSL.LetsEncrypt.Email,
		Challenge:        h.cfg.Server.SSL.LetsEncrypt.Challenge,
		Staging:          h.cfg.Server.SSL.LetsEncrypt.Staging,
		Password:         r.FormValue("password"),
		ConfirmPassword:  r.FormValue("confirm_password"),
		Email:            r.FormValue("email"),
		Username:         strings.TrimSpace(r.FormValue("username")),
	}
	if step == "account" && data.Password == "" {
		if password, err := generateSetupPassword(data.PasswordMin); err == nil {
			data.Password, data.ConfirmPassword = password, password
		}
	}
	if state := h.noJSState(r); state != nil {
		data.SetupToken = r.FormValue("setup_token")
		if admin, err := h.setupAPI.auth.GetAdminByID(r.Context(), state.adminID); err == nil {
			data.Username = admin.Username
		}
		data.RecoveryKeys = append([]string(nil), state.totpRecoveryKeys...)
		data.AcknowledgementID = state.totpAcknowledgementID
	}
	if data.Username == "" {
		data.Username = "steward"
	}
	return data
}

func generateSetupPassword(minLength int) (string, error) {
	length := minLength
	if length < 32 {
		length = 32
	}
	const uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const lowercase = "abcdefghijklmnopqrstuvwxyz"
	const digits = "0123456789"
	const symbols = "!@#$%^&*()-_=+[]{}:,.?"
	const alphabet = uppercase + lowercase + digits + symbols
	password := make([]byte, 0, length)
	for _, charset := range []string{uppercase, lowercase, digits, symbols} {
		index, err := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		if err != nil {
			return "", err
		}
		password = append(password, charset[index.Int64()])
	}
	for len(password) < length {
		index, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		password = append(password, alphabet[index.Int64()])
	}
	for index := len(password) - 1; index > 0; index-- {
		swap, err := rand.Int(rand.Reader, big.NewInt(int64(index+1)))
		if err != nil {
			return "", err
		}
		password[index], password[swap.Int64()] = password[swap.Int64()], password[index]
	}
	return string(password), nil
}

func (h *SetupHandler) setupNoJSPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		h.renderNoJSSetup(w, r, h.noJSFormData(r, "verify", "", i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.error_invalid_form")))
		return
	}
	step := strings.TrimSpace(r.FormValue("step"))
	stage := strings.TrimSpace(r.FormValue("stage"))
	if pattern := chi.RouteContext(r.Context()).RoutePattern(); pattern != "" {
		action := strings.TrimPrefix(pattern, "/server/"+h.adminPath()+"/setup/")
		if action != pattern {
			switch action {
			case "recovery":
				step = "recovery"
			case "totp/setup":
				step, stage = "security", "start_totp"
			case "totp/verify":
				step, stage = "security", "verify_totp"
			case "totp/recovery-keys/ack":
				step, stage = "security", "confirm_recovery"
			default:
				step = action
			}
		}
	}
	if step == "" {
		step = "verify"
	}
	if step != "verify" && !h.setupAPI.setupTokenValid(r.Context(), r.FormValue("setup_token")) {
		h.renderNoJSSetup(w, r, h.noJSFormData(r, step, r.FormValue("stage"), i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.invalid_or_expired_token")))
		return
	}
	call := func(handler http.HandlerFunc, payload any) (json.RawMessage, bool) {
		recorder, data, message := h.setupAPIRequest(r, handler, payload)
		if message != "" {
			w.WriteHeader(recorder.Code)
			h.renderNoJSSetup(w, r, h.noJSFormData(r, step, stage, message))
			return nil, false
		}
		return data, true
	}
	showStep := func(next string) {
		h.renderNoJSSetup(w, r, h.noJSFormData(r, next, "", ""))
	}
	switch step {
	case "verify":
		_, data, message := h.setupAPIRequest(r, h.setupAPI.Verify, map[string]string{})
		if message != "" {
			h.renderNoJSSetup(w, r, h.noJSFormData(r, "verify", "", message))
			return
		}
		var verification struct {
			RecoveryScope string `json:"recovery_scope"`
		}
		_ = json.Unmarshal(data, &verification)
		if verification.RecoveryScope == "credentials" {
			page := h.noJSFormData(r, "recovery", "", "")
			page.SetupToken = r.FormValue("setup_token")
			w.Header().Set("Cache-Control", "no-store")
			h.renderNoJSSetup(w, r, page)
			return
		}
		if _, pending, markerErr := h.setupAPI.recoveryMarker(r.Context()); markerErr != nil {
			h.renderNoJSSetup(w, r, h.noJSFormData(r, "verify", "", i18n.T(i18n.LangFromContext(r.Context()), "setup.api.status_unavailable")))
			return
		} else if !pending {
			needsSetup, err := h.authService.NeedsSetup(r.Context())
			if err != nil {
				h.renderNoJSSetup(w, r, h.noJSFormData(r, "verify", "", i18n.T(i18n.LangFromContext(r.Context()), "setup.api.status_unavailable")))
				return
			}
			if !needsSetup {
				http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
				return
			}
		}
		showStep("account")
	case "recovery":
		password, confirm := r.FormValue("password"), r.FormValue("confirm_password")
		if _, present := r.Form["confirm_password"]; !present || password == "" || password != confirm {
			w.WriteHeader(http.StatusUnprocessableEntity)
			page := h.noJSFormData(r, "recovery", "", i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.error_password_mismatch"))
			page.SetupToken = r.FormValue("setup_token")
			h.renderNoJSSetup(w, r, page)
			return
		}
		payload := map[string]any{"password": password}
		payload["confirm_password"] = confirm
		data, ok := call(h.setupAPI.Recover, payload)
		if !ok {
			return
		}
		var result struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(data, &result)
		page := h.noJSFormData(r, "recovery_complete", "", "")
		page.APIToken = result.Token
		w.Header().Set("Cache-Control", "no-store")
		h.renderNoJSSetup(w, r, page)
	case "account":
		payload := map[string]string{"username": r.FormValue("username"), "email": r.FormValue("email"), "password": r.FormValue("password"), "confirm_password": r.FormValue("confirm_password")}
		if _, ok := call(h.setupAPI.Account, payload); !ok {
			return
		}
		showStep("token")
	case "token":
		data, ok := call(h.setupAPI.Token, map[string]string{})
		if !ok {
			return
		}
		var token struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(data, &token)
		page := h.noJSFormData(r, "token", "", "")
		page.APIToken = token.Token
		h.renderNoJSSetup(w, r, page)
	case "config":
		if r.FormValue("token_ack") != "1" {
			data, ok := call(h.setupAPI.Token, map[string]string{})
			if !ok {
				return
			}
			var token struct {
				Token string `json:"token"`
			}
			_ = json.Unmarshal(data, &token)
			page := h.noJSFormData(r, "token", "", i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.token_once"))
			page.APIToken = token.Token
			page.TokenAckRequired = true
			h.renderNoJSSetup(w, r, page)
			return
		}
		payload := map[string]string{"app_name": r.FormValue("app_name"), "public_origin": r.FormValue("public_origin"), "mode": r.FormValue("mode")}
		if _, ok := call(h.setupAPI.SaveConfig, payload); !ok {
			return
		}
		showStep("security")
	case "security":
		switch stage {
		case "start_totp":
			_, data, message := h.setupAPIAdminTOTP(r, "totp/setup", map[string]any{})
			if message != "" {
				h.renderNoJSSetup(w, r, h.noJSFormData(r, "security", "", message))
				return
			}
			var result struct {
				Secret    string `json:"secret"`
				QRPayload string `json:"qr_payload"`
			}
			if json.Unmarshal(data, &result) != nil || result.Secret == "" {
				h.renderNoJSSetup(w, r, h.noJSFormData(r, "security", "", i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.request_failed")))
				return
			}
			page := h.noJSFormData(r, "security", "totp", "")
			page.TOTPSecret, page.QRPayload = result.Secret, result.QRPayload
			h.renderNoJSSetup(w, r, page)
		case "verify_totp":
			_, data, message := h.setupAPIAdminTOTP(r, "totp/verify", map[string]any{"code": r.FormValue("code")})
			if message != "" {
				h.renderNoJSSetup(w, r, h.noJSFormData(r, "security", "totp", message))
				return
			}
			var result struct {
				RecoveryKeys      []string `json:"recovery_keys"`
				AcknowledgementID string   `json:"acknowledgement_id"`
			}
			if json.Unmarshal(data, &result) != nil || len(result.RecoveryKeys) == 0 || result.AcknowledgementID == "" {
				h.renderNoJSSetup(w, r, h.noJSFormData(r, "security", "totp", i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.request_failed")))
				return
			}
			if state := h.noJSState(r); state != nil {
				h.setupAPI.mu.Lock()
				state.totpRecoveryKeys = append([]string(nil), result.RecoveryKeys...)
				state.totpAcknowledgementID = result.AcknowledgementID
				h.setupAPI.mu.Unlock()
			}
			page := h.noJSFormData(r, "security", "recovery", "")
			page.RecoveryKeys = result.RecoveryKeys
			page.AcknowledgementID = result.AcknowledgementID
			h.renderNoJSSetup(w, r, page)
		case "confirm_recovery":
			if r.FormValue("recovery_keys_saved") != "true" {
				h.renderNoJSSetup(w, r, h.noJSFormData(r, "security", "recovery", i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.recovery_keys_acknowledged")))
				return
			}
			acknowledgementID := strings.TrimSpace(r.FormValue("acknowledgement_id"))
			if acknowledgementID == "" {
				h.renderNoJSSetup(w, r, h.noJSFormData(r, "security", "recovery", i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.recovery_keys_acknowledged")))
				return
			}
			if strings.TrimSpace(r.FormValue("backup_password")) != "" && (r.Form["confirm_password"] == nil || r.FormValue("backup_password") != r.FormValue("confirm_password")) {
				w.WriteHeader(http.StatusUnprocessableEntity)
				h.renderNoJSSetup(w, r, h.noJSFormData(r, "security", "recovery", i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.error_password_mismatch")))
				return
			}
			if _, _, message := h.setupAPIAdminTOTP(r, "recovery-keys/ack", map[string]any{"acknowledged": true, "acknowledgement_id": acknowledgementID}); message != "" {
				h.renderNoJSSetup(w, r, h.noJSFormData(r, "security", "recovery", message))
				return
			}
			if _, ok := call(h.setupAPI.Security, map[string]any{"backup_password": r.FormValue("backup_password"), "confirm_password": r.FormValue("confirm_password"), "two_factor": true}); !ok {
				return
			}
			showStep("services")
		default:
			if strings.TrimSpace(r.FormValue("backup_password")) != "" && (r.Form["confirm_password"] == nil || r.FormValue("backup_password") != r.FormValue("confirm_password")) {
				w.WriteHeader(http.StatusUnprocessableEntity)
				h.renderNoJSSetup(w, r, h.noJSFormData(r, "security", "", i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.error_password_mismatch")))
				return
			}
			enable2FA := r.FormValue("two_factor") == "true"
			if enable2FA {
				h.renderNoJSSetup(w, r, h.noJSFormData(r, "security", "start_totp", ""))
				return
			}
			if _, ok := call(h.setupAPI.Security, map[string]any{"backup_password": r.FormValue("backup_password"), "confirm_password": r.FormValue("confirm_password"), "two_factor": false}); !ok {
				return
			}
			showStep("services")
		}
	case "services":
		payload := map[string]any{
			"https_enabled":         r.FormValue("https_enabled") == "true",
			"letsencrypt_enabled":   r.FormValue("letsencrypt_enabled") == "true",
			"letsencrypt_email":     r.FormValue("letsencrypt_email"),
			"letsencrypt_challenge": r.FormValue("letsencrypt_challenge"),
			"letsencrypt_staging":   r.FormValue("letsencrypt_staging") == "true" || r.FormValue("letsencrypt_staging") == "on",
		}
		if _, ok := call(h.setupAPI.Services, payload); !ok {
			return
		}
		showStep("complete")
	case "complete":
		_, data, message := h.setupAPIRequest(r, h.setupAPI.Complete, map[string]string{})
		if message != "" {
			h.renderNoJSSetup(w, r, h.noJSFormData(r, "complete", "", message))
			return
		}
		var result struct {
			LoginPath string `json:"login_path"`
		}
		if json.Unmarshal(data, &result) != nil || result.LoginPath == "" {
			h.renderNoJSSetup(w, r, h.noJSFormData(r, "complete", "", i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.request_failed")))
			return
		}
		http.Redirect(w, r, result.LoginPath, http.StatusSeeOther)
	default:
		h.renderNoJSSetup(w, r, h.noJSFormData(r, "verify", "", i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.error_invalid_step")))
	}
}

// Setup handles POST /setup and routes no-JS submissions through the same ordered API steps.
func (h *SetupHandler) Setup(w http.ResponseWriter, r *http.Request) {
	if h.setupAPI != nil {
		h.setupNoJSPost(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		h.renderSetupForm(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.error_invalid_form"))
		return
	}
	if h.configDir == "" || !config.ValidateSetupToken(h.configDir, r.FormValue("setup_token")) {
		h.renderSetupForm(w, r, "", i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.invalid_or_expired_token"))
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")
	confirmPassword := r.FormValue("confirm_password")
	email := r.FormValue("email")
	email = strings.TrimSpace(email)

	// Required fields
	if username == "" || password == "" || email == "" {
		h.renderSetupForm(w, r, username, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.error_required_fields"))
		return
	}

	if len(username) < 3 {
		h.renderSetupForm(w, r, username, i18n.Tf(i18n.LangFromContext(r.Context()), "admin.setup.error_username_min_length", "min", "3"))
		return
	}

	// Validate password against policy from config
	if errMsg := h.validatePassword(password, i18n.LangFromContext(r.Context())); errMsg != "" {
		h.renderSetupForm(w, r, username, errMsg)
		return
	}

	if password != confirmPassword {
		w.WriteHeader(http.StatusUnprocessableEntity)
		h.renderSetupForm(w, r, username, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.error_password_mismatch"))
		return
	}

	persistContactEmail := func(value string) error {
		return config.SetConfigValues(h.configDir, map[string]any{"contact.admin.email": value})
	}
	previousContactEmail, contactEmailSeeded, seedErr := seedFirstAdminContactEmail(h.cfg, email, persistContactEmail)
	if seedErr != nil {
		h.renderSetupForm(w, r, username, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.error_finalization_failed"))
		return
	}

	// Create primary admin
	err := h.authService.CreatePrimaryAdmin(r.Context(), username, password, email)
	if err != nil {
		if contactEmailSeeded {
			if restoreErr := restoreFirstAdminContactEmail(h.cfg, previousContactEmail, persistContactEmail); restoreErr != nil {
				h.renderSetupForm(w, r, username, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.error_finalization_failed"))
				return
			}
		}
		h.renderSetupForm(w, r, username, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.error_admin_create_failed"))
		return
	}
	if _, err := config.EnsureSetupToken(h.configDir, false); err != nil {
		h.renderSetupForm(w, r, username, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.error_finalization_failed"))
		return
	}

	http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
}

// validatePassword checks the submitted password against the configured
// password policy (AI.md PART 17 — Password Policy Sane Defaults).
// Returns an empty string on success, or a human-readable error message.
func (h *SetupHandler) validatePassword(pw string, languages ...string) string {
	lang := "en"
	if len(languages) > 0 && strings.TrimSpace(languages[0]) != "" {
		lang = languages[0]
	}
	policy := config.EffectivePasswordPolicy(h.cfg.Server.Security.Password, h.cfg.Server.Compliance)
	minLen := policy.MinLength
	if minLen <= 0 {
		minLen = 8
	}

	if len(pw) < minLen {
		return i18n.Tf(lang, "admin.setup.error_password_min_length", "min", itoa(minLen))
	}

	if policy.RequireUppercase {
		ok := false
		for _, r := range pw {
			if unicode.IsUpper(r) {
				ok = true
				break
			}
		}
		if !ok {
			return i18n.T(lang, "admin.setup.error_password_uppercase")
		}
	}

	if policy.RequireLowercase {
		ok := false
		for _, r := range pw {
			if unicode.IsLower(r) {
				ok = true
				break
			}
		}
		if !ok {
			return i18n.T(lang, "admin.setup.error_password_lowercase")
		}
	}

	if policy.RequireNumber {
		ok := false
		for _, r := range pw {
			if unicode.IsDigit(r) {
				ok = true
				break
			}
		}
		if !ok {
			return i18n.T(lang, "admin.setup.error_password_number")
		}
	}

	if policy.RequireSpecial {
		ok := false
		for _, r := range pw {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				ok = true
				break
			}
		}
		if !ok {
			return i18n.T(lang, "admin.setup.error_password_special")
		}
	}

	return ""
}

// itoa converts a non-negative integer to a decimal string without importing strconv.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	buf := make([]byte, 0, 10)
	for n > 0 {
		buf = append([]byte{byte('0' + n%10)}, buf...)
		n /= 10
	}
	return string(buf)
}

// csrfTokenFromRequest reads the CSRF cookie value so the form can include it
// as a hidden field (double-submit cookie pattern per AI.md PART 11).
// Returns "" if no cookie is present (GET handler calls ensureCSRFCookie first,
// so the cookie should always exist by the time this is called).
func csrfTokenFromRequest(r *http.Request) string {
	if c, err := r.Cookie("csrf_token"); err == nil {
		return c.Value
	}
	return ""
}

// renderSetupForm renders the setup wizard form
func (h *SetupHandler) renderSetupForm(w http.ResponseWriter, r *http.Request, prefillUsername, errorMsg string) {
	if h.renderer != nil {
		adminPath := h.cfg.Server.AdminPath
		if adminPath == "" {
			adminPath = "administration"
		}
		data := setupPageData{
			Data:         newPageData(h.cfg, r, i18n.T(i18n.LangFromContext(r.Context()), "admin.setup.title"), nil),
			APISetupPath: h.cfg.Server.APIBasePath() + "/server/" + adminPath + "/setup",
			AdminPath:    "/server/" + adminPath,
			PasswordHint: h.passwordHint(i18n.LangFromContext(r.Context())),
			PasswordMin:  config.EffectivePasswordPolicy(h.cfg.Server.Security.Password, h.cfg.Server.Compliance).MinLength,
			Username:     prefillUsername,
			PublicOrigin: h.cfg.Server.PublicOrigin,
			Error:        errorMsg,
		}
		data.Version = h.version
		h.renderer.Render(w, "template/page/server/setup.tmpl", data)
		return
	}
	csrfToken := csrfTokenFromRequest(r)

	t, err := setupPageTmpl.Clone()
	if err != nil {
		http.Error(w, i18n.T(i18n.LangFromContext(r.Context()), "errors.server_error"), http.StatusInternalServerError)
		return
	}
	baseURL := config.RequestBaseURL(r, h.cfg.Server.BaseURL)
	t.Funcs(template.FuncMap{"path": func(parts ...any) string { return tmpl.TemplatePath(baseURL, parts...) }})
	lang := i18n.LangFromContext(r.Context())
	data := map[string]interface{}{
		"Username":             prefillUsername,
		"Error":                errorMsg,
		"Version":              h.version,
		"CSRFToken":            csrfToken,
		"PasswordHint":         h.passwordHint(lang),
		"BaseURL":              baseURL,
		"BasePath":             "/server/" + h.cfg.Server.AdminPath,
		"Lang":                 lang,
		"Direction":            setupLanguageDirection(lang),
		"PageTitle":            i18n.Tf(lang, "admin.setup.legacy_page_title", "app_name", h.setupAppName()),
		"Welcome":              i18n.Tf(lang, "admin.setup.legacy_welcome", "app_name", h.setupAppName()),
		"Subtitle":             i18n.T(lang, "admin.setup.legacy_subtitle"),
		"Intro":                i18n.Tf(lang, "admin.setup.legacy_intro", "app_name", h.setupAppName()),
		"TokenLabel":           i18n.T(lang, "admin.setup.legacy_token_label"),
		"UsernameLabel":        i18n.T(lang, "auth.username"),
		"UsernameHint":         i18n.T(lang, "admin.setup.legacy_username_hint"),
		"EmailLabel":           i18n.T(lang, "auth.email"),
		"EmailHint":            i18n.T(lang, "admin.setup.legacy_email_hint"),
		"PasswordLabel":        i18n.T(lang, "auth.password"),
		"ConfirmPasswordLabel": i18n.T(lang, "admin.setup.legacy_confirm_password"),
		"CreateAccount":        i18n.T(lang, "admin.setup.legacy_create_account"),
		"VersionLabel":         i18n.T(lang, "admin.setup.legacy_version"),
	}
	if h.cfg.Server.AdminPath == "" {
		data["BasePath"] = "/server/administration"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var output bytes.Buffer
	if err := t.Execute(&output, data); err != nil {
		http.Error(w, i18n.T(lang, "errors.server_error"), http.StatusInternalServerError)
		return
	}
	_, _ = output.WriteTo(w)
}

// passwordHint builds a human-readable description of the active password
// policy to show below the password field.
func (h *SetupHandler) passwordHint(languages ...string) string {
	lang := "en"
	if len(languages) > 0 && strings.TrimSpace(languages[0]) != "" {
		lang = languages[0]
	}
	p := config.EffectivePasswordPolicy(h.cfg.Server.Security.Password, h.cfg.Server.Compliance)
	minLen := p.MinLength
	if minLen <= 0 {
		minLen = 8
	}

	parts := []string{i18n.Tf(lang, "admin.setup.password_hint_min_length", "min", itoa(minLen))}
	if p.RequireUppercase {
		parts = append(parts, i18n.T(lang, "admin.setup.password_hint_uppercase"))
	}
	if p.RequireLowercase {
		parts = append(parts, i18n.T(lang, "admin.setup.password_hint_lowercase"))
	}
	if p.RequireNumber {
		parts = append(parts, i18n.T(lang, "admin.setup.password_hint_number"))
	}
	if p.RequireSpecial {
		parts = append(parts, i18n.T(lang, "admin.setup.password_hint_special"))
	}
	return strings.Join(parts, "; ")
}

func (h *SetupHandler) setupAppName() string {
	if name := strings.TrimSpace(h.cfg.Server.Branding.Title); name != "" {
		return name
	}
	return "Caslink"
}

func setupLanguageDirection(lang string) string {
	for _, language := range i18n.Languages() {
		if language.Code == lang {
			return language.Direction
		}
	}
	return "ltr"
}
