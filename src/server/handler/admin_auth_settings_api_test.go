package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/server/service"
)

func TestAdminAuthSettingsAPIPatchesSharedPolicy(t *testing.T) {
	h, _, store := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/auth", strings.NewReader(`{"security":{"password":{"min_length":12},"mfa":{"methods":["totp","passkey"]}},"session":{"admin":{"idle_timeout":3600},"extend_on_activity":false}}`))
	response := httptest.NewRecorder()
	h.AdminAuthSettingsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d; body: %s", response.Code, response.Body.String())
	}
	if h.cfg.Server.Security.Password.MinLength != 12 || h.cfg.Server.Security.MFA.Enabled || h.cfg.Server.Session.Admin.IdleTimeout != 3600 || h.cfg.Server.Session.ExtendOnActivity {
		t.Fatalf("auth policy not applied: password=%+v MFA=%+v session=%+v", h.cfg.Server.Security.Password, h.cfg.Server.Security.MFA, h.cfg.Server.Session)
	}
	if value, ok, err := store.GetConfigValue("security.password.min_length"); err != nil || !ok || value != "12" {
		t.Fatalf("persisted minimum length = %q, %t, %v", value, ok, err)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/security/auth", nil)
	response = httptest.NewRecorder()
	h.AdminAuthSettingsAPI(response, request)
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Settings map[string]any `json:"settings"`
		} `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &envelope) != nil || !envelope.OK {
		t.Fatalf("GET status/body = %d %s", response.Code, response.Body.String())
	}
	if _, ok := envelope.Data.Settings["security"]; !ok {
		t.Fatal("GET response is missing nested security settings")
	}
	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/auth", strings.NewReader(`{"security":{"mfa":{"enabled":true}}}`))
	response = httptest.NewRecorder()
	h.AdminAuthSettingsAPI(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "OWN_2FA_REQUIRED") {
		t.Fatalf("MFA requirement without an enrolled factor status/body = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminAuthSettingsAPIRequiresAllowedOwnFactorWhenEnablingMFA(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	h.SetAdminTOTPServices(service.NewTOTPService(h.store, make([]byte, appcrypto.KeySize), 1), nil)
	cookie := seedAdminSession(t, h, auth)
	admin, err := auth.GetAdminByUsername(t.Context(), "steward")
	if err != nil {
		t.Fatalf("GetAdminByUsername: %v", err)
	}
	if _, err := h.totpService.EnableTOTPFor("admin", admin.ID, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatalf("EnableTOTPFor: %v", err)
	}

	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/auth", strings.NewReader(`{"security":{"mfa":{"enabled":true,"methods":["passkey"]}}}`))
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminAuthSettingsAPI(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "OWN_2FA_REQUIRED") {
		t.Fatalf("enabling MFA with only a disallowed TOTP factor status/body = %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/auth", strings.NewReader(`{"security":{"mfa":{"enabled":true,"methods":["totp"]}}}`))
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	h.AdminAuthSettingsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("enabling MFA with an allowed TOTP factor status/body = %d %s", response.Code, response.Body.String())
	}
}

func TestAdminAuthSettingsAPIOperatorTokenCanManageMFAWithoutAccountFactor(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/auth", strings.NewReader(`{"security":{"mfa":{"enabled":true}}}`))
	request = withBearer(request, &service.TokenRecord{OwnerType: "admin", Name: "server.operator_token", Operator: true})
	response := httptest.NewRecorder()
	h.AdminAuthSettingsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("operator token enabling MFA without an account factor status/body=%d %s", response.Code, response.Body.String())
	}
	if !h.cfg.Server.Security.MFA.Enabled {
		t.Fatal("operator token did not enable MFA")
	}

	request = httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/auth", strings.NewReader(`{"security":{"mfa":{"methods":["passkey"]}}}`))
	request = withBearer(request, &service.TokenRecord{OwnerType: "admin", Name: "server.operator_token", Operator: true})
	response = httptest.NewRecorder()
	h.AdminAuthSettingsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("operator token changing methods without an account factor status/body=%d %s", response.Code, response.Body.String())
	}
	if len(h.cfg.Server.Security.MFA.Methods) != 1 || h.cfg.Server.Security.MFA.Methods[0] != "passkey" {
		t.Fatalf("operator token did not apply method update: %v", h.cfg.Server.Security.MFA.Methods)
	}
}

func TestAdminAuthSettingsAPIAllowsPasskeyOnlySelfFactor(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	admin, err := auth.GetAdminByUsername(t.Context(), "steward")
	if err != nil {
		t.Fatalf("GetAdminByUsername: %v", err)
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO passkeys (id, credential_id, user_type, user_id, name, public_key, rp_id, credential_json, state) VALUES (?, ?, 'admin', ?, ?, ?, ?, ?, 'active')`, "steward-key", "steward-credential", admin.ID, "Work key", "public-key", "localhost", `{}`); err != nil {
		t.Fatalf("insert active admin passkey: %v", err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/auth", strings.NewReader(`{"security":{"mfa":{"enabled":true,"methods":["passkey"]}}}`))
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminAuthSettingsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("enable passkey-only MFA with own passkey status/body=%d %s", response.Code, response.Body.String())
	}
	if !h.cfg.Security.MFA.Enabled || len(h.cfg.Security.MFA.Methods) != 1 || h.cfg.Security.MFA.Methods[0] != "passkey" {
		t.Fatalf("effective MFA policy = %+v, want enabled passkey-only policy", h.cfg.Security.MFA)
	}
}

func TestAdminAuthSettingsAPIMethodChangePreservesOwnAllowedFactor(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	h.SetAdminTOTPServices(service.NewTOTPService(st, make([]byte, appcrypto.KeySize), 1), nil)
	cookie := seedAdminSession(t, h, auth)
	admin, err := auth.GetAdminByUsername(t.Context(), "steward")
	if err != nil {
		t.Fatalf("GetAdminByUsername: %v", err)
	}
	if _, err := h.totpService.EnableTOTPFor("admin", admin.ID, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatalf("EnableTOTPFor: %v", err)
	}
	h.cfg.Server.Security.MFA.Enabled = true
	h.cfg.Server.Security.MFA.Methods = []string{"totp", "passkey"}
	h.cfg.Security = h.cfg.Server.Security

	allowed := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/auth", strings.NewReader(`{"security":{"mfa":{"methods":["totp"]}}}`))
	allowed.AddCookie(cookie)
	allowedResponse := httptest.NewRecorder()
	h.AdminAuthSettingsAPI(allowedResponse, allowed)
	if allowedResponse.Code != http.StatusOK {
		t.Fatalf("restricting methods to the enrolled TOTP factor status/body=%d %s", allowedResponse.Code, allowedResponse.Body.String())
	}

	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/auth", strings.NewReader(`{"security":{"mfa":{"methods":["passkey"]}}}`))
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminAuthSettingsAPI(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "OWN_2FA_REQUIRED") {
		t.Fatalf("excluding the only own factor under an active MFA requirement status/body=%d %s", response.Code, response.Body.String())
	}
	if !h.cfg.Server.Security.MFA.Enabled || len(h.cfg.Server.Security.MFA.Methods) != 1 || h.cfg.Server.Security.MFA.Methods[0] != "totp" {
		t.Fatalf("rejected method change mutated active MFA policy: %+v", h.cfg.Server.Security.MFA)
	}
}

func TestAdminAuthSettingsAPICanDisableMFAWithoutEnrolledFactor(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	h.cfg.Server.Security.MFA.Enabled = true
	h.cfg.Server.Security.MFA.Methods = []string{"totp"}
	h.cfg.Security = h.cfg.Server.Security

	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/auth", strings.NewReader(`{"security":{"mfa":{"enabled":false}}}`))
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminAuthSettingsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("disabling MFA without an enrolled factor status/body=%d %s", response.Code, response.Body.String())
	}
	if h.cfg.Server.Security.MFA.Enabled || h.cfg.Security.MFA.Enabled {
		t.Fatal("disabling MFA did not apply to both runtime security configuration views")
	}
}

func TestAdminAuthSettingsAPIRejectsUnknownAndInvalidValues(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	for _, test := range []struct {
		name string
		body string
		want int
	}{
		{name: "unknown key", body: `{"security":{"password":{"bcrypt":true}}}`, want: http.StatusBadRequest},
		{name: "short password", body: `{"security":{"password":{"min_length":7}}}`, want: http.StatusUnprocessableEntity},
		{name: "unsupported factor", body: `{"security":{"mfa":{"methods":["sms"]}}}`, want: http.StatusUnprocessableEntity},
		{name: "null boolean", body: `{"security":{"mfa":{"enabled":null}}}`, want: http.StatusUnprocessableEntity},
		{name: "string boolean", body: `{"security":{"mfa":{"enabled":"true"}}}`, want: http.StatusUnprocessableEntity},
		{name: "fractional integer", body: `{"security":{"password":{"min_length":12.5}}}`, want: http.StatusUnprocessableEntity},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/security/auth", strings.NewReader(test.body))
			response := httptest.NewRecorder()
			h.AdminAuthSettingsAPI(response, request)
			if response.Code != test.want {
				t.Fatalf("PATCH status = %d; want %d; body: %s", response.Code, test.want, response.Body.String())
			}
		})
	}
}

func TestParseAdminAuthValueRejectsWrongJSONTypes(t *testing.T) {
	for _, test := range []struct {
		name, key, kind, raw string
	}{
		{name: "null boolean", key: "security.mfa.enabled", kind: "bool", raw: `null`},
		{name: "string boolean", key: "security.mfa.enabled", kind: "bool", raw: `"true"`},
		{name: "null integer", key: "security.password.min_length", kind: "int", raw: `null`},
		{name: "string integer", key: "security.password.min_length", kind: "int", raw: `"12"`},
		{name: "boolean integer", key: "security.password.min_length", kind: "int", raw: `true`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseAdminAuthValue(test.key, json.RawMessage(test.raw), test.kind); err == nil {
				t.Fatalf("parseAdminAuthValue(%q) accepted invalid JSON type %s", test.key, test.raw)
			}
		})
	}
}
