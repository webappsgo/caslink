package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestAdminCannotDisableLastAllowedTOTPWhenDisallowedPasskeyRemains(t *testing.T) {
	h, auth, st := newAdminTestHandler(t)
	const password = "SuperSecret123!"
	cookie := seedAdminSessionWithPassword(t, h, auth, password)
	admin, err := auth.GetAdminByUsername(t.Context(), "steward")
	if err != nil {
		t.Fatalf("get admin: %v", err)
	}
	h.SetAdminTOTPServices(service.NewTOTPService(st, []byte("0123456789abcdef0123456789abcdef"), 1), nil)
	secret, err := h.totpService.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("generate TOTP secret: %v", err)
	}
	if _, err := h.totpService.EnableTOTPFor("admin", admin.ID, secret); err != nil {
		t.Fatalf("enable admin TOTP: %v", err)
	}
	if _, err := st.UsersDB.Exec(`INSERT INTO passkeys(id,credential_id,user_type,user_id,name,public_key,rp_id,credential_json,state) VALUES(?,?,'admin',?,?,?,?,'{}','active')`, "disallowed-key", "disallowed-credential", admin.ID, "Work key", "AQ==", "localhost"); err != nil {
		t.Fatalf("insert passkey excluded by policy: %v", err)
	}
	// The canonical policy requires TOTP only. The passkey cannot satisfy it,
	// even though it remains registered on the same account.
	h.cfg.Server.Security.MFA.Enabled = true
	h.cfg.Server.Security.MFA.Methods = []string{"totp"}
	h.cfg.Security.MFA.Enabled = false
	h.cfg.Security.MFA.Methods = nil

	body, err := json.Marshal(map[string]string{
		"current_password": password,
		"totp_code":        computeTOTPCode(t, secret, time.Now().Unix()/30),
	})
	if err != nil {
		t.Fatalf("marshal disable request: %v", err)
	}
	request := securityFeatureAdminRouteRequest(http.MethodPost, "/api/v1/server/admin/steward/profile/security/totp/disable", "steward", cookie)
	request.Body = io.NopCloser(strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.AdminTOTPDisable(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "MFA_REQUIRED") {
		t.Fatalf("disabling last allowed TOTP with only a disallowed passkey remaining status/body=%d %s", response.Code, response.Body.String())
	}
	if _, err := h.totpService.GetTOTPSecretFor("admin", admin.ID); err != nil {
		t.Fatal("TOTP was removed despite MFA_REQUIRED")
	}
}
