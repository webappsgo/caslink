package handler

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestParseOperatorTokenReauthentication(t *testing.T) {
	tests := []struct {
		name        string
		form        string
		totpEnabled bool
		wantMethod  string
		wantErr     bool
	}{
		{name: "password and TOTP", form: "current_password=p&totp_code=123456", totpEnabled: true, wantMethod: "password"},
		{name: "operator token and TOTP", form: "server_token=t&totp_code=123456", totpEnabled: true, wantMethod: "server_token"},
		{name: "passkey replaces second factor", form: "reauth_challenge_id=c&reauth_assertion=%7B%7D", totpEnabled: true, wantMethod: "passkey"},
		{name: "password without required TOTP", form: "current_password=p", totpEnabled: true, wantErr: true},
		{name: "both password and token", form: "current_password=p&server_token=t", wantErr: true},
		{name: "incomplete passkey pair", form: "reauth_challenge_id=c", wantErr: true},
		{name: "mixed passkey and password", form: "reauth_challenge_id=c&reauth_assertion=%7B%7D&current_password=p", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest("POST", "/", strings.NewReader(test.form))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if err := request.ParseForm(); err != nil {
				t.Fatal(err)
			}
			input, err := parseOperatorTokenReauthentication(request, test.totpEnabled)
			if (err != nil) != test.wantErr {
				t.Fatalf("parseOperatorTokenReauthentication error = %v, wantErr %t", err, test.wantErr)
			}
			if err != nil {
				return
			}
			method := "password"
			if input.ServerToken != "" {
				method = "server_token"
			}
			if input.ChallengeID != "" {
				method = "passkey"
			}
			if method != test.wantMethod {
				t.Fatalf("parsed method = %q, want %q", method, test.wantMethod)
			}
		})
	}
}

func TestValidRootSecretRotationName(t *testing.T) {
	for _, name := range []string{"installation_secret", "encryption_key"} {
		if !validRootSecretRotationName(name) {
			t.Errorf("validRootSecretRotationName(%q) = false", name)
		}
	}
	for _, name := range []string{"", "server.operator_token", "cookie_signing_key", "ENCRYPTION_KEY", "../encryption_key"} {
		if validRootSecretRotationName(name) {
			t.Errorf("validRootSecretRotationName(%q) = true", name)
		}
	}
}

func TestAdminPageMetadataIncludesEncryptionKeyPage(t *testing.T) {
	pages := AdminPageMetadata(&config.ServerConfig{}, "admin")
	for _, page := range pages {
		if page.Path == "/server/admin/security/encryption" {
			if page.Title != "admin.security_encryption.title" || page.Section != "security" {
				t.Fatalf("encryption page metadata = %#v", page)
			}
			return
		}
	}
	t.Fatal("encryption key admin page metadata missing")
}
