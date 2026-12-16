package validate

import (
	"strings"
	"testing"
)

func TestValidateEmail(t *testing.T) {
	tests := []struct {
		name    string
		email   string
		wantErr bool
	}{
		// Valid
		{name: "simple", email: "alice@caslink.test", wantErr: false},
		{name: "with dot in local part", email: "alice.bob@caslink.test", wantErr: false},
		{name: "with plus tag", email: "alice+tag@caslink.test", wantErr: false},
		{name: "with subdomain", email: "alice@mail.caslink.test", wantErr: false},
		{name: "with numbers", email: "alice123@example123.com", wantErr: false},
		{name: "uppercase normalized", email: "Alice@Example.COM", wantErr: false},
		{name: "leading/trailing whitespace trimmed", email: "  alice@caslink.test  ", wantErr: false},
		{name: "long TLD", email: "alice@example.technology", wantErr: false},

		// Empty / whitespace-only
		{name: "empty", email: "", wantErr: true},
		{name: "whitespace only", email: "   ", wantErr: true},

		// Malformed
		{name: "missing at sign", email: "alicecaslink.test", wantErr: true},
		{name: "missing domain", email: "alice@", wantErr: true},
		{name: "missing local part", email: "@caslink.test", wantErr: true},
		{name: "missing tld", email: "alice@example", wantErr: true},
		{name: "single char tld", email: "alice@example.c", wantErr: true},
		{name: "double at sign", email: "alice@@caslink.test", wantErr: true},
		{name: "space in address", email: "alice bob@caslink.test", wantErr: true},
		{name: "trailing dot on domain", email: "alice@caslink.test.", wantErr: true},

		// Injection / abuse attempts
		{name: "header injection newline", email: "alice@caslink.test\nBcc: evil@evil.com", wantErr: true},
		{name: "header injection crlf", email: "alice@caslink.test\r\nBcc: evil@evil.com", wantErr: true},
		{name: "script tag", email: "<script>@caslink.test", wantErr: true},
		{name: "sql injection attempt", email: "alice'; DROP TABLE users;--@caslink.test", wantErr: true},

		// Unicode
		{name: "unicode local part rejected", email: "álice@caslink.test", wantErr: true},
		{name: "unicode domain rejected", email: "alice@exämple.com", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateEmail(tc.email)
			if tc.wantErr && err == nil {
				t.Errorf("ValidateEmail(%q) = nil, want error", tc.email)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("ValidateEmail(%q) = %v, want nil", tc.email, err)
			}
		})
	}
}

// TestValidateEmailNormalizesCase confirms an uppercase/whitespace-padded
// address still validates once normalized internally.
func TestValidateEmailNormalizesCase(t *testing.T) {
	if err := ValidateEmail("ALICE@EXAMPLE.COM"); err != nil {
		t.Errorf("expected uppercase email to be valid after normalization, got: %v", err)
	}
}

// TestValidateEmailRejectsHeaderInjectionSubstring guards against a
// regression where a valid-looking prefix before injected header content
// could slip past a naive regex.
func TestValidateEmailRejectsHeaderInjectionSubstring(t *testing.T) {
	err := ValidateEmail("alice@caslink.test\nBcc: evil@evil.com")
	if err == nil {
		t.Fatal("expected header-injection email to be rejected")
	}
	if !strings.Contains(err.Error(), "valid email") {
		t.Errorf("unexpected error message: %v", err)
	}
}
