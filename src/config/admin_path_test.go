package config

import (
	"strings"
	"testing"
)

func TestValidateAdminPathContract(t *testing.T) {
	for _, path := range []string{"ad", "caslink-admin", "admin7"} {
		if err := ValidateAdminPath(path); err != nil {
			t.Errorf("ValidateAdminPath(%q) error = %v", path, err)
		}
	}
	for _, path := range []string{"a", strings.Repeat("a", 33), "-admin", "admin-", "Admin", "admin_path", "api", "preferences", "healthz"} {
		if err := ValidateAdminPath(path); err == nil {
			t.Errorf("ValidateAdminPath(%q) accepted an invalid or reserved route", path)
		}
	}
}
