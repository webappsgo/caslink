package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	emailtmpl "github.com/webappsgo/caslink/src/server/template"
)

func TestEmailTemplateServiceFallbackSaveAndReset(t *testing.T) {
	svc := NewEmailTemplateService(t.TempDir())
	defaultValue, custom, err := svc.Get("password_reset")
	if err != nil || custom || defaultValue == "" {
		t.Fatalf("default Get = %v, %v, %v", defaultValue, custom, err)
	}
	customValue := "Subject: Reset {app_name}\n---\nHello {recipient_email}"
	if err := svc.Save("password_reset", customValue); err != nil {
		t.Fatal(err)
	}
	got, custom, err := svc.Get("password_reset")
	if err != nil || !custom || got != customValue {
		t.Fatalf("custom Get = %v, %v, %v", got, custom, err)
	}
	if err := svc.Reset("password_reset"); err != nil {
		t.Fatal(err)
	}
	got, custom, err = svc.Get("password_reset")
	if err != nil || custom || got != defaultValue {
		t.Fatalf("reset Get = %v, %v, %v", got, custom, err)
	}
	if _, err := os.Stat(filepath.Join(svc.dir, "password_reset.txt")); !os.IsNotExist(err) {
		t.Fatalf("override remains: %v", err)
	}
}

func TestValidateEmailTemplate(t *testing.T) {
	cases := []struct{ name, value, want string }{
		{"password_reset", "Subject: Reset\n---\n{recipient_email} {nope}", "unknown variable"},
		{"password_reset", "Subject: Reset\n---\nBody", "account emails"},
		{"password_reset", "Subject:\n---\n{recipient_email}", "subject cannot be empty"},
		{"password_reset", "Subject: Reset\n---\n", "body cannot be empty"},
		{"password_reset", "Subject: Reset\n---\n{recipient_email}", ""},
	}
	for _, tc := range cases {
		t.Run(tc.want, func(t *testing.T) {
			err := ValidateEmailTemplate(tc.name, tc.value)
			if tc.want == "" && err != nil {
				t.Fatal(err)
			}
			if tc.want != "" && (err == nil || !contains(err.Error(), tc.want)) {
				t.Fatalf("error=%v want %q", err, tc.want)
			}
		})
	}
}

func TestBreachNotificationDoesNotRequireRequestDisclaimer(t *testing.T) {
	template := "Subject: Security notice\n---\nThis notice was sent to {recipient_email} about a detected incident."
	if warnings := ValidateEmailTemplateWarnings("breach_notification", template); len(warnings) != 0 {
		t.Fatalf("breach notification warnings = %v, want none", warnings)
	}
	if warnings := ValidateEmailTemplateWarnings("password_reset", template); len(warnings) == 0 {
		t.Fatal("password reset without unsolicited-request disclaimer produced no warning")
	}
}

func TestWelcomeTemplatesUseSeparateCanonicalResources(t *testing.T) {
	service := NewEmailTemplateService(t.TempDir())
	names := strings.Join(service.Names(), ",")
	if !strings.Contains(names, "user_welcome") || !strings.Contains(names, "admin_welcome") || strings.Contains(names, "welcome_user") || strings.Contains(names, "welcome_admin") {
		t.Fatalf("template list must expose separate canonical welcome resources: %s", names)
	}
	userSubject, userBody, err := service.Render("user_welcome", map[string]string{
		"app_name": "Caslink", "app_url": "https://example.test", "fqdn": "example.test",
		"recipient_email": "user@example.test", "recipient_username": "user",
		"login_url": "https://example.test/server/auth/login", "profile_url": "https://example.test/users/profile",
	})
	if err != nil || !strings.Contains(userSubject, "Welcome to") || !strings.Contains(userBody, "WELCOME TO") {
		t.Fatalf("user welcome render = %q, %q, %v", userSubject, userBody, err)
	}
	adminSubject, adminBody, err := service.Render("admin_welcome", map[string]string{
		"app_name": "Caslink", "app_url": "https://example.test", "fqdn": "example.test",
		"recipient_email": "admin@example.test", "admin_url": "https://example.test/server/admin",
		"admin_username": "operator", "project_name": "caslink",
	})
	if err != nil || !strings.Contains(adminSubject, "Admin Setup Complete") || !strings.Contains(adminBody, "ADMIN SETUP COMPLETE") {
		t.Fatalf("admin welcome render = %q, %q, %v", adminSubject, adminBody, err)
	}
	for _, legacyName := range []string{"welcome", "welcome_user", "welcome_admin"} {
		if _, _, err := service.Get(legacyName); err == nil {
			t.Fatalf("legacy template name %q was accepted", legacyName)
		}
	}
}

func TestEmbeddedEmailTemplatesMatchAIInventoryAndVariables(t *testing.T) {
	service := NewEmailTemplateService(t.TempDir())
	required := []string{
		"user_welcome", "admin_welcome", "password_reset", "email_verify", "login_alert",
		"security_alert", "mfa_reminder", "2fa_enabled", "2fa_disabled", "recovery_key_used",
		"recovery_keys_low", "password_changed", "token_regenerated", "backup_complete",
		"backup_failed", "ssl_expiring", "ssl_renewed", "ssl_renewal_failed", "scheduler_error",
		"disk_low", "database_error", "database_recovered", "startup", "shutdown", "update_available", "update_installed",
		"update_failed", "update_staged", "breach_notification", "breach_admin_alert",
		"maintenance_entered", "self_healing_exhausted", "maintenance_recovered", "test",
	}
	for _, name := range required {
		content, _, err := service.Get(name)
		if err != nil {
			t.Errorf("required email template %q is unavailable: %v", name, err)
			continue
		}
		for _, match := range emailVariablePattern.FindAllStringSubmatch(content, -1) {
			if !emailTemplateVariables[match[1]] {
				t.Errorf("template %q uses unsupported variable {%s}", name, match[1])
			}
		}
	}
}

func TestDiskLowEmailTemplateRendersVolumeValues(t *testing.T) {
	template, ok := emailtmpl.Email("disk_low")
	if !ok {
		t.Fatal("disk_low template is unavailable")
	}
	subject, body := renderTemplate(template, map[string]string{
		"app_name": "Caslink", "app_url": "https://caslink.test", "fqdn": "caslink.test",
		"timestamp": "2026-12-24T12:00:00Z", "path": "/data", "used_percent": "90.0",
		"free": "10 gigabytes", "threshold_percent": "85",
	})
	if subject != "Disk Space Low - Caslink" {
		t.Fatalf("disk_low subject = %q", subject)
	}
	for _, value := range []string{"/data", "90.0%", "10 gigabytes", "85%"} {
		if !strings.Contains(body, value) {
			t.Errorf("disk_low email body missing %q: %s", value, body)
		}
	}
}

func TestUsernameReminderTemplateIsManagedAndRendersRequiredFields(t *testing.T) {
	service := NewEmailTemplateService(t.TempDir())
	if err := ValidateEmailTemplate("username_reminder", "Subject: Reminder\n---\n{recipient_email} {recipient_username}"); err != nil {
		t.Fatalf("valid username reminder template rejected: %v", err)
	}
	subject, body, err := service.Render("username_reminder", map[string]string{
		"app_name": "Caslink", "app_url": "https://example.test", "fqdn": "example.test",
		"recipient_email": "alice@example.test", "recipient_username": "alice", "timestamp": "now",
	})
	if err != nil || !strings.Contains(subject, "Caslink") || !strings.Contains(body, "alice") {
		t.Fatalf("username reminder render = %q, %q, %v", subject, body, err)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || index(s, sub) >= 0)
}
func index(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
