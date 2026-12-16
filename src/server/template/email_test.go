package template

import (
	"strings"
	"testing"
)

func TestEmbeddedEmailTemplatesHaveAIFormatAndBranding(t *testing.T) {
	for _, name := range EmailNames() {
		name := name
		t.Run(name, func(t *testing.T) {
			content, ok := Email(name)
			if !ok || content == "" {
				t.Fatalf("embedded template %q is unavailable or empty", name)
			}
			lines := strings.Split(content, "\n")
			if len(lines) < 3 || !strings.HasPrefix(lines[0], "Subject: ") || strings.TrimSpace(lines[0]) == "Subject:" {
				t.Errorf("template %q must start with a non-empty Subject line", name)
			}
			if strings.TrimSpace(lines[1]) != "---" {
				t.Errorf("template %q is missing the required separator", name)
			}
			if strings.TrimSpace(strings.Join(lines[2:], "\n")) == "" {
				t.Errorf("template %q has no body", name)
			}
			if !strings.Contains(content, "{app_name}") {
				t.Errorf("template %q is not brandable with {app_name}", name)
			}
			if !strings.HasSuffix(content, "\n") || strings.HasSuffix(content, "\n\n") {
				t.Errorf("template %q must end with exactly one newline", name)
			}
		})
	}
}

func TestSensitiveEmailDefaultsIdentifyRecipient(t *testing.T) {
	for _, name := range []string{"user_welcome", "admin_welcome", "password_reset", "email_verify", "recovery_key_used", "recovery_keys_low"} {
		content, ok := Email(name)
		if !ok {
			t.Errorf("required account template %q is unavailable", name)
			continue
		}
		if !strings.Contains(content, "{recipient_email}") {
			t.Errorf("account template %q does not identify its recipient", name)
		}
	}
}
