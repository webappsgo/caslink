// Package template embeds the server's canonical default email templates.
package template

import (
	"embed"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
)

//go:embed email/*.txt
var emailFiles embed.FS

// EmailNames returns the canonical embedded template names.
func EmailNames() []string {
	entries, _ := fs.ReadDir(emailFiles, "email")
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name())))
	}
	return names
}

// Email returns an embedded default template by canonical name.
func Email(name string) (string, bool) {
	data, err := fs.ReadFile(emailFiles, "email/"+name+".txt")
	return string(data), err == nil
}

// DefaultEmailTemplate returns an embedded template by its canonical name.
func DefaultEmailTemplate(name string) (string, error) {
	value, ok := Email(name)
	if !ok {
		return "", fmt.Errorf("unknown embedded email template %q", name)
	}
	return value, nil
}

func mustEmail(name string) string {
	value, ok := Email(name)
	if !ok {
		panic("missing embedded email template: " + name)
	}
	return value
}

var (
	PasswordResetEmail      = mustEmail("password_reset")
	PasswordResetAdminEmail = mustEmail("password_reset_admin")
	PasswordChangedEmail    = mustEmail("password_changed")
	LoginAlertEmail         = mustEmail("login_alert")
	TwoFactorEnabledEmail   = mustEmail("2fa_enabled")
	TwoFactorDisabledEmail  = mustEmail("2fa_disabled")
	UserWelcomeEmail        = mustEmail("user_welcome")
	AdminWelcomeEmail       = mustEmail("admin_welcome")
	EmailVerifyEmail        = mustEmail("email_verify")
	UsernameReminderEmail   = mustEmail("username_reminder")
	TestEmail               = mustEmail("test")
	BreachNotificationEmail = mustEmail("breach_notification")
	BreachAdminAlertEmail   = mustEmail("breach_admin_alert")
	RecoveryKeyUsedEmail    = mustEmail("recovery_key_used")
	RecoveryKeysLowEmail    = mustEmail("recovery_keys_low")
)
