package service

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	emailtmpl "github.com/webappsgo/caslink/src/server/template"
)

var emailVariablePattern = regexp.MustCompile(`\{([a-zA-Z][a-zA-Z0-9_]*)\}`)

var defaultEmailTemplates = func() map[string]string {
	templates := map[string]string{}
	for _, name := range emailtmpl.EmailNames() {
		if value, ok := emailtmpl.Email(name); ok {
			templates[name] = value
		}
	}
	return templates
}()

var emailTemplateVariables = map[string]bool{
	"app_name": true, "app_url": true, "fqdn": true, "recipient_email": true,
	"recipient_username": true, "reset_link": true, "verify_link": true,
	"expires": true, "ip": true, "timestamp": true, "admin_email": true,
	"since": true, "severity": true, "smtp_host": true, "smtp_port": true,
	"method": true, "ip_address": true, "location": true, "user_agent": true,
	"change_password_url": true, "sessions_url": true, "mfa_method": true,
	"security_url": true, "mfa_setup_url": true, "support_url": true,
	"app_version": true, "project_name": true, "organization": true, "role": true,
	"year": true, "onion_url": true, "onion_address": true, "i2p_url": true, "i2p_address": true,
	"outage_duration": true, "replayed_writes": true, "conflicts": true,
	"time": true, "device": true, "event": true, "details": true, "event_type": true, "event_details": true,
	"login_url": true, "profile_url": true, "admin_url": true, "admin_username": true, "dismiss_reminders_url": true,
	"invite_url": true, "expires_at": true, "recovered_at": true,
	"filename": true, "size": true, "encrypted": true, "duration": true, "backup_path": true, "backup_contents": true,
	"backup_admin_url": true, "error": true, "error_message": true, "task_name": true, "task_schedule": true, "next_run": true,
	"domain": true, "days_remaining": true, "issued_date": true, "issuer": true, "ssl_admin_url": true,
	"expires_in": true, "expiry_date": true, "valid_until": true, "next_retry": true,
	"hostname": true, "version": true, "mode": true, "reason": true, "path": true, "used_percent": true,
	"free": true, "threshold_percent": true, "current_version": true, "new_version": true, "channel": true,
	"remaining_keys": true, "status": true,
	"attempts":         true,
	"previous_version": true, "cause": true, "breach_id": true, "breach_date": true, "breach_type": true,
	"affected_data": true, "breach_summary": true, "recommended_actions": true, "contact_email": true,
	"contact_phone": true, "dpo_contact": true, "regulatory_notice": true, "notification_deadline": true,
	"detection_method": true, "trigger": true, "source_ip": true, "affected_scope": true, "affected_users": true,
	"auto_actions": true, "compliance_requirements": true, "notify_deadline": true,
}

// EmailTemplateService stores overrides under config/template/email and always
// falls back to the embedded defaults.
type EmailTemplateService struct{ dir string }

func NewEmailTemplateService(configDir string) *EmailTemplateService {
	return &EmailTemplateService{dir: filepath.Join(configDir, "template", "email")}
}

func (s *EmailTemplateService) Names() []string {
	names := make([]string, 0, len(defaultEmailTemplates))
	for name := range defaultEmailTemplates {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func EmailTemplateVariables() []string {
	names := make([]string, 0, len(emailTemplateVariables))
	for name := range emailTemplateVariables {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (s *EmailTemplateService) Get(name string) (string, bool, error) {
	defaultValue, ok := defaultEmailTemplates[name]
	if !ok {
		return "", false, fmt.Errorf("unknown email template")
	}
	b, err := os.ReadFile(filepath.Join(s.dir, name+".txt"))
	if err == nil {
		return string(b), true, nil
	}
	if !os.IsNotExist(err) {
		return "", false, err
	}
	return defaultValue, false, nil
}

func (s *EmailTemplateService) Save(name, value string) error {
	if _, ok := defaultEmailTemplates[name]; !ok {
		return fmt.Errorf("unknown email template")
	}
	if err := ValidateEmailTemplate(name, value); err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.dir, name+".txt"), []byte(value), 0600)
}

func (s *EmailTemplateService) Reset(name string) error {
	if _, ok := defaultEmailTemplates[name]; !ok {
		return fmt.Errorf("unknown email template")
	}
	err := os.Remove(filepath.Join(s.dir, name+".txt"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (s *EmailTemplateService) Render(name string, vars map[string]string) (string, string, error) {
	value, _, err := s.Get(name)
	if err != nil {
		return "", "", err
	}
	subject, body := renderTemplate(value, vars)
	return subject, body, nil
}

func (s *EmailTemplateService) RenderContent(name, value string, vars map[string]string) (string, string, error) {
	if err := ValidateEmailTemplate(name, value); err != nil {
		return "", "", err
	}
	subject, body := renderTemplate(value, vars)
	return subject, body, nil
}

func ValidateEmailTemplate(name, value string) error {
	if _, ok := defaultEmailTemplates[name]; !ok {
		return fmt.Errorf("unknown email template")
	}
	parts := strings.SplitN(value, "---", 2)
	if len(parts) != 2 {
		return fmt.Errorf("invalid template syntax at line 1")
	}
	subject := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(parts[0]), "Subject:"))
	if subject == "" {
		return fmt.Errorf("subject cannot be empty")
	}
	if strings.TrimSpace(parts[1]) == "" {
		return fmt.Errorf("body cannot be empty")
	}
	for lineNo, line := range strings.Split(value, "\n") {
		if strings.Count(line, "{") != strings.Count(line, "}") {
			return fmt.Errorf("invalid template syntax at line %d", lineNo+1)
		}
	}
	for _, match := range emailVariablePattern.FindAllStringSubmatch(value, -1) {
		if !emailTemplateVariables[match[1]] {
			return fmt.Errorf("unknown variable: {%s}. Did you mean {%s}?", match[1], closestEmailVariable(match[1]))
		}
	}
	if isAccountEmailTemplate(name) {
		if !strings.Contains(value, "{recipient_email}") {
			return fmt.Errorf("account emails must include {recipient_email}")
		}
	}
	return nil
}

func isAccountEmailTemplate(name string) bool {
	switch name {
	case "user_welcome", "admin_welcome", "user_invite", "password_reset", "email_verify", "username_reminder", "login_alert", "security_alert", "2fa_enabled", "2fa_disabled", "password_changed", "mfa_reminder", "recovery_key_used", "recovery_keys_low", "breach_notification":
		return true
	}
	return false
}

func requiresUnsolicitedDisclaimer(name string) bool {
	if name == "breach_notification" {
		return false
	}
	return isAccountEmailTemplate(name)
}

func ValidateEmailTemplateWarnings(name, value string) []string {
	parts := strings.SplitN(value, "---", 2)
	if len(parts) != 2 {
		return nil
	}
	subject := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(parts[0]), "Subject:"))
	var warnings []string
	if len([]rune(subject)) > 78 {
		warnings = append(warnings, "Subject exceeds 78 characters")
	}
	if requiresUnsolicitedDisclaimer(name) && !strings.Contains(strings.ToLower(parts[1]), "ignore") && !strings.Contains(strings.ToLower(parts[1]), "did not") {
		warnings = append(warnings, "Recommended account email disclaimer may be missing")
	}
	return warnings
}

func closestEmailVariable(name string) string {
	best, score := "fqdn", 1<<30
	for candidate := range emailTemplateVariables {
		distance := levenshtein(name, candidate)
		if distance < score {
			best, score = candidate, distance
		}
	}
	if score > 3 {
		return "fqdn"
	}
	return best
}

func levenshtein(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i, ca := range a {
		cur := make([]int, len(b)+1)
		cur[0] = i + 1
		for j, cb := range b {
			cost := 0
			if ca != cb {
				cost = 1
			}
			cur[j+1] = min(cur[j]+1, prev[j+1]+1, prev[j]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}
