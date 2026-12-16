package service

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
	"time"

	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/config"
	emailtmpl "github.com/webappsgo/caslink/src/server/template"
)

func TestBuildMIMEMessageHasRequiredHeadersAndParts(t *testing.T) {
	message, err := buildMIMEMessage("Cäslink", "no-reply@caslink.test", "user@caslink.test", "Résumé ready", "Plain body", "caslink.test", "")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := mail.ReadMessage(bytes.NewReader(message))
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{"MIME-Version": "1.0", "Auto-Submitted": "auto-generated"} {
		if got := parsed.Header.Get(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	if _, err := mail.ParseDate(parsed.Header.Get("Date")); err != nil {
		t.Errorf("invalid Date header: %v", err)
	}
	if !strings.HasPrefix(parsed.Header.Get("Message-ID"), "<") || !strings.HasSuffix(parsed.Header.Get("Message-ID"), "@caslink.test>") {
		t.Errorf("invalid Message-ID: %q", parsed.Header.Get("Message-ID"))
	}
	for _, line := range strings.Split(string(message), "\r\n") {
		if len(line) > 998 {
			t.Errorf("email line is %d octets; maximum is 998", len(line))
		}
	}
	from, err := mail.ParseAddress(parsed.Header.Get("From"))
	if err != nil || from.Name != "Cäslink" {
		t.Errorf("From did not round-trip through RFC 2047: %#v, %v", from, err)
	}
	if subject, err := new(mime.WordDecoder).DecodeHeader(parsed.Header.Get("Subject")); err != nil || subject != "Résumé ready" {
		t.Errorf("Subject did not round-trip through RFC 2047: %q, %v", subject, err)
	}
	_, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	reader := multipart.NewReader(parsed.Body, params["boundary"])
	for index, contentType := range []string{"text/plain; charset=UTF-8", "text/html; charset=UTF-8"} {
		part, err := reader.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		mediaType, _, parseErr := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if parseErr != nil || mediaType != strings.Split(contentType, ";")[0] {
			t.Errorf("part Content-Type = %q, want %q (%v)", part.Header.Get("Content-Type"), contentType, parseErr)
		}
		content, readErr := io.ReadAll(part)
		if readErr != nil || len(bytes.TrimSpace(content)) == 0 {
			t.Errorf("MIME part %d was empty or unreadable: %v", index, readErr)
		}
	}
}

func TestBreachEmailTemplatesRenderRequiredVariables(t *testing.T) {
	userVars := map[string]string{
		"app_name": "Caslink", "app_url": "https://caslink.test", "fqdn": "caslink.test",
		"recipient_email": "person@example.test", "recipient_username": "person", "breach_id": "breach-123",
		"breach_date": "2026-12-02T12:00:00Z", "timestamp": "2026-12-02T12:00:00Z", "breach_type": "data exposure", "affected_data": "email",
		"breach_summary": "A test incident", "recommended_actions": "Change your password.",
		"contact_email": "privacy@example.test", "contact_phone": "", "dpo_contact": "",
		"regulatory_notice": "", "notification_deadline": "",
	}
	adminVars := map[string]string{
		"app_name": "Caslink", "app_url": "https://caslink.test", "fqdn": "caslink.test",
		"severity": "HIGH", "timestamp": "2026-12-02T12:00:00Z", "breach_id": "breach-123",
		"breach_type": "data exposure", "detection_method": "manual", "breach_summary": "A test incident",
		"trigger": "manual", "source_ip": "192.0.2.1", "affected_scope": "single user (estimate)",
		"affected_users": "1", "affected_data": "email", "auto_actions": "No automated action recorded.",
		"compliance_requirements": "GDPR", "notify_deadline": "Follow applicable deadlines.",
		"admin_url": "https://caslink.test/server/admin",
	}
	for _, test := range []struct {
		name     string
		fallback string
		vars     map[string]string
		want     string
	}{
		{"breach_notification", emailtmpl.BreachNotificationEmail, userVars, "Important Security Notice - Caslink"},
		{"breach_admin_alert", emailtmpl.BreachAdminAlertEmail, adminVars, "[HIGH] Security Breach Detected - Caslink"},
	} {
		t.Run(test.name, func(t *testing.T) {
			subject, body := renderTemplate(test.fallback, test.vars)
			if subject != test.want {
				t.Fatalf("subject = %q, want %q", subject, test.want)
			}
			for key, value := range test.vars {
				if value != "" && !strings.Contains(body, value) {
					t.Errorf("rendered body does not contain %s value %q", key, value)
				}
			}
			if strings.Contains(body, "{breach_") || strings.Contains(body, "{admin_url}") || strings.Contains(body, "{notify_deadline}") {
				t.Errorf("rendered body has unresolved breach placeholders: %s", body)
			}
		})
	}
}

func TestRecoveryKeyEmailTemplatesRenderRemainingCountAndSecurityLink(t *testing.T) {
	vars := map[string]string{
		"app_name": "Caslink", "app_url": "https://caslink.test", "fqdn": "caslink.test",
		"recipient_email": "person@example.test", "recipient_username": "person",
		"remaining_keys": "3", "security_url": "https://caslink.test/users/security/recovery",
	}
	for _, test := range []struct {
		name     string
		fallback string
	}{
		{"recovery_key_used", emailtmpl.RecoveryKeyUsedEmail},
		{"recovery_keys_low", emailtmpl.RecoveryKeysLowEmail},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, body := renderTemplate(test.fallback, vars)
			for _, value := range []string{"3", vars["security_url"], vars["recipient_email"]} {
				if !strings.Contains(body, value) {
					t.Errorf("rendered message omits %q", value)
				}
			}
			if strings.Contains(body, "{remaining_keys}") || strings.Contains(body, "{security_url}") {
				t.Errorf("rendered message has unresolved required variables: %s", body)
			}
		})
	}
}

func TestBreachRegulatoryNoticeUsesEnabledStandardTextAndDeadline(t *testing.T) {
	discovered := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	notified := discovered.Add(24 * time.Hour)
	text, deadline := breachRegulatoryNotice(config.ComplianceConfig{
		GDPR: true, HIPAA: true, CCPA: true, LGPD: true, PIPEDA: true, APPI: true, PDPA: true,
	}, discovered, notified)
	for _, expected := range []string{
		"This notification is provided in accordance with Article 34 of the General Data Protection Regulation (GDPR). You have the right to lodge a complaint with your local data protection authority.",
		"This notification is provided in accordance with the HIPAA Breach Notification Rule (45 CFR §§ 164.400-414). For questions about your health information rights, contact the HHS Office for Civil Rights.",
		"Under the California Consumer Privacy Act, you have the right to know what personal information was collected and to request deletion. Visit our privacy page for more information.",
		"Esta notificação é fornecida de acordo com a Lei Geral de Proteção de Dados (LGPD). Você tem o direito de apresentar reclamação à ANPD (Autoridade Nacional de Proteção de Dados).",
		"This notification is provided in accordance with Canada's Personal Information Protection and Electronic Documents Act (PIPEDA). You may contact the Office of the Privacy Commissioner of Canada.",
		"This notification is provided in accordance with Japan's Act on the Protection of Personal Information. You may contact the Personal Information Protection Commission.",
		"This notification is provided in accordance with Singapore's Personal Data Protection Act. You may contact the Personal Data Protection Commission.",
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("regulatory notice missing spec text %q", expected)
		}
	}
	if deadline != "This notice was sent within 72 hours of discovery." {
		t.Fatalf("deadline = %q", deadline)
	}
	_, lateDeadline := breachRegulatoryNotice(config.ComplianceConfig{GDPR: true}, discovered, discovered.Add(73*time.Hour))
	if lateDeadline != "Contact us for information about the notification timeline." {
		t.Fatalf("late deadline = %q", lateDeadline)
	}
}

func TestBreachNotificationDeadlineNoticeReportsLateDelivery(t *testing.T) {
	discovered := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	breach := Breach{DiscoveredAt: discovered, NotifyDeadline: discovered.Add(24 * time.Hour)}
	if got := breachNotificationDeadlineNotice(breach, discovered.Add(24*time.Hour)); got != "This notice was sent within 24 hours of discovery." {
		t.Fatalf("on-time notice = %q", got)
	}
	if got := breachNotificationDeadlineNotice(breach, discovered.Add(25*time.Hour)); got != "This notice was sent after the notification deadline of 24 hours from discovery. Contact us for information about the notification timeline." {
		t.Fatalf("late notice = %q", got)
	}
}

func TestBuildMIMEMessageRejectsHeaderInjection(t *testing.T) {
	for _, tc := range []struct{ to, subject, name string }{
		{"user@caslink.test\r\nBcc: victim@example.test", "subject", "Caslink"},
		{"user@caslink.test", "subject\nBcc: victim@example.test", "Caslink"},
		{"user@caslink.test", "subject", "Caslink\r\nBcc: victim@example.test"},
	} {
		if _, err := buildMIMEMessage(tc.name, "no-reply@caslink.test", tc.to, tc.subject, "body", "caslink.test", ""); err == nil {
			t.Errorf("accepted injected email header: %#v", tc)
		}
	}
}

func TestAdminEmailUsesConfigurationInsteadOfUndocumentedEnvironmentVariable(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Contact.Admin.Email = "configured@example.test"
	service := &EmailService{config: cfg}
	t.Setenv("ADMIN_EMAIL", "legacy@example.test")

	if got := service.adminEmail(); got != "configured@example.test" {
		t.Fatalf("adminEmail() = %q, want configured contact email", got)
	}
}

func TestSMTPTLSModeAndPrivateLiteralClassification(t *testing.T) {
	for _, tc := range []struct {
		mode, port string
		want       bool
	}{{"auto", "465", true}, {"auto", "25", false}, {"auto", "587", false}, {"tls", "25", true}, {"starttls", "465", false}, {"none", "465", false}} {
		if got := smtpUsesTLS(tc.mode, tc.port); got != tc.want {
			t.Errorf("smtpUsesTLS(%q, %q) = %v, want %v", tc.mode, tc.port, got, tc.want)
		}
	}
	for _, tc := range []struct {
		host string
		skip bool
	}{
		{"10.1.2.3", true}, {"172.20.1.1", true}, {"192.168.1.2", true}, {"100.64.1.1", true}, {"127.0.0.1", true}, {"169.254.1.1", true}, {"::1", true}, {"fd00::1", true}, {"fe80::1", true}, {"203.0.113.8", false}, {"smtp.internal.test", false},
	} {
		if got := smtpTLSConfig(tc.host).InsecureSkipVerify; got != tc.skip {
			t.Errorf("smtpTLSConfig(%q).InsecureSkipVerify = %v, want %v", tc.host, got, tc.skip)
		}
	}
}

func TestSMTPStartTLSRequiredDoesNotFallBackToPlaintext(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		for range 2 {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			reader := bufio.NewReader(conn)
			_, _ = conn.Write([]byte("220 relay.test ESMTP\r\n"))
			if _, readErr := reader.ReadString('\n'); readErr == nil {
				_, _ = conn.Write([]byte("250-relay.test\r\n250 HELP\r\n"))
				if line, readErr := reader.ReadString('\n'); readErr == nil && strings.HasPrefix(line, "QUIT") {
					_, _ = conn.Write([]byte("221 bye\r\n"))
				}
			}
			_ = conn.Close()
		}
	}()
	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if client, _, err := smtpConnect(host, port, "starttls"); err == nil {
		_ = client.Close()
		t.Fatal("required STARTTLS unexpectedly fell back to plaintext")
	}
	client, secured, err := smtpConnect(host, port, "auto")
	if err != nil {
		t.Fatalf("auto mode should accept plaintext when STARTTLS is not offered: %v", err)
	}
	if secured {
		_ = client.Close()
		t.Fatal("auto mode reported TLS when relay did not advertise STARTTLS")
	}
	_ = client.Quit()
	<-serverDone
}

func TestEmailServiceUsesServerWideNotificationEventDefaults(t *testing.T) {
	cfg := config.DefaultConfig()
	service := NewEmailService(cfg)
	if !service.notificationEmailEnabled("backup_failed") || service.notificationEmailEnabled("backup_complete") {
		t.Fatal("server notification email defaults were not applied")
	}
	cfg.Server.Notifications.Email.Events["backup_failed"] = false
	if service.notificationEmailEnabled("backup_failed") {
		t.Fatal("explicit server notification email override was ignored")
	}
}

// TestRenderTemplateVariableSubstitution verifies {variable} placeholders in
// both the subject and body are replaced with the supplied values, and that
// values are shared correctly between subject and body.
func TestRenderTemplateVariableSubstitution(t *testing.T) {
	tmpl := "Subject: Hello {name} from {app_name}\n---\nBody for {name}. Visit {app_url}."

	subject, body := renderTemplate(tmpl, map[string]string{
		"name":     "Alice",
		"app_name": "Caslink",
		"app_url":  "https://caslink.test",
	})

	if subject != "Hello Alice from Caslink" {
		t.Errorf("subject = %q, want %q", subject, "Hello Alice from Caslink")
	}
	wantBody := "Body for Alice. Visit https://caslink.test."
	if body != wantBody {
		t.Errorf("body = %q, want %q", body, wantBody)
	}
}

// TestRenderTemplateMissingVariableLeavesPlaceholder documents current
// behavior: a variable referenced in the template but not supplied in vars
// is left untouched as a literal "{key}" placeholder rather than causing an
// error, since renderTemplate performs no validation of the variable set.
func TestRenderTemplateMissingVariableLeavesPlaceholder(t *testing.T) {
	tmpl := "Subject: Hi {name}\n---\nYour code is {otp_code}."

	subject, body := renderTemplate(tmpl, map[string]string{
		"name": "Bob",
	})

	if subject != "Hi Bob" {
		t.Errorf("subject = %q, want %q", subject, "Hi Bob")
	}
	if !strings.Contains(body, "{otp_code}") {
		t.Errorf("body = %q, want unresolved {otp_code} placeholder preserved", body)
	}
}

// TestRenderTemplateUnknownVariableIgnored verifies that supplying extra
// variables not referenced anywhere in the template is a silent no-op
// (renderTemplate has no rejection/validation path for unknown keys).
func TestRenderTemplateUnknownVariableIgnored(t *testing.T) {
	tmpl := "Subject: Static Subject\n---\nStatic body."

	subject, body := renderTemplate(tmpl, map[string]string{
		"unused_var": "should not appear",
	})

	if subject != "Static Subject" {
		t.Errorf("subject = %q, want %q", subject, "Static Subject")
	}
	if body != "Static body." {
		t.Errorf("body = %q, want %q", body, "Static body.")
	}
	if strings.Contains(subject, "should not appear") || strings.Contains(body, "should not appear") {
		t.Error("unknown variable value leaked into rendered output")
	}
}

func TestLoginAlertEmailRendersAllRequiredVariables(t *testing.T) {
	subject, body := renderTemplate(loginAlertTemplate, map[string]string{
		"app_name": "Caslink", "app_url": "https://caslink.test", "fqdn": "caslink.test",
		"recipient_email": "user@caslink.test", "recipient_username": "user",
		"time": "2026-11-27 12:00:00 UTC", "ip": "192.0.2.1",
		"location": "", "device": "Browser A",
		"change_password_url": "https://caslink.test/users/security/password",
		"sessions_url":        "https://caslink.test/users/security/sessions",
	})
	if subject != "New Login Detected - Caslink" {
		t.Fatalf("subject = %q", subject)
	}
	if strings.Contains(body, "{") || strings.Contains(body, "}") {
		t.Fatalf("rendered login alert retains unresolved placeholders: %s", body)
	}
}

func TestLoginAlertEmailSkipsWhenSMTPUnavailable(t *testing.T) {
	if err := NewEmailService(config.DefaultConfig()).SendLoginAlert("user@caslink.test", "user", "192.0.2.1", "", "Browser A"); err != nil {
		t.Fatalf("SendLoginAlert without SMTP returned error: %v", err)
	}
}

func TestEmailTimestampUsesRequestResolvedDisplay(t *testing.T) {
	svc := NewEmailService(config.DefaultConfig())
	want := "12 juin 2026 à 09:30:00 UTC"
	if got := svc.formatTimestamp(time.Date(2026, time.June, 12, 9, 30, 0, 0, time.UTC), []string{want}); got != want {
		t.Fatalf("formatTimestamp() = %q, want request-resolved timestamp %q", got, want)
	}
}

// TestRenderTemplateMissingSeparatorFallsBack verifies the documented
// fallback: a template with no "---" separator (malformed/missing subject
// line) renders with a generic "Email" subject and the raw template as the
// body, rather than panicking or erroring.
func TestRenderTemplateMissingSeparatorFallsBack(t *testing.T) {
	tmpl := "This template has no separator at all."

	subject, body := renderTemplate(tmpl, map[string]string{"name": "Carol"})

	if subject != "Email" {
		t.Errorf("subject = %q, want fallback %q", subject, "Email")
	}
	if body != tmpl {
		t.Errorf("body = %q, want raw template %q", body, tmpl)
	}
}

// TestRenderTemplateEmptySubjectAndBody verifies boundary behavior when the
// template has an empty subject line and/or empty body after the separator —
// renderTemplate should trim to empty strings, not panic or leave stray
// whitespace/prefixes.
func TestRenderTemplateEmptySubjectAndBody(t *testing.T) {
	tmpl := "Subject: \n---\n"

	subject, body := renderTemplate(tmpl, nil)

	if subject != "" {
		t.Errorf("subject = %q, want empty string", subject)
	}
	if body != "" {
		t.Errorf("body = %q, want empty string", body)
	}
}

// TestRenderTemplateActualPasswordResetTemplate exercises renderTemplate
// against the real embedded password-reset template used by
// SendPasswordReset, verifying all documented variables actually resolve
// and no raw "{...}" placeholders survive.
func TestRenderTemplateActualPasswordResetTemplate(t *testing.T) {
	vars := map[string]string{
		"app_name":        "Caslink",
		"app_url":         "http://localhost:64521",
		"fqdn":            "localhost",
		"recipient_email": "user@caslink.test",
		"reset_link":      "http://localhost:64521/reset?token=abc123",
		"ip":              "203.0.113.5",
		"timestamp":       "2026-07-30 12:00:00 UTC",
		"expires":         "24 hours",
		"admin_email":     "admin@localhost",
	}

	subject, body := renderTemplate(passwordResetTemplate, vars)

	if subject == "" {
		t.Fatal("expected non-empty subject for password reset template")
	}
	if !strings.Contains(subject, "Caslink") {
		t.Errorf("subject = %q, want it to contain app_name %q", subject, "Caslink")
	}
	if !strings.Contains(body, vars["reset_link"]) {
		t.Errorf("body does not contain reset_link %q", vars["reset_link"])
	}
	if !strings.Contains(body, vars["recipient_email"]) {
		t.Errorf("body does not contain recipient_email %q", vars["recipient_email"])
	}
	// Every value we supplied must have removed its own placeholder; any
	// remaining "{" in the rendered body would indicate a variable name
	// mismatch between the template and the caller's vars map.
	for key := range vars {
		placeholder := "{" + key + "}"
		if strings.Contains(subject, placeholder) || strings.Contains(body, placeholder) {
			t.Errorf("placeholder %q was not substituted", placeholder)
		}
	}
}

// TestStripHeaderCRLF verifies the SMTP header-injection guard strips CR/LF
// characters from values destined for email headers (To/Subject), including
// mixed and repeated occurrences.
func TestStripHeaderCRLF(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"no CRLF", "plain subject", "plain subject"},
		{"CRLF injection attempt", "Subject\r\nBcc: attacker@caslink.test", "SubjectBcc: attacker@caslink.test"},
		{"bare LF", "line1\nline2", "line1line2"},
		{"bare CR", "line1\rline2", "line1line2"},
		{"empty string", "", ""},
		{"only CRLF", "\r\n\r\n", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := stripHeaderCRLF(tc.input)
			if got != tc.want {
				t.Errorf("stripHeaderCRLF(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

// TestEmailServiceSMTPConfigResolutionEnvOverridesConfig verifies the
// documented priority (env var wins over config file) for the pure
// resolver helpers, without opening any network connection.
func TestEmailServiceSMTPConfigResolutionEnvOverridesConfig(t *testing.T) {
	svc := &EmailService{config: nil}

	t.Run("smtpHost falls back to empty with nil config and no env", func(t *testing.T) {
		t.Setenv("SMTP_HOST", "")
		if got := svc.smtpHost(); got != "" {
			t.Errorf("smtpHost() = %q, want empty", got)
		}
	})

	t.Run("smtpHost env override", func(t *testing.T) {
		t.Setenv("SMTP_HOST", "smtp.caslink.test")
		if got := svc.smtpHost(); got != "smtp.caslink.test" {
			t.Errorf("smtpHost() = %q, want %q", got, "smtp.caslink.test")
		}
	})

	t.Run("smtpPort default", func(t *testing.T) {
		t.Setenv("SMTP_PORT", "")
		if got := svc.smtpPort(); got != "587" {
			t.Errorf("smtpPort() = %q, want default %q", got, "587")
		}
	})

	t.Run("smtpPort env override", func(t *testing.T) {
		t.Setenv("SMTP_PORT", "2525")
		if got := svc.smtpPort(); got != "2525" {
			t.Errorf("smtpPort() = %q, want %q", got, "2525")
		}
	})

	t.Run("fromName default", func(t *testing.T) {
		t.Setenv("SMTP_FROM_NAME", "")
		if got := svc.fromName(); got != "Caslink" {
			t.Errorf("fromName() = %q, want default %q", got, "Caslink")
		}
	})

	t.Run("fromEmail default", func(t *testing.T) {
		t.Setenv("SMTP_FROM_EMAIL", "")
		if got := svc.fromEmail(); got != "" {
			t.Errorf("fromEmail() = %q, want empty without a public FQDN", got)
		}
	})
}

// newEmailCfg builds a minimal config for the URL resolvers.
func newEmailCfg(fqdn string, port int, ssl bool) *config.ServerConfig {
	cfg := &config.ServerConfig{}
	cfg.Server.FQDN = fqdn
	cfg.Server.Domains = []string{fqdn}
	cfg.Server.Mode = "development"
	cfg.Server.Port = port
	cfg.Server.SSL.Enabled = ssl
	return cfg
}

// TestEmailFQDNResolution verifies host resolution order and empty unresolved
// state.
func TestEmailFQDNResolution(t *testing.T) {
	t.Run("config value", func(t *testing.T) {
		t.Setenv("FQDN", "")
		t.Setenv("DOMAIN", "")
		svc := &EmailService{config: newEmailCfg("caslink.caslink.test", 8080, false)}
		if got := svc.fqdn(); got != "caslink.caslink.test" {
			t.Errorf("fqdn() = %q, want config value", got)
		}
	})

	t.Run("nil config stays unresolved", func(t *testing.T) {
		t.Setenv("FQDN", "")
		t.Setenv("DOMAIN", "")
		svc := &EmailService{config: nil}
		if got := svc.fqdn(); got != "" {
			t.Errorf("fqdn() = %q, want empty", got)
		}
	})

	t.Run("FQDN environment is not a URL source", func(t *testing.T) {
		t.Setenv("FQDN", "env.caslink.test")
		svc := &EmailService{config: newEmailCfg("cfg.caslink.test", 80, false)}
		if got := svc.fqdn(); got != "cfg.caslink.test" {
			t.Errorf("fqdn() = %q, want configured DOMAIN", got)
		}
	})

	t.Run("first configured DOMAIN wins", func(t *testing.T) {
		t.Setenv("FQDN", "")
		t.Setenv("DOMAIN", "primary.caslink.test, alt.caslink.test")
		cfg := config.DefaultConfig()
		cfg.Server.Mode = "development"
		cfg.Server.Domains = []string{"primary.caslink.test", "alt.caslink.test"}
		svc := &EmailService{config: cfg}
		if got := svc.fqdn(); got != "primary.caslink.test" {
			t.Errorf("fqdn() = %q, want primary.caslink.test", got)
		}
	})
}

// TestEmailBaseURL verifies proto/host/port assembly and :80/:443 stripping.
func TestEmailBaseURL(t *testing.T) {
	cases := []struct {
		name string
		fqdn string
		port int
		ssl  bool
		want string
	}{
		{"http non-standard port", "caslink.caslink.test", 8080, false, "http://caslink.caslink.test:8080"},
		{"http port 80 stripped", "caslink.caslink.test", 80, false, "http://caslink.caslink.test"},
		{"https port 443 stripped", "caslink.caslink.test", 443, true, "https://caslink.caslink.test"},
		{"https non-standard port", "caslink.caslink.test", 8443, true, "https://caslink.caslink.test:8443"},
		{"zero port omitted", "caslink.caslink.test", 0, false, "http://caslink.caslink.test"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("APP_URL", "")
			t.Setenv("FQDN", "")
			t.Setenv("DOMAIN", "")
			svc := &EmailService{config: newEmailCfg(tc.fqdn, tc.port, tc.ssl)}
			if got := svc.baseURL(); got != tc.want {
				t.Errorf("baseURL() = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("unsupported APP_URL environment is ignored", func(t *testing.T) {
		t.Setenv("APP_URL", "https://override.caslink.test/")
		svc := &EmailService{config: newEmailCfg("cfg.caslink.test", 8080, false)}
		if got := svc.baseURL(); got != "http://cfg.caslink.test:8080" {
			t.Errorf("baseURL() = %q, want configured DOMAIN URL", got)
		}
	})
}

// TestTestSMTPConnectionUnconfiguredFailsFast verifies TestSMTPConnection
// returns immediately with an error (no network dial attempted) when no
// SMTP host is configured at all — this is the only SMTP-path behavior
// safely testable without a real/fake SMTP server.
func TestTestSMTPConnectionUnconfiguredFailsFast(t *testing.T) {
	t.Setenv("SMTP_HOST", "")
	svc := &EmailService{config: nil}

	if err := svc.TestSMTPConnection(); err == nil {
		t.Fatal("expected error when SMTP is not configured")
	}
	if svc.SMTPConfigured() {
		t.Error("SMTPConfigured() = true, want false when SMTP host is unset")
	}
}

func TestTwoFactorEmailMethodsSkipWhenSMTPUnavailable(t *testing.T) {
	t.Setenv("SMTP_HOST", "")
	svc := NewEmailService(config.DefaultConfig())
	if err := svc.SendTwoFactorEnabled("alice@example.test", "alice", "TOTP", "192.0.2.1"); err != nil {
		t.Fatalf("SendTwoFactorEnabled without SMTP = %v, want nil", err)
	}
	if err := svc.SendTwoFactorDisabled("alice@example.test", "alice", "password", "192.0.2.1"); err != nil {
		t.Fatalf("SendTwoFactorDisabled without SMTP = %v, want nil", err)
	}
}

func TestRecoveryKeyEmailMethodsSkipWhenSMTPUnavailable(t *testing.T) {
	t.Setenv("SMTP_HOST", "")
	svc := NewEmailService(config.DefaultConfig())
	if err := svc.SendRecoveryKeyUsed("alice@example.test", "alice", 3, "https://caslink.test/users/security/recovery"); err != nil {
		t.Fatalf("SendRecoveryKeyUsed without SMTP = %v, want nil", err)
	}
	if err := svc.SendRecoveryKeysLow("alice@example.test", "alice", 3, "https://caslink.test/users/security/recovery"); err != nil {
		t.Fatalf("SendRecoveryKeysLow without SMTP = %v, want nil", err)
	}
}

func TestRecoveryKeyEmailMethodsDeliverThroughConfiguredSMTP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SMTP_HOST", host)
	t.Setenv("SMTP_PORT", port)
	t.Setenv("SMTP_TLS", "none")
	t.Setenv("SMTP_FROM_EMAIL", "no-reply@caslink.test")
	t.Setenv("SMTP_FROM_NAME", "Caslink")

	messages := make(chan string, 3)
	serverErrors := make(chan error, 3)
	go func() {
		for range 3 { // SMTP preflight, then one connection per notification.
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverErrors <- acceptErr
				return
			}
			message, serveErr := serveServiceTestSMTP(conn)
			_ = conn.Close()
			if serveErr != nil {
				serverErrors <- serveErr
				return
			}
			if message != "" {
				messages <- message
			}
		}
	}()

	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"caslink.test"}
	cfg.Server.Mode = "development"
	svc := NewEmailService(cfg)
	if err := svc.SendRecoveryKeyUsed("alice@caslink.test", "alice", 3, "https://caslink.test/users/security/recovery"); err != nil {
		t.Fatal(err)
	}
	if err := svc.SendRecoveryKeysLow("alice@caslink.test", "alice", 3, "https://caslink.test/users/security/recovery"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case message := <-messages:
			for _, expected := range []string{"alice@caslink.test", "3", "https://caslink.test/users/security/recovery"} {
				if !strings.Contains(message, expected) {
					t.Errorf("delivered email omits %q", expected)
				}
			}
			if strings.Contains(message, "recovery_key=") {
				t.Error("delivered email exposed a recovery key")
			}
		case serverErr := <-serverErrors:
			t.Fatalf("local SMTP server failed: %v", serverErr)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for recovery email delivery")
		}
	}
}

func TestMaintenanceRecoveryEmailUsesConfiguredTemplateAndRecoveryDetails(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SMTP_HOST", host)
	t.Setenv("SMTP_PORT", port)
	t.Setenv("SMTP_TLS", "none")
	t.Setenv("SMTP_FROM_EMAIL", "no-reply@caslink.test")
	t.Setenv("SMTP_FROM_NAME", "Caslink")

	messages := make(chan string, 2)
	serverErrors := make(chan error, 3)
	go func() {
		for range 4 { // SMTP preflight, then entry, exhaustion, and recovery notifications.
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverErrors <- acceptErr
				return
			}
			message, serveErr := serveServiceTestSMTP(conn)
			_ = conn.Close()
			if serveErr != nil {
				serverErrors <- serveErr
				return
			}
			if message != "" {
				messages <- message
			}
		}
	}()

	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"caslink.test"}
	cfg.Server.Mode = "development"
	cfg.Server.Contact.Admin.Email = "admin@caslink.test"
	svc := NewEmailService(cfg)
	since := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	recoveredAt := since.Add(90 * time.Second)
	entryTimestamp := commonformat.FormatTimeInZone(since, "en", commonformat.ServerLocation())
	recoveryTimestamp := commonformat.FormatTimeInZone(recoveredAt, "en", commonformat.ServerLocation())
	if err := svc.SendMaintenanceEntered("database_connection", since, since); err != nil {
		t.Fatal(err)
	}
	if err := svc.SendSelfHealingExhausted("database_connection", 3, since); err != nil {
		t.Fatalf("SendSelfHealingExhausted() error %v", err)
	}
	if retry, err := svc.SendMaintenanceRecovered("self_healing", since, recoveredAt, "healthy"); err != nil || retry {
		t.Fatalf("SendMaintenanceRecovered() = retry %v, error %v", retry, err)
	}
	for range 3 {
		select {
		case message := <-messages:
			for _, expected := range []string{"admin@caslink.test", "caslink.test"} {
				if !strings.Contains(message, expected) {
					t.Errorf("maintenance email omits %q", expected)
				}
			}
			if strings.Contains(message, "SERVER ENTERED MAINTENANCE MODE") {
				for _, expected := range []string{"database_connection", "read-only maintenance mode", entryTimestamp} {
					if !strings.Contains(message, expected) {
						t.Errorf("maintenance entry email omits %q", expected)
					}
				}
				if strings.Contains(message, "password=") || strings.Contains(message, "user=") {
					t.Error("maintenance entry email exposed database connection details")
				}
			} else if strings.Contains(message, "SELF-HEALING NEEDS OPERATOR ACTION") {
				for _, expected := range []string{"database_connection", "Failed attempts: 3", entryTimestamp, "restart the service"} {
					if !strings.Contains(message, expected) {
						t.Errorf("self-healing exhaustion email omits %q", expected)
					}
				}
			} else {
				for _, expected := range []string{"automatic recovery", recoveryTimestamp, "Healthy"} {
					if !strings.Contains(message, expected) {
						t.Errorf("maintenance recovery email omits %q", expected)
					}
				}
			}
		case serverErr := <-serverErrors:
			t.Fatalf("local SMTP server failed: %v", serverErr)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for maintenance notification email")
		}
	}
}

func TestMaintenanceRecoveryEmailRequestsRetryWhenConfiguredSMTPUnavailable(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	cfg.Server.Contact.Admin.Email = "admin@caslink.test"
	svc := &EmailService{config: cfg}
	svc.smtpChecked.Store(true)
	retry, err := svc.SendMaintenanceRecovered("operator_restart", time.Now().Add(-time.Minute), time.Now(), "degraded")
	if !retry || err == nil {
		t.Fatalf("SendMaintenanceRecovered() = retry %v, error %v; want retry and an error", retry, err)
	}
}

func TestSelfHealingExhaustionEmailFailsWhenConfiguredSMTPUnavailable(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Notifications.Email.SMTP.Host = "127.0.0.1"
	cfg.Server.Contact.Admin.Email = "admin@caslink.test"
	svc := &EmailService{config: cfg}
	svc.smtpChecked.Store(true)
	if err := svc.SendSelfHealingExhausted("database_connection", 3, time.Now().Add(-time.Minute)); err == nil {
		t.Fatal("SendSelfHealingExhausted() succeeded with configured but unavailable SMTP")
	}
}

func serveServiceTestSMTP(conn net.Conn) (string, error) {
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)
	var message string
	write := func(line string) error {
		if _, err := fmt.Fprintf(writer, "%s\r\n", line); err != nil {
			return err
		}
		return writer.Flush()
	}
	if err := write("220 local-test ESMTP"); err != nil {
		return "", err
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return message, err
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			return message, fmt.Errorf("SMTP client sent an empty command")
		}
		switch strings.ToUpper(fields[0]) {
		case "EHLO", "HELO":
			if _, err := writer.WriteString("250-local-test\r\n250 OK\r\n"); err != nil {
				return message, err
			}
			if err := writer.Flush(); err != nil {
				return message, err
			}
		case "MAIL", "RCPT", "NOOP":
			if err := write("250 OK"); err != nil {
				return message, err
			}
		case "DATA":
			if err := write("354 End data with <CR><LF>.<CR><LF>"); err != nil {
				return message, err
			}
			data, err := textproto.NewReader(reader).ReadDotBytes()
			if err != nil {
				return message, err
			}
			message = string(data)
			if err := write("250 queued"); err != nil {
				return message, err
			}
		case "QUIT":
			if err := write("221 bye"); err != nil {
				return message, err
			}
			return message, nil
		default:
			if err := write("250 OK"); err != nil {
				return message, err
			}
		}
	}
}
