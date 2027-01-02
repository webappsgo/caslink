package service

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	emailtmpl "github.com/webappsgo/caslink/src/server/template"
)

// Email templates are sourced from src/server/template/email/*.txt.
// The embed directive lives in the template package (not here) because
// embed paths cannot traverse parent directories.
var (
	passwordResetTemplate      = emailtmpl.PasswordResetEmail
	passwordChangedTemplate    = emailtmpl.PasswordChangedEmail
	loginAlertTemplate         = emailtmpl.LoginAlertEmail
	twoFactorEnabledTemplate   = emailtmpl.TwoFactorEnabledEmail
	twoFactorDisabledTemplate  = emailtmpl.TwoFactorDisabledEmail
	welcomeUserTemplate        = emailtmpl.UserWelcomeEmail
	welcomeAdminTemplate       = emailtmpl.AdminWelcomeEmail
	emailVerifyTemplate        = emailtmpl.EmailVerifyEmail
	usernameReminderTemplate   = emailtmpl.UsernameReminderEmail
	testEmailTemplate          = emailtmpl.TestEmail
	breachNotificationTemplate = emailtmpl.BreachNotificationEmail
	breachAdminAlertTemplate   = emailtmpl.BreachAdminAlertEmail
	recoveryKeyUsedTemplate    = emailtmpl.RecoveryKeyUsedEmail
	recoveryKeysLowTemplate    = emailtmpl.RecoveryKeysLowEmail
)

// stripHeaderCRLF removes carriage-return and line-feed characters from a
// value destined for an email header, defeating SMTP header-injection.
func stripHeaderCRLF(v string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(v)
}

// EmailService handles email sending
type EmailService struct {
	config      *config.ServerConfig
	templates   *EmailTemplateService
	smtpEnabled atomic.Bool
	smtpChecked atomic.Bool
}

var privateSMTPHostLogs sync.Map

// NewEmailService creates a new email service
func NewEmailService(cfg *config.ServerConfig) *EmailService {
	service := &EmailService{
		config: cfg,
	}
	if cfg != nil {
		service.templates = NewEmailTemplateService(cfg.Paths.Config)
	}
	if service.fqdn() == "" {
		log.Printf("WARN email disabled: public FQDN is unresolved")
		service.smtpEnabled.Store(false)
		service.smtpChecked.Store(true)
		if service.config != nil {
			service.config.Server.Notifications.Email.Enabled = false
		}
		return service
	}
	if service.smtpHost() == "" {
		if host, port, err := service.AutoDetectSMTP(); err == nil {
			if service.config != nil && os.Getenv("SMTP_HOST") == "" {
				service.config.Server.Notifications.Email.SMTP.Host = host
				service.config.Server.Notifications.Email.SMTP.Port = port
			}
		}
	}
	if service.smtpHost() != "" {
		service.RefreshSMTPStatus()
	}
	return service
}

func (s *EmailService) formatTimestamp(value time.Time, requestTimestamp []string) string {
	if len(requestTimestamp) > 0 && requestTimestamp[0] != "" {
		return requestTimestamp[0]
	}
	language := "en"
	if s != nil && s.config != nil && s.config.Server.I18n.DefaultLanguage != "" {
		language = s.config.Server.I18n.DefaultLanguage
	}
	return commonformat.FormatTimeInZone(value, language, commonformat.ServerLocation())
}

// RefreshSMTPStatus performs the startup/reload SMTP check and caches the result.
func (s *EmailService) RefreshSMTPStatus() {
	if s == nil {
		return
	}
	if s.smtpHost() == "" {
		s.smtpEnabled.Store(false)
		s.smtpChecked.Store(true)
		return
	}
	err := s.TestSMTPConnection()
	s.smtpEnabled.Store(err == nil)
	s.smtpChecked.Store(true)
	if s.config != nil {
		s.config.Server.Notifications.Email.Enabled = err == nil
	}
	if err != nil {
		log.Printf("WARN email disabled: SMTP connection check failed: %v", err)
	}
}

func (s *EmailService) notificationEmailEnabled(event string) bool {
	if s == nil || s.config == nil {
		return true
	}
	enabled, configured := s.config.Server.Notifications.Email.Events[event]
	return !configured || enabled
}

// smtpHost resolves the SMTP host with env-var override taking priority
// over the config file. Returns "" when neither is set.
func (s *EmailService) smtpHost() string {
	if v := os.Getenv("SMTP_HOST"); v != "" {
		return v
	}
	if s.config != nil {
		return s.config.Server.Notifications.Email.SMTP.Host
	}
	return ""
}

// smtpPort resolves the SMTP port. Returns "587" when unset.
func (s *EmailService) smtpPort() string {
	if v := os.Getenv("SMTP_PORT"); v != "" {
		return v
	}
	if s.config != nil && s.config.Server.Notifications.Email.SMTP.Port > 0 {
		return strconv.Itoa(s.config.Server.Notifications.Email.SMTP.Port)
	}
	return "587"
}

// smtpUsername resolves the SMTP username.
func (s *EmailService) smtpUsername() string {
	if v := os.Getenv("SMTP_USERNAME"); v != "" {
		return v
	}
	if s.config != nil {
		return s.config.Server.Notifications.Email.SMTP.Username
	}
	return ""
}

// smtpPassword resolves the SMTP password.
func (s *EmailService) smtpPassword() string {
	if v := os.Getenv("SMTP_PASSWORD"); v != "" {
		return v
	}
	if s.config != nil {
		return s.config.Server.Notifications.Email.SMTP.Password
	}
	return ""
}

func (s *EmailService) smtpTLSMode() string {
	if value := strings.TrimSpace(os.Getenv("SMTP_TLS")); value != "" {
		return strings.ToLower(value)
	}
	if s.config != nil && s.config.Server.Notifications.Email.SMTP.TLS != "" {
		return s.config.Server.Notifications.Email.SMTP.TLS
	}
	return "auto"
}

func smtpTLSConfig(host string) *tls.Config {
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err == nil && (address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || netip.MustParsePrefix("100.64.0.0/10").Contains(address)) {
		// The specification permits relaxed verification for private IP literals only.
		config.InsecureSkipVerify = true
		if _, loaded := privateSMTPHostLogs.LoadOrStore(host, struct{}{}); !loaded {
			log.Printf("INFO SMTP host %s is a private address: TLS certificate verification skipped", host)
		}
	}
	return config
}

func smtpUsesTLS(mode, port string) bool {
	return mode == "tls" || (mode == "auto" && port == "465")
}

func smtpConnect(host, port, mode string) (*smtp.Client, bool, error) {
	return smtpConnectWithTimeout(host, port, mode, 5*time.Second)
}

func smtpConnectWithTimeout(host, port, mode string, timeout time.Duration) (*smtp.Client, bool, error) {
	if mode != "auto" && mode != "starttls" && mode != "tls" && mode != "none" {
		mode = "auto"
	}
	address := net.JoinHostPort(host, port)
	var conn net.Conn
	var err error
	if smtpUsesTLS(mode, port) {
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", address, smtpTLSConfig(host))
	} else {
		conn, err = net.DialTimeout("tcp", address, timeout)
	}
	if err != nil {
		return nil, false, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	if err = client.Hello("localhost"); err != nil {
		_ = client.Close()
		return nil, false, err
	}
	secured := smtpUsesTLS(mode, port)
	if !secured && mode != "none" {
		advertised, _ := client.Extension("STARTTLS")
		if mode == "starttls" && !advertised {
			_ = client.Close()
			return nil, false, errors.New("SMTP server does not support required STARTTLS")
		}
		if advertised {
			if err = client.StartTLS(smtpTLSConfig(host)); err != nil {
				_ = client.Close()
				return nil, false, err
			}
			secured = true
		}
	}
	if mode == "starttls" && !secured {
		_ = client.Close()
		return nil, false, errors.New("SMTP STARTTLS was not established")
	}
	return client, secured, nil
}

// fromName resolves the From display name.
func (s *EmailService) fromName() string {
	if v := os.Getenv("SMTP_FROM_NAME"); v != "" {
		return v
	}
	if s.config != nil && s.config.Server.Notifications.Email.From.Name != "" {
		return s.config.Server.Notifications.Email.From.Name
	}
	if s.config != nil && strings.TrimSpace(s.config.Server.Branding.Title) != "" {
		return s.config.Server.Branding.Title
	}
	return "Caslink"
}

func (s *EmailService) adminEmail() string {
	if s.config != nil {
		return strings.TrimSpace(s.config.Server.Contact.Admin.Email)
	}
	return ""
}

func (s *EmailService) appName() string {
	if s != nil && s.config != nil && strings.TrimSpace(s.config.Server.Branding.Title) != "" {
		return strings.TrimSpace(s.config.Server.Branding.Title)
	}
	return "Caslink"
}

// fromEmail resolves the From address.
func (s *EmailService) fromEmail() string {
	if v := os.Getenv("SMTP_FROM_EMAIL"); v != "" {
		return v
	}
	if s.config != nil && s.config.Server.Notifications.Email.From.Email != "" {
		return s.config.Server.Notifications.Email.From.Email
	}
	if host := s.fqdn(); host != "" {
		return "no-reply@" + host
	}
	return ""
}

// fqdn resolves the public host name for background email links using the
// configured DOMAIN and validated runtime fallbacks.
func (s *EmailService) fqdn() string {
	if s == nil || s.config == nil {
		return ""
	}
	return config.StartupFQDN(s.config.Server.Domains, s.config.Server.Mode)
}

// baseURL resolves the {proto}://{fqdn}[:port] base for links in emails.
// An explicit APP_URL env var still wins (operator override); otherwise it
// is built from config: https when SSL is enabled else http, the resolved
// fqdn, and the configured port with :80/:443 stripped per AI.md PART 15.
func (s *EmailService) baseURL() string {
	proto := "http"
	port := 0
	if s.config != nil {
		if s.config.Server.SSL.Enabled {
			proto = "https"
		}
		port = s.config.Server.EffectivePortForProto(proto)
	}
	host := s.fqdn()
	if host == "" {
		return ""
	}
	basePath := ""
	if s.config != nil {
		basePath = strings.TrimRight(s.config.Server.BaseURL, "/")
	}
	if port > 0 && (proto != "http" || port != 80) && (proto != "https" || port != 443) {
		return fmt.Sprintf("%s://%s:%d%s", proto, host, port, basePath)
	}
	return fmt.Sprintf("%s://%s%s", proto, host, basePath)
}

// SMTPConfigured checks if SMTP is configured and working
// Per PART 26: No SMTP = No emails
func (s *EmailService) SMTPConfigured() bool {
	if s == nil || s.smtpHost() == "" {
		return false
	}
	if !s.smtpChecked.Load() {
		s.RefreshSMTPStatus()
	}
	return s.smtpEnabled.Load()
}

// TestSMTPConnection performs a full SMTP-protocol-level pre-flight: it opens
// a TCP connection, speaks EHLO, and — if credentials are configured —
// authenticates. A server that accepts the TCP dial but rejects the SMTP
// session (bad auth, TLS required, EHLO refused) is caught here instead of
// only surfacing at actual send time, so misconfiguration fails loudly at
// config/test time rather than silently dropping mail later.
func (s *EmailService) TestSMTPConnection() error {
	host := s.smtpHost()
	if host == "" {
		return fmt.Errorf("SMTP not configured")
	}

	port := s.smtpPort()
	address := net.JoinHostPort(host, port)

	client, secured, err := smtpConnect(host, port, s.smtpTLSMode())
	if err != nil {
		return fmt.Errorf("SMTP handshake with %s failed: %w", address, err)
	}
	defer func() { _ = client.Close() }()

	username := s.smtpUsername()
	if username != "" {
		if !secured {
			return fmt.Errorf("SMTP authentication refused because TLS is not active")
		}
		auth := smtp.PlainAuth("", username, s.smtpPassword(), host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP authentication to %s failed: %w", address, err)
		}
	}

	return client.Quit()
}

// AutoDetectSMTP attempts to auto-detect SMTP server per PART 26 line 19271-19285
func (s *EmailService) AutoDetectSMTP() (string, int, error) {
	// Auto-detection order per spec
	hosts := []string{"localhost", "127.0.0.1", "172.17.0.1"}
	ports := []int{25, 587, 465}

	for _, host := range hosts {
		for _, port := range ports {
			mode := "auto"
			if port == 465 {
				mode = "auto"
			}
			client, secured, err := smtpConnectWithTimeout(host, strconv.Itoa(port), mode, 2*time.Second)
			if err == nil {
				username := s.smtpUsername()
				if username != "" {
					if !secured || client.Auth(smtp.PlainAuth("", username, s.smtpPassword(), host)) != nil {
						_ = client.Close()
						continue
					}
				}
				_ = client.Quit()
				return host, port, nil
			}
		}
	}

	return "", 0, fmt.Errorf("no SMTP server found")
}

// SendPasswordReset sends a password reset email
// Per PART 26: Only sends if SMTP is configured
func (s *EmailService) SendPasswordReset(email, resetLink, ip string, requestTimestamp ...string) error {
	if !s.SMTPConfigured() {
		// Per PART 26 line 22674: Do NOT attempt to send without SMTP
		return fmt.Errorf("SMTP not configured")
	}

	// Load and render template per PART 26 line 22910-22943
	vars := map[string]string{
		"app_name":        s.appName(),
		"app_url":         s.baseURL(),
		"fqdn":            s.fqdn(),
		"recipient_email": email,
		"reset_link":      resetLink,
		"ip":              ip,
		"timestamp":       s.formatTimestamp(time.Now(), requestTimestamp),
		"expires":         "24 hours",
		"admin_email":     s.adminEmail(),
	}

	subject, body := s.renderEmailTemplate("password_reset", passwordResetTemplate, vars)

	return s.sendEmail(email, subject, body)
}

func (s *EmailService) SendAdminPasswordReset(email, resetLink string, requestTimestamp ...string) error {
	if !s.SMTPConfigured() {
		return fmt.Errorf("SMTP not configured")
	}
	vars := map[string]string{
		"app_name": s.appName(), "app_url": s.baseURL(), "fqdn": s.fqdn(),
		"recipient_email": email, "reset_link": resetLink, "expires": "1 hour",
		"admin_email": s.adminEmail(), "timestamp": s.formatTimestamp(time.Now(), requestTimestamp),
	}
	subject, body := s.renderEmailTemplate("password_reset_admin", emailtmpl.PasswordResetAdminEmail, vars)
	return s.sendEmail(email, subject, body)
}

// SendBreachNotification delivers the compliance-aware notice to one snapshotted account.
func (s *EmailService) SendBreachNotification(email, username string, breach Breach, requestTimestamp ...string) error {
	if s == nil || !s.SMTPConfigured() {
		return errors.New("SMTP is not configured")
	}
	if strings.TrimSpace(email) == "" {
		return errors.New("recipient email is empty")
	}
	contactEmail := ""
	dpoContact := ""
	contactPhone := ""
	regulatoryNotice := ""
	deadline := breachNotificationDeadlineNotice(breach, time.Now().UTC())
	if s.config != nil {
		contactEmail = strings.TrimSpace(s.config.Server.Contact.General.Email)
		if contactEmail == "" {
			contactEmail = strings.TrimSpace(s.config.Server.Contact.Security.Email)
		}
		if dpo := s.config.Server.Contact.DPO; strings.TrimSpace(dpo.Email) != "" {
			dpoContact = strings.TrimSpace(dpo.Name) + " <" + strings.TrimSpace(dpo.Email) + ">"
		}
	}
	regulatoryNotice, _ = breachRegulatoryNotice(complianceConfigFromStandards(breach.Compliance), breach.DiscoveredAt, time.Now().UTC())
	vars := map[string]string{
		"app_name": s.appName(), "app_url": s.baseURL(), "fqdn": s.fqdn(), "recipient_email": email,
		"recipient_username": username, "breach_id": breach.ID,
		"timestamp":   s.formatTimestamp(time.Now(), requestTimestamp),
		"breach_date": s.formatTimestamp(breach.DiscoveredAt, requestTimestamp), "breach_type": breach.Type,
		"affected_data": strings.Join(breach.AffectedData, ", "), "breach_summary": breach.Summary,
		"recommended_actions": "Change your password, enable two-factor authentication, review active sessions, and change any reused passwords.",
		"contact_email":       contactEmail, "contact_phone": contactPhone, "dpo_contact": dpoContact,
		"regulatory_notice": regulatoryNotice, "notification_deadline": deadline,
	}
	subject, body := s.renderEmailTemplate("breach_notification", breachNotificationTemplate, vars)
	return s.sendEmail(email, subject, body)
}

func complianceConfigFromStandards(standards []string) config.ComplianceConfig {
	var compliance config.ComplianceConfig
	for _, standard := range standards {
		switch standard {
		case "gdpr":
			compliance.GDPR = true
		case "ccpa":
			compliance.CCPA = true
		case "hipaa":
			compliance.HIPAA = true
		case "soc2":
			compliance.SOC2 = true
		case "pci_dss":
			compliance.PCIDSS = true
		case "iso27001":
			compliance.ISO27001 = true
		case "fedramp":
			compliance.FedRAMP = true
		case "lgpd":
			compliance.LGPD = true
		case "pipeda":
			compliance.PIPEDA = true
		case "appi":
			compliance.APPI = true
		case "pdpa":
			compliance.PDPA = true
		}
	}
	return compliance
}

func breachNotificationDeadlineNotice(breach Breach, notificationAt time.Time) string {
	if breach.NotifyDeadline.IsZero() {
		return "Follow applicable notification requirements and document the notification timeline."
	}
	window := breach.NotifyDeadline.Sub(breach.DiscoveredAt)
	label := breachNotificationWindowLabel(window)
	if !notificationAt.After(breach.NotifyDeadline) {
		return "This notice was sent within " + label + " of discovery."
	}
	return "This notice was sent after the notification deadline of " + label + " from discovery. Contact us for information about the notification timeline."
}

func breachRegulatoryNotice(standards config.ComplianceConfig, discoveredAt, notificationAt time.Time) (string, string) {
	var notices []string
	deadline := ""
	if standards.GDPR {
		notices = append(notices, "This notification is provided in accordance with Article 34 of the General Data Protection Regulation (GDPR). You have the right to lodge a complaint with your local data protection authority.")
		if !discoveredAt.IsZero() && notificationAt.Sub(discoveredAt) >= 0 && notificationAt.Sub(discoveredAt) <= 72*time.Hour {
			deadline = "This notice was sent within 72 hours of discovery."
		} else {
			deadline = "Contact us for information about the notification timeline."
		}
	}
	if standards.HIPAA {
		notices = append(notices, "This notification is provided in accordance with the HIPAA Breach Notification Rule (45 CFR §§ 164.400-414). For questions about your health information rights, contact the HHS Office for Civil Rights.")
	}
	if standards.CCPA {
		notices = append(notices, "Under the California Consumer Privacy Act, you have the right to know what personal information was collected and to request deletion. Visit our privacy page for more information.")
	}
	if standards.LGPD {
		notices = append(notices, "Esta notificação é fornecida de acordo com a Lei Geral de Proteção de Dados (LGPD). Você tem o direito de apresentar reclamação à ANPD (Autoridade Nacional de Proteção de Dados).")
	}
	if standards.PIPEDA {
		notices = append(notices, "This notification is provided in accordance with Canada's Personal Information Protection and Electronic Documents Act (PIPEDA). You may contact the Office of the Privacy Commissioner of Canada.")
	}
	if standards.APPI {
		notices = append(notices, "This notification is provided in accordance with Japan's Act on the Protection of Personal Information. You may contact the Personal Information Protection Commission.")
	}
	if standards.PDPA {
		notices = append(notices, "This notification is provided in accordance with Singapore's Personal Data Protection Act. You may contact the Personal Data Protection Commission.")
	}
	return strings.Join(notices, "\n\n"), deadline
}

// SendBreachAdminAlert sends an immediate operational notice to one active Server Admin.
func (s *EmailService) SendBreachAdminAlert(to string, breach Breach, sourceIP, adminURL string, requestTimestamp ...string) error {
	if s == nil || !s.SMTPConfigured() {
		return errors.New("SMTP is not configured")
	}
	if strings.TrimSpace(to) == "" {
		return errors.New("recipient email is empty")
	}
	standards := make([]string, 0, len(breach.Compliance))
	standardNames := map[string]string{
		"gdpr": "GDPR", "ccpa": "CCPA", "hipaa": "HIPAA", "soc2": "SOC 2",
		"pci_dss": "PCI DSS", "iso27001": "ISO 27001", "fedramp": "FedRAMP",
		"lgpd": "LGPD", "pipeda": "PIPEDA", "appi": "APPI", "pdpa": "PDPA",
	}
	for _, standard := range breach.Compliance {
		if name, ok := standardNames[standard]; ok {
			standards = append(standards, name)
		}
	}
	deadline := "Follow applicable notification requirements and document the notification timeline."
	if !breach.NotifyDeadline.IsZero() {
		window := breachNotificationWindowLabel(breach.NotifyDeadline.Sub(breach.DiscoveredAt))
		if time.Now().UTC().After(breach.NotifyDeadline) {
			deadline = "The user notification deadline of " + window + " from discovery has passed."
		} else {
			deadline = "Notify affected users within " + window + " of discovery (by " + s.formatTimestamp(breach.NotifyDeadline, requestTimestamp) + ")."
		}
	}
	scope := "unknown scope"
	if breach.AffectedCount == 1 {
		scope = "single user (estimate)"
	} else if breach.AffectedCount > 1 {
		scope = "multiple users (estimate)"
	}
	vars := map[string]string{
		"app_name": s.appName(), "app_url": s.baseURL(), "fqdn": s.fqdn(),
		"severity": strings.ToUpper(breach.Severity), "timestamp": s.formatTimestamp(time.Now(), requestTimestamp),
		"breach_id": breach.ID, "breach_type": breach.Type, "detection_method": breach.DetectionMethod,
		"breach_summary": breach.Summary, "trigger": breach.DetectionMethod, "source_ip": sourceIP,
		"affected_scope": scope, "affected_users": strconv.Itoa(breach.AffectedCount),
		"affected_data":           strings.Join(breach.AffectedData, ", "),
		"auto_actions":            "No automated containment action was recorded by the breach report.",
		"compliance_requirements": strings.Join(standards, ", "), "notify_deadline": deadline,
		"admin_url": strings.TrimRight(s.baseURL(), "/") + adminURL,
	}
	subject, body := s.renderEmailTemplate("breach_admin_alert", breachAdminAlertTemplate, vars)
	return s.sendEmail(to, subject, body)
}

// SendPasswordChanged sends notification that password was changed
func (s *EmailService) SendPasswordChanged(email, username, ip, method string, requestTimestamp ...string) error {
	if !s.notificationEmailEnabled("password_changed") {
		return nil
	}
	if !s.SMTPConfigured() {
		// Silently skip per PART 26 line 22669
		return nil
	}

	vars := map[string]string{
		"app_name":           s.appName(),
		"app_url":            s.baseURL(),
		"fqdn":               s.fqdn(),
		"recipient_email":    email,
		"recipient_username": username,
		"ip":                 ip,
		"method":             method,
		"timestamp":          s.formatTimestamp(time.Now(), requestTimestamp),
		"admin_email":        s.adminEmail(),
	}

	subject, body := s.renderEmailTemplate("password_changed", passwordChangedTemplate, vars)

	return s.sendEmail(email, subject, body)
}

// SendLoginAlert sends the required account-security message for a login from
// a previously unseen address or browser. An unavailable SMTP server is a
// no-op, consistent with the notification delivery contract.
func (s *EmailService) SendLoginAlert(email, username, ip, location, userAgent string, requestTimestamp ...string) error {
	if !s.notificationEmailEnabled("login_alert") {
		return nil
	}
	if !s.SMTPConfigured() {
		return nil
	}
	base := s.baseURL()
	vars := map[string]string{
		"app_name": s.appName(), "app_url": base, "fqdn": s.fqdn(),
		"recipient_email": email, "recipient_username": username,
		"timestamp": s.formatTimestamp(time.Now(), requestTimestamp), "time": s.formatTimestamp(time.Now(), requestTimestamp), "ip": ip,
		"location": location, "device": userAgent,
		"change_password_url": base + "/users/security/password",
		"sessions_url":        base + "/users/security/sessions",
	}
	subject, body := s.renderEmailTemplate("login_alert", loginAlertTemplate, vars)
	return s.sendEmail(email, subject, body)
}

// SendTwoFactorEnabled sends the account email for a successful MFA enrollment.
func (s *EmailService) SendTwoFactorEnabled(email, username, method, ip string, requestTimestamp ...string) error {
	if !s.notificationEmailEnabled("security_alert") {
		return nil
	}
	if !s.SMTPConfigured() {
		return nil
	}
	base := s.baseURL()
	vars := map[string]string{
		"app_name": s.appName(), "app_url": base, "fqdn": s.fqdn(),
		"recipient_email": email, "recipient_username": username,
		"timestamp": s.formatTimestamp(time.Now(), requestTimestamp), "method": method,
		"ip": ip, "security_url": base + "/users/security",
		"change_password_url": base + "/users/security/password",
	}
	subject, body := s.renderEmailTemplate("2fa_enabled", twoFactorEnabledTemplate, vars)
	return s.sendEmail(email, subject, body)
}

// SendTwoFactorDisabled sends the account email for a successful MFA removal.
func (s *EmailService) SendTwoFactorDisabled(email, username, method, ip string, requestTimestamp ...string) error {
	if !s.notificationEmailEnabled("security_alert") {
		return nil
	}
	if !s.SMTPConfigured() {
		return nil
	}
	base := s.baseURL()
	supportURL := base + "/server/contact"
	if address := s.adminEmail(); address != "" {
		supportURL = "mailto:" + address
	}
	vars := map[string]string{
		"app_name": s.appName(), "app_url": base, "fqdn": s.fqdn(),
		"recipient_email": email, "recipient_username": username,
		"timestamp": s.formatTimestamp(time.Now(), requestTimestamp), "method": method,
		"ip": ip, "mfa_setup_url": base + "/users/security/2fa",
		"change_password_url": base + "/users/security/password", "support_url": supportURL,
	}
	subject, body := s.renderEmailTemplate("2fa_disabled", twoFactorDisabledTemplate, vars)
	return s.sendEmail(email, subject, body)
}

// SendRecoveryKeyUsed confirms a successful recovery-key login without exposing the key.
func (s *EmailService) SendRecoveryKeyUsed(email, username string, remaining int, securityURL string) error {
	if s == nil || !s.SMTPConfigured() || strings.TrimSpace(email) == "" {
		return nil
	}
	vars := map[string]string{
		"app_name": s.appName(), "app_url": s.baseURL(), "fqdn": s.fqdn(),
		"recipient_email": email, "recipient_username": username,
		"remaining_keys": strconv.Itoa(remaining), "security_url": securityURL,
	}
	subject, body := s.renderEmailTemplate("recovery_key_used", recoveryKeyUsedTemplate, vars)
	return s.sendEmail(email, subject, body)
}

// SendRecoveryKeysLow warns an account that it should replace its recovery-key set.
func (s *EmailService) SendRecoveryKeysLow(email, username string, remaining int, securityURL string) error {
	if s == nil || !s.SMTPConfigured() || strings.TrimSpace(email) == "" {
		return nil
	}
	vars := map[string]string{
		"app_name": s.appName(), "app_url": s.baseURL(), "fqdn": s.fqdn(),
		"recipient_email": email, "recipient_username": username,
		"remaining_keys": strconv.Itoa(remaining), "security_url": securityURL,
	}
	subject, body := s.renderEmailTemplate("recovery_keys_low", recoveryKeysLowTemplate, vars)
	return s.sendEmail(email, subject, body)
}

// SendEmailVerification sends an email verification link
// Per PART 26: Only sends if SMTP is configured
func (s *EmailService) SendEmailVerification(email, verifyLink string, requestTimestamp ...string) error {
	if !s.SMTPConfigured() {
		// Per PART 26 line 22674: Do NOT attempt to send without SMTP
		return fmt.Errorf("SMTP not configured")
	}

	vars := map[string]string{
		"app_name":        s.appName(),
		"app_url":         s.baseURL(),
		"fqdn":            s.fqdn(),
		"recipient_email": email,
		"verify_link":     verifyLink,
		"timestamp":       s.formatTimestamp(time.Now(), requestTimestamp),
		"expires":         "48 hours",
	}

	subject, body := s.renderEmailTemplate("email_verify", emailVerifyTemplate, vars)

	return s.sendEmail(email, subject, body)
}

// SendUsernameReminder sends the verified account's username by email.
func (s *EmailService) SendUsernameReminder(email, username string, requestTimestamp ...string) error {
	if !s.SMTPConfigured() {
		return fmt.Errorf("SMTP not configured")
	}
	vars := map[string]string{
		"app_name": s.appName(), "app_url": s.baseURL(), "fqdn": s.fqdn(),
		"recipient_email": email, "recipient_username": username,
		"timestamp": s.formatTimestamp(time.Now(), requestTimestamp),
	}
	subject, body := s.renderEmailTemplate("username_reminder", usernameReminderTemplate, vars)
	return s.sendEmail(email, subject, body)
}

// SendOrganizationInvite sends a one-time invitation link to the invited address.
func (s *EmailService) SendOrganizationInvite(email, organization, role, inviteURL, expiresAt string) error {
	if !s.SMTPConfigured() {
		return errors.New("SMTP is not configured or available")
	}
	vars := map[string]string{
		"app_name":        s.appName(),
		"app_url":         s.baseURL(),
		"fqdn":            s.fqdn(),
		"recipient_email": email,
		"organization":    organization,
		"role":            role,
		"invite_url":      inviteURL,
		"expires_at":      expiresAt,
	}
	fallback := "[subject: Invitation to {organization} on {app_name}]\n---\n{app_name} invitation\n\nYou were invited to join {organization} as {role}.\n\nAccept the invitation:\n{invite_url}\n\nThis link expires at {expires_at}.\n\n{app_name}\n{app_url}"
	subject, body := s.renderEmailTemplate("org_invite", fallback, vars)
	return s.sendEmail(email, subject, body)
}

// SendUserActivation sends the one-time account setup link when SMTP is
// configured. Delivery is synchronous; the activation URL is never logged.
func (s *EmailService) SendUserActivation(email, username, activationURL, expiresAt string) error {
	if !s.SMTPConfigured() {
		return errors.New("SMTP is not configured or available")
	}
	fallback, err := emailtmpl.DefaultEmailTemplate("user_invite")
	if err != nil {
		return fmt.Errorf("load user activation template: %w", err)
	}
	vars := map[string]string{
		"app_name": s.appName(), "app_url": s.baseURL(), "fqdn": s.fqdn(),
		"recipient_email": email, "recipient_username": username,
		"invite_url": activationURL, "expires_at": expiresAt,
	}
	subject, body := s.renderEmailTemplate("user_invite", fallback, vars)
	return s.sendEmail(email, subject, body)
}

// SendWelcome sends a welcome email to new users
// Per PART 26: Only sends if SMTP is configured
func (s *EmailService) SendWelcome(email, username string, isAdmin bool) error {
	if !s.SMTPConfigured() {
		// Per PART 26: silently skip if no SMTP (line 22669)
		return nil
	}

	template := welcomeUserTemplate
	vars := map[string]string{
		"app_name":           s.appName(),
		"app_url":            s.baseURL(),
		"fqdn":               s.fqdn(),
		"recipient_email":    email,
		"recipient_username": username,
		"login_url":          s.baseURL() + "/server/auth/login",
		"profile_url":        s.baseURL() + "/users/profile",
		"admin_email":        s.adminEmail(),
	}

	if isAdmin {
		template = welcomeAdminTemplate
		vars["admin_url"] = s.baseURL() + "/server/admin"
		vars["admin_username"] = username
		vars["project_name"] = "caslink"
	}

	name := "user_welcome"
	if isAdmin {
		name = "admin_welcome"
	}
	subject, body := s.renderEmailTemplate(name, template, vars)

	return s.sendEmail(email, subject, body)
}

// SendTestEmail sends a "[TEST]" prefixed test message to verify the current
// SMTP configuration actually delivers mail, not just that the TCP/protocol
// pre-flight in TestSMTPConnection succeeds. Callers (the admin "Test
// Connection" action) are expected to also write an audit log entry per
// AI.md PART 18 ("prefix test emails with [TEST] and log them").
func (s *EmailService) SendTestEmail(to, appVersion string, requestTimestamp ...string) error {
	if err := s.TestSMTPConnection(); err != nil {
		return err
	}

	vars := map[string]string{
		"app_name":    s.appName(),
		"app_url":     s.baseURL(),
		"fqdn":        s.fqdn(),
		"timestamp":   s.formatTimestamp(time.Now(), requestTimestamp),
		"app_version": appVersion,
		"smtp_host":   s.smtpHost(),
		"smtp_port":   s.smtpPort(),
	}

	subject, body := s.renderEmailTemplate("test", testEmailTemplate, vars)
	subject = "[TEST] " + subject

	return s.sendEmail(to, subject, body)
}

func (s *EmailService) SendDiskLow(email, path string, usedPercent float64, free uint64, threshold int) error {
	if s == nil || !s.SMTPConfigured() || strings.TrimSpace(email) == "" {
		return nil
	}
	fallback, _ := emailtmpl.Email("disk_low")
	vars := map[string]string{
		"app_name": s.appName(), "app_url": s.baseURL(), "fqdn": s.fqdn(),
		"recipient_email": email, "timestamp": s.formatTimestamp(time.Now(), nil),
		"path": path, "used_percent": fmt.Sprintf("%.1f", usedPercent),
		"free": commonformat.Size("en", free), "threshold_percent": strconv.Itoa(threshold),
	}
	subject, body := s.renderEmailTemplate("disk_low", fallback, vars)
	return s.sendEmail(email, subject, body)
}

func (s *EmailService) SendDatabaseError(email string, since time.Time, probeError string) error {
	if s == nil || !s.SMTPConfigured() || strings.TrimSpace(email) == "" {
		return nil
	}
	fallback, _ := emailtmpl.Email("database_error")
	vars := map[string]string{
		"app_name": s.appName(), "app_url": s.baseURL(), "fqdn": s.fqdn(),
		"recipient_email": email, "timestamp": s.formatTimestamp(time.Now(), nil),
		"since": s.formatTimestamp(since, nil), "error": probeError,
	}
	subject, body := s.renderEmailTemplate("database_error", fallback, vars)
	return s.sendEmail(email, subject, body)
}

func (s *EmailService) SendDatabaseRecovered(email string, outage time.Duration, replayed, conflicts int) error {
	if s == nil || !s.SMTPConfigured() || strings.TrimSpace(email) == "" {
		return nil
	}
	fallback, _ := emailtmpl.Email("database_recovered")
	vars := map[string]string{
		"app_name": s.appName(), "app_url": s.baseURL(), "fqdn": s.fqdn(),
		"recipient_email": email, "timestamp": s.formatTimestamp(time.Now(), nil),
		"outage_duration": outage.Round(time.Second).String(),
		"replayed_writes": strconv.Itoa(replayed), "conflicts": strconv.Itoa(conflicts),
	}
	subject, body := s.renderEmailTemplate("database_recovered", fallback, vars)
	return s.sendEmail(email, subject, body)
}

// SendScheduledTaskFailure sends a configured scheduled-task failure email.
func (s *EmailService) SendScheduledTaskFailure(email, event, taskName, taskError string, nextRun time.Time) error {
	if event != "scheduler_error" && event != "backup_failed" && event != "ssl_renewal_failed" {
		return fmt.Errorf("unsupported scheduled failure event %q", event)
	}
	if s == nil || !s.SMTPConfigured() || strings.TrimSpace(email) == "" || !s.notificationEmailEnabled(event) {
		return nil
	}
	fallback, _ := emailtmpl.Email(event)
	vars := map[string]string{
		"app_name": s.appName(), "app_url": s.baseURL(), "fqdn": s.fqdn(),
		"recipient_email": email, "timestamp": s.formatTimestamp(time.Now(), nil),
		"task_name": taskName, "error": taskError,
		"next_run": s.formatTimestamp(nextRun, nil),
		"filename": "not available", "size": "not available",
		"expires_in": "unknown", "expiry_date": "unknown",
		"next_retry": s.formatTimestamp(nextRun, nil),
	}
	subject, body := s.renderEmailTemplate(event, fallback, vars)
	return s.sendEmail(email, subject, body)
}

// SendMaintenanceRecovered notifies the configured admin when maintenance
// exit email is enabled. It reports whether an eligible notice should retry.
func (s *EmailService) SendMaintenanceRecovered(cause string, _ time.Time, recoveredAt time.Time, status string) (retry bool, err error) {
	if s == nil || s.config == nil || !s.config.Server.Maintenance.Notify.OnExit ||
		!s.notificationEmailEnabled("maintenance_recovered") {
		return false, nil
	}
	to := s.adminEmail()
	if to == "" || s.smtpHost() == "" {
		return false, nil
	}
	if !s.SMTPConfigured() {
		return true, errors.New("SMTP is configured but unavailable")
	}
	language := "en"
	if s.config.Server.I18n.DefaultLanguage != "" {
		language = s.config.Server.I18n.DefaultLanguage
	}
	causeLabel := i18n.T(language, "health.maintenance_cause."+cause)
	if causeLabel == "health.maintenance_cause."+cause {
		causeLabel = cause
	}
	statusLabel := i18n.T(language, "health."+status)
	if statusLabel == "health."+status {
		statusLabel = status
	}
	subject, body := s.renderEmailTemplate("maintenance_recovered", "", map[string]string{
		"app_name": s.appName(), "app_url": s.baseURL(), "fqdn": s.fqdn(),
		"cause": causeLabel, "recovered_at": s.formatTimestamp(recoveredAt, nil),
		"status": statusLabel,
	})
	if err := s.sendEmail(to, subject, body); err != nil {
		return true, err
	}
	return false, nil
}

// SendMaintenanceEntered reports the start of maintenance without exposing
// driver errors or connection details that may contain credentials.
func (s *EmailService) SendMaintenanceEntered(reason string, since, enteredAt time.Time) error {
	if s == nil || s.config == nil || !s.config.Server.Maintenance.Notify.OnEnter ||
		!s.notificationEmailEnabled("maintenance_entered") || s.smtpHost() == "" {
		return nil
	}
	if !s.SMTPConfigured() {
		return errors.New("SMTP is configured but unavailable")
	}
	to := s.adminEmail()
	if to == "" {
		return errors.New("contact.admin.email is not configured")
	}
	subject, body := s.renderEmailTemplate("maintenance_entered", "", map[string]string{
		"app_name": s.appName(), "app_url": s.baseURL(), "fqdn": s.fqdn(),
		"reason": reason, "since": s.formatTimestamp(since, nil),
		"timestamp": s.formatTimestamp(enteredAt, nil),
	})
	return s.sendEmail(to, subject, body)
}

// SendSelfHealingExhausted sends the one operator-action notice after retries
// reach the configured limit. The recipient and transport come from config, so
// delivery does not depend on an available database.
func (s *EmailService) SendSelfHealingExhausted(reason string, attempts int, since time.Time) error {
	if s == nil || s.config == nil || !s.notificationEmailEnabled("self_healing_exhausted") || s.smtpHost() == "" {
		return nil
	}
	if !s.SMTPConfigured() {
		return errors.New("SMTP is configured but unavailable")
	}
	to := s.adminEmail()
	if to == "" {
		return errors.New("contact.admin.email is not configured")
	}
	subject, body := s.renderEmailTemplate("self_healing_exhausted", "", map[string]string{
		"app_name": s.appName(), "app_url": s.baseURL(), "fqdn": s.fqdn(),
		"reason": reason, "attempts": strconv.Itoa(attempts), "since": s.formatTimestamp(since, nil),
	})
	if err := s.sendEmail(to, subject, body); err != nil {
		return err
	}
	return nil
}

// SendTemplateTest delivers an administrator-requested preview using the
// selected template and real SMTP, with the required test subject prefix.
func (s *EmailService) SendTemplateTest(to, name, content string, vars map[string]string) (string, error) {
	if err := s.TestSMTPConnection(); err != nil {
		return "", err
	}
	subject, body, err := s.templates.RenderContent(name, content, vars)
	if err != nil {
		return "", err
	}
	subject = "[TEST] " + subject
	if err := s.sendEmail(to, subject, body); err != nil {
		return subject, err
	}
	return subject, nil
}

func (s *EmailService) renderEmailTemplate(name, fallback string, vars map[string]string) (string, string) {
	if s != nil && s.templates != nil {
		if subject, body, err := s.templates.Render(name, vars); err == nil {
			return subject, body
		}
	}
	return renderTemplate(fallback, vars)
}

// sendEmail sends an email via SMTP
func (s *EmailService) sendEmail(to, subject, body string) error {
	return s.sendEmailWithReplyTo(to, subject, body, "")
}

func (s *EmailService) sendEmailWithReplyTo(to, subject, body, replyTo string) error {
	if !s.SMTPConfigured() {
		return errors.New("SMTP is not configured or available")
	}
	if s.fqdn() == "" {
		return fmt.Errorf("email is disabled because the public FQDN is unresolved")
	}
	// Resolve SMTP configuration: env vars take precedence over the
	// config file (per PART 26 line 19316).
	host := s.smtpHost()
	if host == "" {
		host = "localhost"
	}
	port := s.smtpPort()
	username := s.smtpUsername()
	password := s.smtpPassword()
	fromName := s.fromName()
	fromEmail := s.fromEmail()
	if fromEmail == "" {
		return fmt.Errorf("email sender is unavailable because the public FQDN is unresolved")
	}

	message, err := buildMIMEMessage(fromName, fromEmail, to, subject, body, s.fqdn(), replyTo)
	if err != nil {
		return err
	}
	client, secured, err := smtpConnect(host, port, s.smtpTLSMode())
	if err != nil {
		return fmt.Errorf("failed to connect to SMTP server: %w", err)
	}
	defer func() { _ = client.Close() }()
	if username != "" {
		if !secured {
			return errors.New("SMTP authentication refused because TLS is not active")
		}
		if err := client.Auth(smtp.PlainAuth("", username, password, host)); err != nil {
			return fmt.Errorf("SMTP authentication failed: %w", err)
		}
	}
	if err := client.Mail(fromEmail); err != nil {
		return fmt.Errorf("SMTP MAIL FROM failed: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("SMTP recipient rejected: %w", err)
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA failed: %w", err)
	}
	if _, err = writer.Write(message); err != nil {
		_ = writer.Close()
		return fmt.Errorf("SMTP message write failed: %w", err)
	}
	if err = writer.Close(); err != nil {
		return fmt.Errorf("SMTP message rejected: %w", err)
	}
	return client.Quit()
}

func buildMIMEMessage(fromName, fromEmail, to, subject, body, fqdn, replyTo string) ([]byte, error) {
	for label, value := range map[string]string{"recipient": to, "subject": subject, "sender name": fromName, "sender email": fromEmail, "reply-to": replyTo} {
		if strings.ContainsAny(value, "\r\n") {
			return nil, fmt.Errorf("email %s contains a forbidden line break", label)
		}
	}
	toAddress, err := mail.ParseAddress(to)
	if err != nil || toAddress.Name != "" || toAddress.Address != to {
		return nil, errors.New("email recipient must be one valid addr-spec")
	}
	fromAddress, err := mail.ParseAddress(fromEmail)
	if err != nil || fromAddress.Address != fromEmail {
		return nil, errors.New("email sender must be one valid addr-spec")
	}
	if strings.TrimSpace(subject) == "" {
		return nil, errors.New("email subject must not be empty")
	}
	if strings.TrimSpace(body) == "" {
		return nil, errors.New("email plain-text body must not be empty")
	}
	if fqdn == "" || strings.ContainsAny(fqdn, "<>\r\n") {
		return nil, errors.New("email Message-ID domain is invalid")
	}
	from := (&mail.Address{Name: fromName, Address: fromEmail}).String()
	if strings.ContainsAny(from, "\r\n") {
		return nil, errors.New("email sender name contains a forbidden line break")
	}
	randomID := make([]byte, 16)
	if _, err := rand.Read(randomID); err != nil {
		return nil, fmt.Errorf("generate email Message-ID: %w", err)
	}
	boundaryBytes := make([]byte, 18)
	if _, err := rand.Read(boundaryBytes); err != nil {
		return nil, fmt.Errorf("generate MIME boundary: %w", err)
	}
	boundary := "caslink-" + hex.EncodeToString(boundaryBytes)
	var output bytes.Buffer
	subjectHeader := mime.QEncoding.Encode("utf-8", subject)
	if strings.IndexFunc(subject, func(r rune) bool { return r > 127 }) >= 0 {
		words := make([]string, 0, len(subject)/12+1)
		var chunk strings.Builder
		chunkBytes := 0
		flush := func() {
			if chunk.Len() != 0 {
				words = append(words, mime.QEncoding.Encode("utf-8", chunk.String()))
				chunk.Reset()
				chunkBytes = 0
			}
		}
		for _, char := range subject {
			if chunkBytes+len(string(char)) > 15 {
				flush()
			}
			chunk.WriteRune(char)
			chunkBytes += len(string(char))
		}
		flush()
		subjectHeader = strings.Join(words, " ")
	}
	for _, header := range [][2]string{
		{"From", from}, {"To", to}, {"Subject", subjectHeader},
		{"Date", time.Now().Format(time.RFC1123Z)},
		{"Message-ID", "<" + hex.EncodeToString(randomID) + "@" + fqdn + ">"},
		{"MIME-Version", "1.0"}, {"Auto-Submitted", "auto-generated"},
	} {
		if err := writeFoldedHeader(&output, header[0], header[1]); err != nil {
			return nil, err
		}
	}
	if replyTo != "" {
		parsedReply, parseErr := mail.ParseAddress(replyTo)
		if parseErr != nil || parsedReply.Address != replyTo {
			return nil, errors.New("email Reply-To must be one valid addr-spec")
		}
		if err := writeFoldedHeader(&output, "Reply-To", replyTo); err != nil {
			return nil, err
		}
	}
	if err := writeFoldedHeader(&output, "Content-Type", "multipart/alternative; boundary=\""+boundary+"\""); err != nil {
		return nil, err
	}
	output.WriteString("\r\n")
	writer := multipart.NewWriter(&output)
	if err := writer.SetBoundary(boundary); err != nil {
		return nil, fmt.Errorf("set MIME boundary: %w", err)
	}
	writePart := func(contentType, content string) error {
		header := make(textproto.MIMEHeader)
		header.Set("Content-Type", contentType)
		header.Set("Content-Transfer-Encoding", "quoted-printable")
		part, err := writer.CreatePart(header)
		if err != nil {
			return err
		}
		qp := quotedprintable.NewWriter(part)
		if _, err := io.WriteString(qp, strings.ReplaceAll(strings.ReplaceAll(content, "\r\n", "\n"), "\r", "\n")); err != nil {
			_ = qp.Close()
			return err
		}
		return qp.Close()
	}
	if err := writePart("text/plain; charset=UTF-8", body); err != nil {
		return nil, err
	}
	paragraphs := strings.Split(html.EscapeString(body), "\n")
	if err := writePart("text/html; charset=UTF-8", "<!doctype html><html><body><p>"+strings.Join(paragraphs, "<br>")+"</p></body></html>"); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	normalized := bytes.ReplaceAll(output.Bytes(), []byte("\r\n"), []byte("\n"))
	normalized = bytes.ReplaceAll(normalized, []byte("\r"), []byte("\n"))
	return bytes.ReplaceAll(normalized, []byte("\n"), []byte("\r\n")), nil
}

func writeFoldedHeader(output *bytes.Buffer, name, value string) error {
	if strings.ContainsAny(name+value, "\r\n") {
		return errors.New("email header contains a forbidden line break")
	}
	words := strings.Fields(value)
	line := name + ":"
	for _, word := range words {
		separator := " "
		if line == name+":" {
			separator = " "
		}
		if len(line)+len(separator)+len(word) > 78 && line != name+":" {
			output.WriteString(line + "\r\n\t")
			line = word
		} else {
			line += separator + word
		}
		if len(line) > 998 {
			return fmt.Errorf("email %s header exceeds the 998-octet limit", name)
		}
	}
	output.WriteString(line + "\r\n")
	return nil
}

// SendBillingNotice sends a translated billing lifecycle message without
// exposing processor credentials or payment details.
func (s *EmailService) SendBillingNotice(to, locale, event, reference string) error {
	supported := false
	for _, language := range i18n.SupportedLanguages() {
		if locale == language {
			supported = true
			break
		}
	}
	if !supported {
		locale = "en"
	}
	key := "billing.notice." + event
	message := i18n.T(locale, key)
	if message == key {
		message = i18n.T("en", "billing.notice.general")
	}
	return s.sendEmail(to, i18n.T(locale, "billing.notice_subject"), message+"\n\n"+i18n.T(locale, "billing.notice_reference")+": "+stripHeaderCRLF(reference))
}

// SendContactReport delivers a plain-text public report with the submitter's
// address limited to Reply-To; the service sender remains the From address.
func (s *EmailService) SendContactReport(to, replyTo, subject, body string) error {
	if s.fqdn() == "" {
		return fmt.Errorf("email is disabled because the public FQDN is unresolved")
	}
	if !s.SMTPConfigured() {
		return fmt.Errorf("SMTP is not configured")
	}
	appName := "Caslink"
	if s.config != nil && strings.TrimSpace(s.config.Server.Branding.Title) != "" {
		appName = s.config.Server.Branding.Title
	}
	return s.sendEmailWithReplyTo(to, "["+appName+" contact] "+subject, body, replyTo)
}

// SendEncryptedSecurityReport forwards only encrypted report content. AES
// fallback payloads are explicitly identified so maintainers know they need
// the server encryption key to decrypt them.
func (s *EmailService) SendEncryptedSecurityReport(to, trackingID, algorithm, encryptedBody string) error {
	if !s.SMTPConfigured() {
		return fmt.Errorf("SMTP is not configured")
	}
	trackingID = stripHeaderCRLF(trackingID)
	var instructions string
	switch algorithm {
	case "pgp":
		instructions = "This report is OpenPGP encrypted to a registered security recipient.\nEncrypted report payload (ASCII armored):\n"
	case "aes-256-gcm":
		instructions = "This report is AES-256-GCM encrypted with the server encryption key. Do not forward this message. An authenticated server admin must decrypt it using the configured server encryption key.\nEncrypted report payload (base64):\n"
	default:
		return fmt.Errorf("unsupported security report encryption algorithm")
	}
	return s.sendEmail(to, "Encrypted security report "+trackingID, instructions+"Tracking ID: "+trackingID+"\n"+encryptedBody)
}

// SendSecurityReportAcknowledgment sends only a tracking ID and status link.
func (s *EmailService) SendSecurityReportAcknowledgment(to, trackingID, statusURL string) error {
	if !s.SMTPConfigured() {
		return fmt.Errorf("SMTP is not configured")
	}
	return s.sendEmail(to, "Security report received", "Your report was received.\nTracking ID: "+stripHeaderCRLF(trackingID)+"\nStatus: "+stripHeaderCRLF(statusURL))
}

// SendEncryptedSecurityReportAcknowledgment sends only a PGP-encrypted
// tracking identifier and status URL to a researcher who supplied a key.
func (s *EmailService) SendEncryptedSecurityReportAcknowledgment(to, encryptedPayload string) error {
	if !s.SMTPConfigured() {
		return fmt.Errorf("SMTP is not configured")
	}
	return s.sendEmail(to, "Encrypted security report acknowledgment", "Your report was received. The tracking identifier and status URL are encrypted to your OpenPGP key.\nEncrypted acknowledgment (ASCII armored):\n"+encryptedPayload)
}

// SendSecurityStatusUpdate sends a minimal state notice with no report content.
func (s *EmailService) SendSecurityStatusUpdate(to, trackingID, status string) error {
	if !s.SMTPConfigured() {
		return fmt.Errorf("SMTP is not configured")
	}
	return s.sendEmail(to, "Security report status updated", "The status of security report "+stripHeaderCRLF(trackingID)+" is now "+stripHeaderCRLF(status)+".")
}

// SendSecurityCVENotice sends a minimal CVE assignment notice without report content.
func (s *EmailService) SendSecurityCVENotice(to, trackingID, status, cveID string) error {
	if !s.SMTPConfigured() {
		return fmt.Errorf("SMTP is not configured")
	}
	trackingID = stripHeaderCRLF(trackingID)
	status = stripHeaderCRLF(status)
	cveID = stripHeaderCRLF(cveID)
	body := "Security report " + trackingID + " is now " + status + ". Assigned CVE: " + cveID + "."
	return s.sendEmail(to, "CVE assigned for security report "+trackingID, body)
}

// SendEncryptedResearcherUpdate sends a researcher-authored reply only as an
// OpenPGP-encrypted payload addressed to that researcher's supplied public key.
func (s *EmailService) SendEncryptedResearcherUpdate(to, trackingID, encryptedBody string) error {
	if !s.SMTPConfigured() {
		return fmt.Errorf("SMTP is not configured")
	}
	body := "The project maintainer sent an encrypted update for security report " + stripHeaderCRLF(trackingID) + ".\n\n" + encryptedBody
	return s.sendEmail(to, "Encrypted security report update "+stripHeaderCRLF(trackingID), body)
}

// renderTemplate renders an email template with variables
// Per PART 26 line 22798-22802: Subject line, separator, body with {variable} syntax
func renderTemplate(template string, vars map[string]string) (subject, body string) {
	// Split template into subject and body
	parts := strings.SplitN(template, "---", 2)
	if len(parts) != 2 {
		return "Email", template
	}

	// Extract subject (remove "Subject: " prefix)
	subject = strings.TrimSpace(strings.TrimPrefix(parts[0], "Subject:"))
	body = strings.TrimSpace(parts[1])
	if vars["admin_email"] == "" {
		lines := strings.Split(body, "\n")
		kept := lines[:0]
		for _, line := range lines {
			if !strings.Contains(line, "{admin_email}") {
				kept = append(kept, line)
			}
		}
		body = strings.Join(kept, "\n")
	}

	// Replace variables in both subject and body
	for key, value := range vars {
		placeholder := "{" + key + "}"
		subject = strings.ReplaceAll(subject, placeholder, value)
		body = strings.ReplaceAll(body, placeholder, value)
	}

	return subject, body
}
