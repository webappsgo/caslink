package handler

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/notify"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
	_ "modernc.org/sqlite"
)

func TestAPIContactReviewFlowDeliversOneConfiguredEmail(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for local SMTP sink: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SMTP_HOST", host)
	t.Setenv("SMTP_PORT", port)
	t.Setenv("SMTP_TLS", "none")
	t.Setenv("SMTP_FROM_EMAIL", "reports@caslink.test")
	t.Setenv("SMTP_FROM_NAME", "Caslink")

	mailReceived := make(chan string, 1)
	smtpFailure := make(chan error, 2)
	go func() {
		for range 2 {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				smtpFailure <- acceptErr
				return
			}
			message, serveErr := serveHandlerTestSMTP(conn)
			_ = conn.Close()
			if serveErr != nil {
				smtpFailure <- serveErr
				return
			}
			if message != "" {
				mailReceived <- message
			}
		}
	}()

	cfg := config.DefaultConfig()
	cfg.Server.Mode = "development"
	cfg.Server.Domains = []string{"caslink.test"}
	cfg.Server.Pages.Contact.Enabled = true
	cfg.Server.Pages.Contact.Antispam.MinFillSeconds = 0
	cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds = 2
	cfg.Server.Contact.DPO.Email = "privacy@caslink.test"
	cfg.Server.Contact.General.WebhooksGeneric = "https://hooks.example.test/contact"
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatalf("load templates: %v", err)
	}
	h := NewPagesHandler(cfg, renderer, "test", "2026-11-29", "", nil)
	h.SetSecurityStorage(newSchemaTestStore(t), []byte("contact-flow-test-installation-secret"))
	h.emailService = service.NewEmailService(cfg)
	webhookDB, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "webhook.db"))
	if err != nil {
		t.Fatalf("open webhook queue database: %v", err)
	}
	t.Cleanup(func() { _ = webhookDB.Close() })
	h.webhookDispatcher, err = notify.NewWebhookDispatcher(webhookDB, cfg, t.TempDir(), "test")
	if err != nil {
		t.Fatalf("create webhook dispatcher: %v", err)
	}
	if !h.emailService.SMTPConfigured() {
		t.Fatal("local SMTP sink was not available after email service initialization")
	}

	formResponse := httptest.NewRecorder()
	h.APIContactForm(formResponse, httptest.NewRequest(http.MethodGet, "/api/v1/server/contact", nil))
	if formResponse.Code != http.StatusOK {
		t.Fatalf("contact form status=%d", formResponse.Code)
	}
	var form struct {
		OK   bool `json:"ok"`
		Data struct {
			FormToken string `json:"form_token"`
			Captcha   struct {
				Provider string `json:"provider"`
				ID       string `json:"captcha_id"`
				Question string `json:"question"`
			} `json:"captcha"`
		} `json:"data"`
	}
	if err := json.Unmarshal(formResponse.Body.Bytes(), &form); err != nil {
		t.Fatalf("decode contact form: %v", err)
	}
	if !form.OK || form.Data.FormToken == "" || form.Data.Captcha.Provider != "simple" || form.Data.Captcha.ID == "" {
		t.Fatal("contact form omitted its form token or simple captcha")
	}
	answer := handlerCaptchaAnswer(t, form.Data.Captcha.Question)
	fields := url.Values{
		"name":           {"Test Privacy Request"},
		"email":          {"requester@example.test"},
		"type":           {"privacy"},
		"request_kind":   {"access"},
		"subject":        {"Privacy access request"},
		"message":        {"Please provide the information held for this test."},
		"form_token":     {form.Data.FormToken},
		"captcha_id":     {form.Data.Captcha.ID},
		"captcha_answer": {answer},
	}
	firstResponse := httptest.NewRecorder()
	firstRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(contactJSON(t, fields)))
	firstRequest.Header.Set("Content-Type", "application/json")
	h.APIContact(firstResponse, firstRequest)
	if firstResponse.Code != http.StatusOK {
		t.Fatalf("first contact step status=%d", firstResponse.Code)
	}
	var review struct {
		OK   bool `json:"ok"`
		Data struct {
			Review struct {
				Type    string `json:"type"`
				Email   string `json:"email"`
				Subject string `json:"subject"`
			} `json:"review"`
			ReviewToken      string `json:"review_token"`
			FormToken        string `json:"form_token"`
			ConfirmAfterSecs int    `json:"confirm_after_seconds"`
			Sent             *bool  `json:"sent"`
		} `json:"data"`
	}
	if err := json.Unmarshal(firstResponse.Body.Bytes(), &review); err != nil {
		t.Fatalf("decode contact review: %v", err)
	}
	if !review.OK || review.Data.Review.Type != "privacy" || review.Data.Review.Email != fields.Get("email") || review.Data.Review.Subject != fields.Get("subject") || review.Data.ReviewToken == "" || review.Data.FormToken == "" || review.Data.Sent != nil {
		t.Fatal("first contact step did not return an undelivered review")
	}
	select {
	case message := <-mailReceived:
		if message != "" {
			t.Fatal("first contact step delivered a message")
		}
	default:
	}

	if review.Data.ConfirmAfterSecs < 0 || review.Data.ConfirmAfterSecs > 30 {
		t.Fatalf("unexpected contact confirmation delay %d seconds", review.Data.ConfirmAfterSecs)
	}
	time.Sleep(time.Duration(review.Data.ConfirmAfterSecs+1) * time.Second)
	fields.Del("captcha_id")
	fields.Del("captcha_answer")
	fields.Set("form_token", review.Data.FormToken)
	fields.Set("step", "confirm")
	fields.Set("review_token", review.Data.ReviewToken)
	fields.Set("confirmed", "on")
	confirmResponse := httptest.NewRecorder()
	confirmRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(contactJSON(t, fields)))
	confirmRequest.Header.Set("Content-Type", "application/json")
	h.APIContact(confirmResponse, confirmRequest)
	if confirmResponse.Code != http.StatusOK {
		t.Fatalf("contact confirmation status=%d", confirmResponse.Code)
	}
	var completed struct {
		OK   bool `json:"ok"`
		Data struct {
			Sent bool `json:"sent"`
		} `json:"data"`
	}
	if err := json.Unmarshal(confirmResponse.Body.Bytes(), &completed); err != nil {
		t.Fatalf("decode contact completion: %v", err)
	}
	if !completed.OK || !completed.Data.Sent {
		t.Fatal("confirmed contact request did not report delivery")
	}
	select {
	case smtpErr := <-smtpFailure:
		t.Fatalf("local SMTP sink failed: %v", smtpErr)
	case message := <-mailReceived:
		parsedMessage, parseErr := mail.ReadMessage(strings.NewReader(message))
		if parseErr != nil {
			t.Fatalf("parse delivered message headers: %v", parseErr)
		}
		from, fromErr := mail.ParseAddress(parsedMessage.Header.Get("From"))
		checks := []bool{
			fromErr == nil && from.Address == "reports@caslink.test",
			parsedMessage.Header.Get("Reply-To") == "requester@example.test",
			parsedMessage.Header.Get("To") == "privacy@caslink.test",
			strings.Contains(parsedMessage.Header.Get("Subject"), "[Caslink contact] Privacy access request"),
			strings.Contains(message, "Request kind: access"),
		}
		for _, matched := range checks {
			if !matched {
				t.Fatalf("contact delivery omitted an expected envelope or content field: matches=%v", checks)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("confirmed contact request did not deliver a message to the local SMTP sink")
	}
	var webhookPayload []byte
	if err := webhookDB.QueryRow(`SELECT payload FROM webhook_deliveries WHERE role = 'general'`).Scan(&webhookPayload); err != nil {
		t.Fatalf("load contact webhook summary: %v", err)
	}
	for _, sensitive := range []string{"requester@example.test", "Test Privacy Request", "Privacy access request", "Please provide the information held for this test."} {
		if strings.Contains(string(webhookPayload), sensitive) {
			t.Fatalf("contact webhook exposed submitted data %q: %s", sensitive, webhookPayload)
		}
	}
}

func TestContactSMTPFailureReleasesDuplicateReservation(t *testing.T) {
	t.Setenv("SMTP_HOST", "127.0.0.1")
	t.Setenv("SMTP_PORT", "1")
	t.Setenv("SMTP_TLS", "none")
	t.Setenv("SMTP_USERNAME", "")
	t.Setenv("SMTP_PASSWORD", "")
	t.Setenv("SMTP_FROM_EMAIL", "reports@caslink.test")
	t.Setenv("SMTP_FROM_NAME", "Caslink")
	cfg := config.DefaultConfig()
	cfg.Server.Mode = "development"
	cfg.Server.FQDN = "caslink.test"
	cfg.Server.Domains = []string{"caslink.test"}
	cfg.Server.Pages.Contact.Enabled = true
	cfg.Server.Pages.Contact.Antispam.MinFillSeconds = 0
	cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds = 1
	cfg.Server.Contact.DPO.Email = "privacy@caslink.test"
	renderer, err := tmpl.New()
	if err != nil {
		t.Fatalf("load templates: %v", err)
	}
	h := NewPagesHandler(cfg, renderer, "test", "2026-11-29", "", nil)
	h.SetSecurityStorage(newSchemaTestStore(t), []byte("contact-failed-delivery-installation-secret"))
	h.emailService = service.NewEmailService(cfg)
	if h.emailService.SMTPConfigured() {
		t.Fatal("unavailable SMTP endpoint unexpectedly passed its readiness check")
	}

	formResponse := httptest.NewRecorder()
	h.APIContactForm(formResponse, httptest.NewRequest(http.MethodGet, "/api/v1/server/contact", nil))
	var form struct {
		Data struct {
			FormToken string `json:"form_token"`
			Captcha   struct {
				ID       string `json:"captcha_id"`
				Question string `json:"question"`
			} `json:"captcha"`
		} `json:"data"`
	}
	if err := json.Unmarshal(formResponse.Body.Bytes(), &form); err != nil {
		t.Fatalf("decode contact form: %v", err)
	}
	time.Sleep(3 * time.Second)
	fields := url.Values{
		"name": {"Test Privacy Request"}, "email": {"retry@example.test"},
		"type": {"privacy"}, "request_kind": {"access"},
		"subject": {"Retry after delivery failure"}, "message": {"Retry this report after SMTP recovers."},
		"form_token": {form.Data.FormToken}, "captcha_id": {form.Data.Captcha.ID},
		"captcha_answer": {handlerCaptchaAnswer(t, form.Data.Captcha.Question)},
	}
	submit := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(contactJSON(t, fields)))
	request.Header.Set("Content-Type", "application/json")
	h.APIContact(submit, request)
	if submit.Code != http.StatusOK {
		t.Fatalf("contact submit status=%d: %s", submit.Code, submit.Body.String())
	}
	var review struct {
		Data struct {
			ReviewToken string `json:"review_token"`
			FormToken   string `json:"form_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(submit.Body.Bytes(), &review); err != nil {
		t.Fatalf("decode contact review: %v", err)
	}
	time.Sleep(2 * time.Second)
	fields.Del("captcha_id")
	fields.Del("captcha_answer")
	fields.Set("step", "confirm")
	fields.Set("confirmed", "on")
	fields.Set("review_token", review.Data.ReviewToken)
	fields.Set("form_token", review.Data.FormToken)
	confirm := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(contactJSON(t, fields)))
	request.Header.Set("Content-Type", "application/json")
	h.APIContact(confirm, request)
	if confirm.Code != http.StatusServiceUnavailable {
		t.Fatalf("confirmation status=%d, want unavailable SMTP response: %s", confirm.Code, confirm.Body.String())
	}
	key := contactDuplicateKey(map[string]string{
		"email": fields.Get("email"), "subject": fields.Get("subject"), "message": fields.Get("message"),
	})
	if _, exists := h.contactDuplicates[key]; exists {
		t.Fatal("failed SMTP delivery retained the duplicate reservation and would suppress a retry")
	}
}

func contactJSON(t *testing.T, fields url.Values) string {
	t.Helper()
	payload := make(map[string]any, len(fields))
	for key, values := range fields {
		payload[key] = values[0]
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("encode contact JSON: %v", err)
	}
	return string(body)
}

func handlerCaptchaAnswer(t *testing.T, question string) string {
	t.Helper()
	match := regexp.MustCompile(`(\d+)\s*([+-])\s*(\d+)`).FindStringSubmatch(question)
	if len(match) != 4 {
		t.Fatalf("unexpected simple captcha question format %q", question)
	}
	left, err := strconv.Atoi(match[1])
	if err != nil {
		t.Fatal(err)
	}
	right, err := strconv.Atoi(match[3])
	if err != nil {
		t.Fatal(err)
	}
	if match[2] == "-" {
		return strconv.Itoa(left - right)
	}
	return strconv.Itoa(left + right)
}

func serveHandlerTestSMTP(conn net.Conn) (string, error) {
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
