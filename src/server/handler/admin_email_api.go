package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
)

type adminEmailAPISettings struct {
	SMTP struct {
		Host string `json:"host"`
		Port int    `json:"port"`
		User string `json:"user"`
		TLS  struct {
			Mode string `json:"mode"`
		} `json:"tls"`
	} `json:"smtp"`
	From struct {
		Name    string `json:"name"`
		Address string `json:"address"`
	} `json:"from"`
	Available          bool `json:"available"`
	PasswordConfigured bool `json:"password_configured"`
}

func (h *AdminHandler) APIAdminEmailTest(w http.ResponseWriter, r *http.Request) {
	record, ok := getBearerFromRequest(r)
	if !ok || record == nil || !strings.EqualFold(record.OwnerType, "admin") || h.store == nil {
		jsonAdminErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authenticated administrator not found.")
		return
	}
	var admin service.Admin
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := h.store.UsersDB.QueryRowContext(ctx, `SELECT id, username, email FROM admins WHERE id=?`, record.OwnerID).Scan(&admin.ID, &admin.Username, &admin.Email); err != nil {
		jsonAdminErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authenticated administrator not found.")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid email test request.")
		return
	}
	fields := map[string]json.RawMessage{}
	if len(strings.TrimSpace(string(data))) != 0 && (json.Unmarshal(data, &fields) != nil || fields == nil) {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Invalid email test request.")
		return
	}
	for key := range fields {
		if key != "recipient" {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_FIELD", "Unknown email test field.")
			return
		}
	}
	recipient := ""
	if raw, exists := fields["recipient"]; exists && json.Unmarshal(raw, &recipient) != nil {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_FIELD", "Recipient must be a string.")
		return
	}
	recipient = strings.TrimSpace(recipient)
	if recipient == "" {
		var err error
		recipient, err = h.adminNotificationEmail(r.Context(), admin.ID)
		if err != nil || recipient == "" {
			recipient = admin.Email
		}
	}
	address, err := mail.ParseAddress(recipient)
	if recipient == "" || err != nil || address.Address != recipient {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "RECIPIENT_REQUIRED", "A valid email recipient is required.")
		return
	}
	emailService := service.NewEmailService(h.cfg)
	if emailService == nil || !emailService.SMTPConfigured() {
		jsonAdminErr(w, http.StatusBadGateway, "EMAIL_DELIVERY_FAILED", "Email delivery is unavailable.")
		return
	}
	masked := maskEmailForAudit(recipient)
	response := map[string]any{"ok": true, "data": map[string]any{"queued": true, "recipient": masked}}
	if err := writeIndentedJSON(w, http.StatusAccepted, response); err != nil {
		return
	}
	backgroundRequest := r.Clone(context.Background())
	timestamp := requestTimestamp(r, time.Now())
	go func() {
		if err := emailService.SendTestEmail(recipient, h.version, timestamp); err != nil {
			h.recordAudit(backgroundRequest, &admin.ID, "admin.email.test_failed", "config/email", "recipient="+masked)
			return
		}
		h.recordAudit(backgroundRequest, &admin.ID, "admin.email.test_sent", "config/email", "recipient="+masked)
	}()
}

func (h *AdminHandler) APIAdminEmailSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		settings := adminEmailAPISettings{}
		email := h.cfg.Server.Notifications.Email
		settings.SMTP.Host = email.SMTP.Host
		settings.SMTP.Port = email.SMTP.Port
		settings.SMTP.User = email.SMTP.Username
		settings.SMTP.TLS.Mode = email.SMTP.TLS
		settings.From.Name = email.From.Name
		settings.From.Address = email.From.Email
		if settings.SMTP.TLS.Mode == "" {
			settings.SMTP.TLS.Mode = "auto"
		}
		if settings.SMTP.Port == 0 {
			settings.SMTP.Port = 587
		}
		settings.Available = h.emailService != nil && h.emailService.SMTPConfigured()
		password, found, err := config.GetSecretValue(h.configDir, "notify.email.smtp.password")
		settings.PasswordConfigured = err == nil && found && password != ""
		jsonAdminOK(w, settings)
		return
	}
	if r.Method != http.MethodPatch {
		jsonAdminErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	var body map[string]json.RawMessage
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF || body == nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", "Request body must be a JSON object.")
		return
	}
	allowed := map[string]bool{"smtp": true, "from": true}
	for key := range body {
		if !allowed[key] {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_FIELD", "Unknown email setting.")
			return
		}
	}
	values := map[string]any{}
	passwordSet, clearPassword := false, false
	password := ""
	if raw, ok := body["smtp"]; ok {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields == nil {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_VALUE", "SMTP settings must be an object.")
			return
		}
		for key, value := range fields {
			switch key {
			case "host", "user":
				var text string
				if json.Unmarshal(value, &text) != nil {
					jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_VALUE", "SMTP text settings must be strings.")
					return
				}
				values["notify.email.smtp."+key] = strings.TrimSpace(text)
			case "port":
				var port int
				if json.Unmarshal(value, &port) != nil || port < 1 || port > 65535 {
					jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_VALUE", "SMTP port must be between 1 and 65535.")
					return
				}
				values["notify.email.smtp.port"] = port
			case "tls":
				var transport struct {
					Mode string `json:"mode"`
				}
				if json.Unmarshal(value, &transport) != nil || (transport.Mode != "auto" && transport.Mode != "starttls" && transport.Mode != "tls" && transport.Mode != "none") {
					jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_VALUE", "SMTP TLS mode is invalid.")
					return
				}
				values["notify.email.smtp.tls.mode"] = transport.Mode
			case "password":
				passwordSet = true
				if string(value) == "null" {
					clearPassword = true
					break
				}
				if json.Unmarshal(value, &password) != nil {
					jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_VALUE", "SMTP password must be a string or null.")
					return
				}
			default:
				jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_FIELD", "Unknown SMTP setting.")
				return
			}
		}
	}
	if raw, ok := body["from"]; ok {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields == nil {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_VALUE", "Sender settings must be an object.")
			return
		}
		for key, value := range fields {
			var text string
			if json.Unmarshal(value, &text) != nil {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_VALUE", "Sender settings must be strings.")
				return
			}
			switch key {
			case "name":
				values["notify.email.from.name"] = text
			case "address":
				address, err := mail.ParseAddress(text)
				if err != nil || address.Address != text || !strings.Contains(text, "@") {
					jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_VALUE", "Sender email must be a valid email address.")
					return
				}
				values["notify.email.from.address"] = text
			default:
				jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_FIELD", "Unknown sender setting.")
				return
			}
		}
	}
	if len(values) > 0 {
		if err := config.SetDropInValues(h.configDir, "notifications.yml", values); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save email settings.")
			return
		}
	}
	for key, value := range values {
		if err := h.store.SetConfigValue(key, strings.TrimSpace(toConfigString(value)), "api"); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save email settings.")
			return
		}
	}
	if passwordSet && (clearPassword || password != "") {
		if clearPassword {
			password = ""
		}
		if err := config.SetSecretValue(h.configDir, "notify.email.smtp.password", password); err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", "Unable to save email settings.")
			return
		}
		h.cfg.Server.Notifications.Email.SMTP.Password = password
	}
	updated := h.cfg.Server.Notifications.Email
	if host, ok := values["notify.email.smtp.host"].(string); ok {
		updated.SMTP.Host = host
	}
	if port, ok := values["notify.email.smtp.port"].(int); ok {
		updated.SMTP.Port = port
	}
	if username, ok := values["notify.email.smtp.user"].(string); ok {
		updated.SMTP.Username = username
	}
	if tls, ok := values["notify.email.smtp.tls.mode"].(string); ok {
		updated.SMTP.TLS = tls
	}
	if name, ok := values["notify.email.from.name"].(string); ok {
		updated.From.Name = name
	}
	if email, ok := values["notify.email.from.address"].(string); ok {
		updated.From.Email = email
	}
	h.cfg.Server.Notifications.Email = updated
	if h.emailService != nil {
		h.emailService.RefreshSMTPStatus()
	}
	jsonAdminOK(w, map[string]any{"smtp": map[string]any{"host": updated.SMTP.Host, "port": updated.SMTP.Port, "user": updated.SMTP.Username, "tls": map[string]string{"mode": updated.SMTP.TLS}}, "from": map[string]string{"name": updated.From.Name, "address": updated.From.Email}, "available": h.emailService != nil && h.emailService.SMTPConfigured(), "password_configured": updated.SMTP.Password != ""})
}

func toConfigString(value any) string {
	switch v := value.(type) {
	case int:
		return strconv.Itoa(v)
	case string:
		return v
	default:
		return ""
	}
}
