package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func validContactSettingsForTest() adminContactSettings {
	settings := adminContactSettings{
		AdminEmail: "admin@example.test", SecurityEmail: "security@example.test",
		AbuseEmail: "abuse@example.test", GeneralEmail: "", PostmasterEmail: "postmaster@example.test",
		DPOName: "Privacy Office", DPOEmail: "privacy@example.test",
		Webhooks: make(map[string]map[string]string, len(adminContactRoles)),
	}
	for _, role := range adminContactRoles {
		settings.Webhooks[role] = map[string]string{"telegram": "", "discord": "", "slack": "", "generic": ""}
	}
	return settings
}

func TestValidAdminContactSettingsRequiresSecureCanonicalEndpoints(t *testing.T) {
	settings := validContactSettingsForTest()
	settings.Webhooks["admin"]["generic"] = "https://hooks.example.test/path"
	if !validAdminContactSettings(settings) {
		t.Fatal("valid contact settings were rejected")
	}
	settings.Webhooks["admin"]["generic"] = "http://hooks.example.test/path"
	if validAdminContactSettings(settings) {
		t.Fatal("insecure generic webhook URL was accepted")
	}
	settings = validContactSettingsForTest()
	settings.Webhooks["other"] = map[string]string{}
	if validAdminContactSettings(settings) {
		t.Fatal("unknown webhook role was accepted")
	}
	settings = validContactSettingsForTest()
	delete(settings.Webhooks["admin"], "generic")
	settings.Webhooks["admin"]["unknown"] = ""
	if validAdminContactSettings(settings) {
		t.Fatal("unknown webhook transport was accepted")
	}
}

func TestAPIAdminContactSettingsUsesCanonicalKeysAndRejectsUnknownKeys(t *testing.T) {
	h := &AdminHandler{cfg: config.DefaultConfig()}
	get := httptest.NewRecorder()
	h.APIAdminContactSettings(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/contact", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"contact.admin.email"`) || strings.Contains(get.Body.String(), "secret") {
		t.Fatalf("contact settings GET = status %d, body %s", get.Code, get.Body.String())
	}

	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/contact", strings.NewReader(`{"contact.unknown.email":"x@example.test"}`))
	patch.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminContactSettings(response, patch)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown contact key status = %d, body %s", response.Code, response.Body.String())
	}

	patch = httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/contact", strings.NewReader(`{"contact.admin.email":null}`))
	response = httptest.NewRecorder()
	h.APIAdminContactSettings(response, patch)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("null contact value status = %d, body %s", response.Code, response.Body.String())
	}
}

func TestSettingsFromAPIValuesPreservesWebhookTransportKeys(t *testing.T) {
	values := contactSettingsAPIValues(validContactSettingsForTest())
	values["contact.security.webhooks.telegram"] = "https://api.telegram.org/bot/token/sendMessage?chat_id=1"
	settings := settingsFromAPIValues(values)
	if settings.Webhooks["security"]["telegram"] == "" || !validAdminContactSettings(settings) {
		t.Fatalf("canonical webhook key was not mapped: %+v", settings)
	}
}

func TestPersistContactSettingsWritesServerConfigAndRuntimeValues(t *testing.T) {
	configDir := t.TempDir()
	h := &AdminHandler{cfg: config.DefaultConfig(), configDir: configDir, store: newSchemaTestStore(t)}
	settings := h.contactSettings()
	settings.GeneralEmail = "general@example.test"
	settings.Webhooks["admin"]["generic"] = "https://hooks.example.test/notify"
	if err := h.persistContactSettings(settings, "test-admin"); err != nil {
		t.Fatalf("persist contact settings: %v", err)
	}
	if h.cfg.Server.Contact.General.Email != settings.GeneralEmail || h.cfg.Server.Contact.Admin.WebhooksGeneric != settings.Webhooks["admin"]["generic"] {
		t.Fatalf("runtime contact settings were not updated: %+v", h.cfg.Server.Contact)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil || !strings.Contains(string(data), "contact:") || !strings.Contains(string(data), "general@example.test") || strings.Contains(string(data), "https://hooks.example.test/notify") {
		t.Fatalf("non-secret contact settings were not saved safely in server.yml: err=%v data=%s", err, data)
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil || !strings.Contains(string(secretData), "https://hooks.example.test/notify") || !strings.Contains(string(secretData), "contact:") {
		t.Fatalf("webhook URL was not saved in secrets.yml: err=%v data=%s", err, secretData)
	}
}

func TestContactSettingsContentUsesSeparateCSRFTestForms(t *testing.T) {
	settings := validContactSettingsForTest()
	content := string(contactSettingsContent("en", settings, "csrf<&"))
	for _, required := range []string{
		`id="contact-test-admin" method="POST" action="test"`,
		`name="role" value="security"`,
		`form="contact-test-general"`,
		`value="csrf&lt;&amp;"`,
	} {
		if !strings.Contains(content, required) {
			t.Errorf("contact settings content is missing %q", required)
		}
	}
}

func TestContactSettingsContentSanitizesPublicViewValues(t *testing.T) {
	settings := validContactSettingsForTest()
	settings.Webhooks["admin"]["generic"] = "https://hooks.example.test/?token=qzcontact123&keep=yes"
	settings.DPOName = "Office at 192.168.1.8 /home/operator"
	content := string(contactSettingsContent("en", settings, "csrf"))
	for _, forbidden := range []string{"qzcontact123", "192.168.1.8", "/home/operator"} {
		if strings.Contains(content, forbidden) {
			t.Errorf("contact settings page exposed %q", forbidden)
		}
	}
	if !strings.Contains(content, "https://hooks.example.test/?") || !strings.Contains(content, "keep=yes") || !strings.Contains(content, "[redacted]") {
		t.Fatalf("contact settings omitted safe context or redaction markers")
	}
}

func TestAdminContactSettingsPreservesRedactedWebhookQueryOnUnchangedFormPost(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	stored := "https://hooks.example.test/?token=qzcontact123"
	h.cfg.Server.Contact.Admin.WebhooksGeneric = stored
	request := httptest.NewRequest(http.MethodPost, "/server/admin/contact", strings.NewReader("contact.admin.webhooks_generic=https%3A%2F%2Fhooks.example.test%2F"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminContactSettings(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("save contact settings status = %d: %s", response.Code, response.Body.String())
	}
	if got := h.cfg.Server.Contact.Admin.WebhooksGeneric; got != stored {
		t.Fatalf("unchanged redacted webhook URL = %q, want saved URL preserved", got)
	}
}

func TestAPIAdminContactSettingsPreservesRedactedWebhookURLOnUnchangedPatch(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	stored := "https://hooks.example.test/?token=qzcontact123"
	h.cfg.Server.Contact.Admin.WebhooksGeneric = stored
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/contact", strings.NewReader(`{"contact.admin.webhooks.generic":"https://hooks.example.test/"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.APIAdminContactSettings(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("API contact settings patch status = %d: %s", response.Code, response.Body.String())
	}
	if got := h.cfg.Server.Contact.Admin.WebhooksGeneric; got != stored {
		t.Fatalf("unchanged redacted webhook URL = %q, want saved URL preserved", got)
	}
}
