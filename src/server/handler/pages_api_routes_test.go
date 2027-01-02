package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/server/service"
)

func apiResponseDataJSON(t *testing.T, w *httptest.ResponseRecorder) []byte {
	t.Helper()
	data, err := json.Marshal(decodeAPIResponse(t, w).Data)
	if err != nil {
		t.Fatalf("encode API data: %v", err)
	}
	return data
}

func TestPublicSecurityPagesAndAPIs(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Domains = []string{"example.com", "example.test"}
	h.cfg.Server.Contact.Security.Email = "security@example.test"
	h.cfg.Server.Contact.General.Email = "contact@example.test"
	h.cfg.Server.Contact.DPO.Name = "Privacy Officer"
	h.cfg.Server.Pages.Contact.Enabled = true
	h.SetSecurityStorage(newSchemaTestStore(t), []byte("pages-api-security-test-secret"))

	for name, handler := range map[string]http.HandlerFunc{
		"overview": h.Security, "policy": h.SecurityPolicy, "thanks": h.SecurityThanks,
		"DPO": h.DPO,
	} {
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest(http.MethodGet, "https://example.test/server/security", nil))
		if w.Code != http.StatusOK {
			t.Errorf("%s page status = %d, want 200: %s", name, w.Code, w.Body.String())
		}
	}

	security := httptest.NewRecorder()
	h.APISecurity(security, httptest.NewRequest(http.MethodGet, "https://example.com/api/v1/server/security", nil))
	if security.Code != http.StatusOK {
		t.Fatalf("security API status = %d: %s", security.Code, security.Body.String())
	}
	var securityData struct {
		Contacts []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"contacts"`
		PGP map[string]any `json:"pgp"`
	}
	if err := json.Unmarshal(apiResponseDataJSON(t, security), &securityData); err != nil {
		t.Fatalf("decode security API data: %v", err)
	}
	if len(securityData.Contacts) != 3 || securityData.Contacts[0].Type != "github" || securityData.Contacts[1].Type != "contact_form" || securityData.Contacts[2].Value != "mailto:security@example.test" {
		t.Fatalf("security contacts are not in canonical order: %+v", securityData.Contacts)
	}
	if securityData.PGP["available"] != false {
		t.Fatalf("PGP should be unavailable without a keypair: %+v", securityData.PGP)
	}

	dpo := httptest.NewRecorder()
	h.APIDPO(dpo, httptest.NewRequest(http.MethodGet, "https://example.test/api/v1/server/dpo", nil))
	var dpoData map[string]any
	if err := json.Unmarshal(apiResponseDataJSON(t, dpo), &dpoData); err != nil {
		t.Fatalf("decode DPO API data: %v", err)
	}
	if dpoData["email"] != "contact@example.test" || dpoData["name"] != "Privacy Officer" || !strings.HasSuffix(dpoData["privacy_url"].(string), "/server/privacy") {
		t.Fatalf("DPO fallback response = %+v", dpoData)
	}

	policy := httptest.NewRecorder()
	h.APISecurityPolicy(policy, httptest.NewRequest(http.MethodGet, "/api/v1/server/security/policy", nil))
	var policyData map[string]any
	if err := json.Unmarshal(apiResponseDataJSON(t, policy), &policyData); err != nil {
		t.Fatalf("decode policy API data: %v", err)
	}
	if !strings.Contains(policyData["policy"].(string), "Coordinated disclosure") {
		t.Fatalf("policy API omitted disclosure terms: %+v", policyData)
	}

	thanks := httptest.NewRecorder()
	h.APISecurityThanks(thanks, httptest.NewRequest(http.MethodGet, "/api/v1/server/security/thanks", nil))
	var thanksData map[string]any
	if err := json.Unmarshal(apiResponseDataJSON(t, thanks), &thanksData); err != nil {
		t.Fatalf("decode thanks API data: %v", err)
	}
	if entries, ok := thanksData["entries"].([]any); !ok || len(entries) != 0 {
		t.Fatalf("empty thanks listing = %+v, want []", thanksData["entries"])
	}

	missingStore := newPagesTestHandler(t)
	status := httptest.NewRecorder()
	missingStore.SecurityReportStatus(status, httptest.NewRequest(http.MethodGet, "/server/security/report/sec_missing?token=x", nil))
	if status.Code != http.StatusNotFound || status.Header().Get("Cache-Control") != "" {
		t.Fatalf("missing report status response = %d, headers=%v", status.Code, status.Header())
	}
}

func TestContactFormAPIExposesOnlyPublicDefinitions(t *testing.T) {
	h := newPagesTestHandler(t)
	h.SetSecurityStorage(newSchemaTestStore(t), []byte("contact-form-description-test-secret"))
	w := httptest.NewRecorder()
	h.APIContactForm(w, httptest.NewRequest(http.MethodGet, "/api/v1/server/contact", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("contact form API status = %d: %s", w.Code, w.Body.String())
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			Fields  []map[string]any `json:"fields"`
			Captcha map[string]any   `json:"captcha"`
			Types   []any            `json:"types"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode contact form API: %v", err)
	}
	if !response.OK || response.Data.Captcha["provider"] != "simple" || len(response.Data.Fields) == 0 || len(response.Data.Types) == 0 {
		t.Fatalf("contact form definition missing public contract data: %+v", response)
	}
	for _, field := range response.Data.Fields {
		if field["name"] == "recipient" || field["name"] == "abuse_email" {
			t.Fatalf("contact form API leaked a recipient field: %+v", field)
		}
	}
}

func TestSecurityContactFormAPIExposesSecurityDescriptorsWithoutEchoingID(t *testing.T) {
	h := newPagesTestHandler(t)
	h.SetSecurityStorage(newSchemaTestStore(t), []byte("security-contact-description-test-secret"))
	securityID := h.securityID(time.Now())
	w := httptest.NewRecorder()
	h.APIContactForm(w, httptest.NewRequest(http.MethodGet, "/api/v1/server/contact?security_id="+url.QueryEscape(securityID), nil))
	if w.Code != http.StatusOK {
		t.Fatalf("security contact form API status = %d: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), securityID) {
		t.Fatalf("security contact form API echoed the raw security id: %s", w.Body.String())
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			Fields  []map[string]any `json:"fields"`
			Captcha map[string]any   `json:"captcha"`
			Types   []string         `json:"types"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode security contact form API: %v (%s)", err, w.Body.String())
	}
	if !response.OK || len(response.Data.Types) != 1 || response.Data.Types[0] != "security" || response.Data.Captcha["provider"] != "simple" {
		t.Fatalf("security contact form API omitted mode contract: %+v", response)
	}
	fieldNames := make(map[string]bool, len(response.Data.Fields))
	for _, field := range response.Data.Fields {
		name, _ := field["name"].(string)
		fieldNames[name] = true
	}
	for _, name := range []string{"security_id", "name", "email", "component", "severity", "summary", "steps", "impact", "coordinated_disclosure", "captcha", "form_token"} {
		if !fieldNames[name] {
			t.Errorf("security contact form API omitted descriptor %q", name)
		}
	}
	if fieldNames["recipient"] || fieldNames["abuse_email"] || fieldNames["type"] {
		t.Fatalf("security contact form API exposed an unrelated field: %+v", fieldNames)
	}
}

func TestGuestPreferenceAPIsHonorConsentAndExportOnlyPreferences(t *testing.T) {
	h := newPagesTestHandler(t)
	h.cfg.Server.Domains = []string{"caslink.casapps.us"}
	h.cfg.Server.Branding.DefaultTheme = "dark"
	get := httptest.NewRecorder()
	h.APIPreferences(get, httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences", nil))
	if get.Code != http.StatusOK {
		t.Fatalf("preferences API status = %d: %s", get.Code, get.Body.String())
	}
	var defaults map[string]any
	if err := json.Unmarshal(apiResponseDataJSON(t, get), &defaults); err != nil {
		t.Fatalf("decode preferences API: %v", err)
	}
	if defaults["theme"] != "dark" {
		t.Fatalf("default theme = %v, want dark", defaults["theme"])
	}

	consent, err := json.Marshal(consentState{Essential: true, Preferences: true, Timestamp: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	syncRequest := httptest.NewRequest(http.MethodGet, "https://caslink.casapps.us/api/v1/server/preferences/sync", nil)
	syncRequest.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(consent))})
	syncResponse := httptest.NewRecorder()
	h.APIPreferencesSync(syncResponse, syncRequest)
	var exported map[string]any
	if err := json.Unmarshal(apiResponseDataJSON(t, syncResponse), &exported); err != nil {
		t.Fatalf("decode preference export: %v", err)
	}
	code, ok := exported["code"].(string)
	if !ok || code == "" || !strings.HasPrefix(exported["url"].(string), "https://") || !strings.Contains(exported["url"].(string), "/server/preferences/sync/import?") {
		t.Fatalf("preference export is missing code or absolute link: %+v", exported)
	}
	decoded, err := url.QueryUnescape(exported["url"].(string))
	if err != nil || strings.Contains(decoded, "cookie_consent") || strings.Contains(decoded, "ccpa_opt_out") {
		t.Fatalf("export link contains non-exportable consent state: %q (%v)", decoded, err)
	}

	payload := `{"theme":"light","lang":"fr-CA","caslink_pref_density":"compact","cookie_consent":"bad","unknown":"x"}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(payload))
	request.Header.Set("Content-Type", "application/json")
	denied := httptest.NewRecorder()
	h.APIPreferencesSave(denied, request)
	var deniedData map[string]any
	if err := json.Unmarshal(apiResponseDataJSON(t, denied), &deniedData); err != nil {
		t.Fatalf("decode consent-gated preference response: %v", err)
	}
	if deniedData["consent_required"] != true || len(denied.Result().Cookies()) != 0 {
		t.Fatalf("preference save without consent = data:%+v cookies:%v", deniedData, denied.Result().Cookies())
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(payload))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(consent))})
	allowed := httptest.NewRecorder()
	h.APIPreferencesSave(allowed, request)
	var allowedData map[string]any
	if err := json.Unmarshal(apiResponseDataJSON(t, allowed), &allowedData); err != nil {
		t.Fatalf("decode consented preference response: %v", err)
	}
	if allowedData["theme"] != "light" || allowedData["lang"] != "fr" || len(allowed.Result().Cookies()) != 3 {
		t.Fatalf("consented preference save = data:%+v cookies:%v", allowedData, allowed.Result().Cookies())
	}
	if ignored, ok := allowedData["ignored"].([]any); !ok || len(ignored) != 2 {
		t.Fatalf("invalid and non-preference inputs not reported as ignored: %+v", allowedData["ignored"])
	}

	imported := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?code="+url.QueryEscape(code), nil)
	r.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(consent))})
	h.APIPreferencesImport(imported, r)
	if imported.Code != http.StatusOK || len(imported.Result().Cookies()) == 0 {
		t.Fatalf("consented preference import = %d, cookies=%v body=%s", imported.Code, imported.Result().Cookies(), imported.Body.String())
	}
}

func TestAPIAuthCheckRequiresBearerAndReturnsOnlyCredentialKind(t *testing.T) {
	h := newPagesTestHandler(t)
	missing := httptest.NewRecorder()
	h.APIAuthCheck(missing, httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil))
	if missing.Code != http.StatusUnauthorized {
		t.Fatalf("missing bearer status = %d, want 401", missing.Code)
	}

	r := withBearer(httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil), &service.TokenRecord{OwnerType: "admin"})
	valid := httptest.NewRecorder()
	h.APIAuthCheck(valid, r)
	var data map[string]string
	if err := json.Unmarshal(apiResponseDataJSON(t, valid), &data); err != nil {
		t.Fatalf("decode auth check: %v", err)
	}
	if valid.Code != http.StatusOK || data["kind"] != "operator" || strings.Contains(valid.Body.String(), "token") {
		t.Fatalf("auth check exposed unexpected response: %d %s", valid.Code, valid.Body.String())
	}
}
