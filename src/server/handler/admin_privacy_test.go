package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestAdminPrivacyPersistsAllEditablePolicySections(t *testing.T) {
	configDir := t.TempDir()
	cfg := config.DefaultConfig()
	h := &AdminHandler{cfg: cfg, configDir: configDir}
	privacy := cfg.Server.Privacy
	privacy.Data.Sold = true
	privacy.Data.Sharing = []config.PrivacySharing{{Condition: "analytics", When: "consented", Data: "usage"}}
	privacy.Consent.Position = "bottom"
	privacy.Consent.MessageIfSold = "Data may be shared."
	privacy.Cookies.Analytics.Description = "Optional analytics."
	privacy.Cookies.Analytics.DescriptionSuffixNotSold = "Analytics are never sold."
	privacy.Cookies.Analytics.DescriptionSuffixSold = "Analytics may be shared."
	privacy.Retention.Period = "30 days"
	privacy.Retention.ExportAvailable = true
	privacy.ThirdParty.Services = []config.PrivacyThirdPartyService{{Name: "Example", Purpose: "Analytics", DataSent: "Usage", PolicyURL: "https://example.test/privacy"}}
	if err := h.saveAdminPrivacy(privacy); err != nil {
		t.Fatalf("save privacy settings: %v", err)
	}
	if !cfg.Server.Privacy.Data.Sold || cfg.Server.Privacy.Consent.Position != "bottom" {
		t.Fatalf("in-memory settings were not updated: %+v", cfg.Server.Privacy)
	}
	reloaded, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		t.Fatalf("reload configuration: %v", err)
	}
	if !reloaded.Server.Privacy.Data.Sold || reloaded.Server.Privacy.Retention.Period != "30 days" || len(reloaded.Server.Privacy.Data.Sharing) != 1 || len(reloaded.Server.Privacy.ThirdParty.Services) != 1 || reloaded.Server.Privacy.Cookies.Analytics.Description != "Optional analytics." || reloaded.Server.Privacy.Cookies.Analytics.DescriptionSuffixNotSold != "Analytics are never sold." || reloaded.Server.Privacy.Cookies.Analytics.DescriptionSuffixSold != "Analytics may be shared." {
		t.Fatalf("persisted privacy settings mismatch: %+v", reloaded.Server.Privacy)
	}
}

func TestAdminPrivacySaveAcceptsValidNoJSFormAndPersistsSettings(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	form := url.Values{
		"sold":                      {"true"},
		"message":                   {"Privacy choices are available."},
		"message_if_sold":           {"Data may be shared."},
		"policy_text":               {"Privacy policy"},
		"policy_url":                {"/server/privacy"},
		"accept":                    {"Accept"},
		"decline":                   {"Decline"},
		"show_preferences":          {"true"},
		"retention_period":          {"30 days"},
		"export_available":          {"true"},
		"deletion_available":        {"true"},
		"essential_enabled":         {"true"},
		"essential_description":     {"Required for security."},
		"preferences_enabled":       {"true"},
		"preferences_description":   {"Stores display preferences."},
		"analytics_enabled":         {"true"},
		"analytics_description":     {"Optional analytics."},
		"analytics_suffix_not_sold": {"Not sold."},
		"analytics_suffix_sold":     {"May be shared."},
		"sharing":                   {`[{"condition":"analytics","when":"consent","data":"Page views"}]`},
		"third_party":               {`[{"name":"Analytics","purpose":"Measurement","data_sent":"Page views","policy_url":"https://example.com/privacy"}]`},
		"privacy_content":           {"Operator privacy details."},
	}
	r := httptest.NewRequest(http.MethodPost, "/server/admin/privacy", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.AdminPrivacySave(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != h.basePath()+"/privacy?saved=1" {
		t.Fatalf("save response = %d, location %q, body %q", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	privacy := h.cfg.Server.Privacy
	if !privacy.Data.Sold || !privacy.Cookies.Analytics.Enabled || privacy.Cookies.Analytics.DescriptionSuffixSold != "May be shared." || len(privacy.Data.Sharing) != 1 || len(privacy.ThirdParty.Services) != 1 || privacy.ThirdParty.Services[0].DataSent != "Page views" || privacy.ThirdParty.Services[0].PolicyURL != "https://example.com/privacy" {
		t.Fatalf("saved privacy settings = %#v", privacy)
	}
}

func TestValidateAdminPrivacyRejectsUnsafePolicyURLs(t *testing.T) {
	privacy := config.DefaultConfig().Server.Privacy
	privacy.Consent.Policy.URL = "javascript:alert(1)"
	if err := validateAdminPrivacy(privacy); err == nil {
		t.Fatal("expected an unsafe policy URL to be rejected")
	}
}

func TestValidateAdminPrivacyEnforcesAIFieldLimits(t *testing.T) {
	tests := []struct {
		name string
		edit func(*config.PrivacyConfig)
	}{
		{"button label", func(p *config.PrivacyConfig) { p.Consent.Buttons.Accept = strings.Repeat("x", 41) }},
		{"policy version", func(p *config.PrivacyConfig) { p.Consent.Policy.Version = "bad version" }},
		{"essential cookie", func(p *config.PrivacyConfig) { p.Cookies.Essential.Enabled = false }},
		{"sharing count", func(p *config.PrivacyConfig) { p.Data.Sharing = make([]config.PrivacySharing, 21) }},
		{"third party URL", func(p *config.PrivacyConfig) {
			p.ThirdParty.Services = []config.PrivacyThirdPartyService{{PolicyURL: "http://example.test"}}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			privacy := config.DefaultConfig().Server.Privacy
			test.edit(&privacy)
			if err := validateAdminPrivacy(privacy); err == nil {
				t.Fatal("expected invalid privacy configuration to be rejected")
			}
		})
	}
}

func TestAdminPrivacyPageRendersNoJSFieldsAndPreviews(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)
	request := httptest.NewRequest(http.MethodGet, "/server/admin/privacy?preview=sold", nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.AdminPrivacy(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || strings.Contains(body, "%!") {
		t.Fatalf("status=%d malformed page=%v body=%s", response.Code, strings.Contains(body, "%!"), body)
	}
	for _, fragment := range []string{"name=\"sold\"", "Sharing conditions (JSON)", "Analytics suffix when data is sold", "Analytics suffix when data is not sold", "Data retention", "Third-party services", "textarea id=\"privacy_content\" name=\"privacy_content\"", "Preview privacy page with data sold", "/privacy?preview=unsold", "/privacy?preview=sold"} {
		if !strings.Contains(body, fragment) {
			t.Errorf("privacy editor is missing %q", fragment)
		}
	}
}
