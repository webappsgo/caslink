package config

import "testing"

func TestValidateTrackingProviders(t *testing.T) {
	tests := []struct {
		name string
		cfg  TrackingConfig
		ok   bool
	}{
		{name: "disabled", cfg: TrackingConfig{}, ok: true},
		{name: "google ga4", cfg: TrackingConfig{Type: "GOOGLE", ID: "G-ABC123"}, ok: true},
		{name: "matomo", cfg: TrackingConfig{Type: "matomo", ID: "1", URL: "https://analytics.example.com"}, ok: true},
		{name: "owa", cfg: TrackingConfig{Type: "owa", ID: "site", URL: "https://analytics.example.com"}, ok: true},
		{name: "fathom cloud", cfg: TrackingConfig{Type: "fathom", ID: "site-id"}, ok: true},
		{name: "plausible", cfg: TrackingConfig{Type: "plausible", ID: "example.com"}, ok: true},
		{name: "umami", cfg: TrackingConfig{Type: "umami", ID: "2db3a916-f6b5-4df0-b4d8-4ad4e1a70eb0", URL: "https://analytics.example.com"}, ok: true},
		{name: "simple", cfg: TrackingConfig{Type: "simple"}, ok: true},
		{name: "cloudflare", cfg: TrackingConfig{Type: "cloudflare", ID: "beacon-token"}, ok: true},
		{name: "bad google id", cfg: TrackingConfig{Type: "google", ID: "invalid"}},
		{name: "missing matomo URL", cfg: TrackingConfig{Type: "matomo", ID: "1"}},
		{name: "unsafe URL", cfg: TrackingConfig{Type: "owa", ID: "site", URL: "file:///etc/passwd"}},
		{name: "unknown provider", cfg: TrackingConfig{Type: "other", ID: "x"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			err := ValidateTracking(&cfg)
			if (err == nil) != tt.ok {
				t.Fatalf("ValidateTracking(%+v) error = %v, want success %t", tt.cfg, err, tt.ok)
			}
			if tt.name == "google ga4" && cfg.Type != "google" {
				t.Errorf("provider was not normalized: %q", cfg.Type)
			}
		})
	}
}

func TestGetAnalyticsDescriptionSelectsConfiguredSaleSuffix(t *testing.T) {
	privacy := PrivacyConfig{Cookies: PrivacyCookiesConfig{Analytics: AnalyticsCookie{Description: "Base", DescriptionSuffixNotSold: "Not sold.", DescriptionSuffixSold: "May be shared."}}}
	if got := privacy.GetAnalyticsDescription(); got != "Base Not sold." {
		t.Fatalf("unsold description=%q", got)
	}
	privacy.Data.Sold = true
	if got := privacy.GetAnalyticsDescription(); got != "Base May be shared." {
		t.Fatalf("sold description=%q", got)
	}
}

func TestGetConsentMessageSelectsSoldVariantWhenConfigured(t *testing.T) {
	privacy := PrivacyConfig{Consent: ConsentConfig{Message: "Default", MessageIfSold: "Shared data"}}
	if got := privacy.GetConsentMessage(); got != "Default" {
		t.Fatalf("unsold consent message = %q", got)
	}
	privacy.Data.Sold = true
	if got := privacy.GetConsentMessage(); got != "Shared data" {
		t.Fatalf("sold consent message = %q", got)
	}
	privacy.Consent.MessageIfSold = ""
	if got := privacy.GetConsentMessage(); got != "Default" {
		t.Fatalf("sold consent fallback = %q", got)
	}
}

func TestI2PConfigSetEnabledTracksPersistenceChoice(t *testing.T) {
	cfg := I2PConfig{}
	cfg.SetEnabled(true, false)
	if !cfg.Enabled || !cfg.EnabledSet || cfg.PersistEnabled {
		t.Fatalf("runtime enable flags = %+v", cfg)
	}
	cfg.SetEnabled(false, true)
	if cfg.Enabled || !cfg.EnabledSet || !cfg.PersistEnabled {
		t.Fatalf("persistent disable flags = %+v", cfg)
	}
}
