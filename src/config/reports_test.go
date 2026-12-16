package config

import "testing"

func TestDefaultReportPolicy(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Web.CSP.ReportsSampleRate != 1 {
		t.Fatalf("CSP report sample rate = %v, want 1", cfg.Web.CSP.ReportsSampleRate)
	}
	if cfg.Web.Reports.RateLimitPerMinute != 60 || cfg.Web.Reports.RateLimitPerIPBurst != 10 {
		t.Fatalf("report limits = %+v, want 60/minute and burst 10", cfg.Web.Reports)
	}
	if !cfg.Server.Privacy.HashReportIPs {
		t.Fatal("report IP hashing must be enabled by default")
	}
}

func TestValidateReportPolicyRestoresInvalidValues(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Web.CSP.ReportsSampleRate = 1.5
	cfg.Web.Reports.RateLimitPerMinute = 0
	cfg.Web.Reports.RateLimitPerIPBurst = 0
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Web.CSP.ReportsSampleRate != 1 || cfg.Web.Reports.RateLimitPerMinute != 60 || cfg.Web.Reports.RateLimitPerIPBurst != 10 {
		t.Fatalf("invalid report policy values were not reset: CSP=%v reports=%+v", cfg.Web.CSP.ReportsSampleRate, cfg.Web.Reports)
	}
}
