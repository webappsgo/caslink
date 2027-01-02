package config

import "testing"

func TestDefaultBrandingThemeAndAccent(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Branding.DefaultTheme != "dark" || cfg.Branding.PrimaryColor != "" {
		t.Fatalf("branding defaults = theme %q, accent %q", cfg.Branding.DefaultTheme, cfg.Branding.PrimaryColor)
	}
	webui := cfg.Server.Notifications.WebUI
	if webui.Position != "top-right" || webui.Duration != 3 || webui.WarningDuration != 5 {
		t.Fatalf("notifications.webui defaults = %#v", webui)
	}
}

func TestValidateBrandingRuntimeValues(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Branding.DefaultTheme = "light"
	cfg.Branding.PrimaryColor = "#aBc123"
	cfg.Server.Notifications.WebUI.Position = "bottom-left"
	cfg.Server.Notifications.WebUI.Duration = 0
	cfg.Server.Notifications.WebUI.WarningDuration = 0
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate(valid branding config) = %v", err)
	}
	if cfg.Branding.DefaultTheme != "light" || cfg.Branding.PrimaryColor != "#abc123" || cfg.Server.Branding.PrimaryColor != "#abc123" {
		t.Errorf("normalized branding = theme %q, accent %q, runtime accent %q", cfg.Branding.DefaultTheme, cfg.Branding.PrimaryColor, cfg.Server.Branding.PrimaryColor)
	}
	if got := cfg.Server.Notifications.WebUI; got.Position != "bottom-left" || got.Duration != 0 || got.WarningDuration != 0 {
		t.Errorf("valid notification web UI values changed: %#v", got)
	}

	cfg = DefaultConfig()
	cfg.Branding.DefaultTheme = "sepia"
	cfg.Branding.PrimaryColor = "blue"
	cfg.Server.Notifications.WebUI.Position = "top-center"
	cfg.Server.Notifications.WebUI.Duration = -1
	cfg.Server.Notifications.WebUI.WarningDuration = -1
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate(invalid branding config) = %v", err)
	}
	if cfg.Branding.DefaultTheme != "dark" || cfg.Branding.PrimaryColor != "" || cfg.Server.Branding.PrimaryColor != "" {
		t.Errorf("invalid branding values = theme %q, accent %q, runtime accent %q", cfg.Branding.DefaultTheme, cfg.Branding.PrimaryColor, cfg.Server.Branding.PrimaryColor)
	}
	if got := cfg.Server.Notifications.WebUI; got.Position != "top-right" || got.Duration != 3 || got.WarningDuration != 5 {
		t.Errorf("invalid notification web UI values = %#v, want safe defaults", got)
	}
}
