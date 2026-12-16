package config

import "testing"

func TestDefaultWebUIValues(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Web.UI.Theme != "dark" || cfg.Web.UI.Accent != "" {
		t.Fatalf("web.ui defaults = theme %q, accent %q", cfg.Web.UI.Theme, cfg.Web.UI.Accent)
	}
	webui := cfg.Server.Notifications.WebUI
	if webui.Position != "top-right" || webui.Duration != 3 || webui.WarningDuration != 5 {
		t.Fatalf("notifications.webui defaults = %#v", webui)
	}
}

func TestValidateWebUIRuntimeValues(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Web.UI.Accent = "#aBc123"
	cfg.Server.Notifications.WebUI.Position = "bottom-left"
	cfg.Server.Notifications.WebUI.Duration = 0
	cfg.Server.Notifications.WebUI.WarningDuration = 0
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate(valid web UI config) = %v", err)
	}
	if cfg.Web.UI.Accent != "#abc123" {
		t.Errorf("normalized accent = %q, want #abc123", cfg.Web.UI.Accent)
	}
	if got := cfg.Server.Notifications.WebUI; got.Position != "bottom-left" || got.Duration != 0 || got.WarningDuration != 0 {
		t.Errorf("valid notification web UI values changed: %#v", got)
	}

	cfg = DefaultConfig()
	cfg.Web.UI.Accent = "blue"
	cfg.Server.Notifications.WebUI.Position = "top-center"
	cfg.Server.Notifications.WebUI.Duration = -1
	cfg.Server.Notifications.WebUI.WarningDuration = -1
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate(invalid web UI config) = %v", err)
	}
	if cfg.Web.UI.Accent != "" {
		t.Errorf("invalid accent = %q, want built-in default", cfg.Web.UI.Accent)
	}
	if got := cfg.Server.Notifications.WebUI; got.Position != "top-right" || got.Duration != 3 || got.WarningDuration != 5 {
		t.Errorf("invalid notification web UI values = %#v, want safe defaults", got)
	}
}
