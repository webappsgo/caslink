package config

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestApplyEnvironmentOverridesUsesListedClientVariables(t *testing.T) {
	t.Setenv("CASLINK_SERVER_TIMEOUT", "45s")
	t.Setenv("CASLINK_OUTPUT_FORMAT", "json")
	t.Setenv("CASLINK_OUTPUT_EMOJI", "true")
	t.Setenv("CASLINK_DEBUG", "false")
	t.Setenv("CASLINK_PUBLIC", "true")
	cfg := defaultConfig()
	cfg.Timeout = "10s"
	cfg.OutputFormat = "csv"
	cfg.Debug = true

	if err := ApplyEnvironmentOverrides(&cfg); err != nil {
		t.Fatalf("ApplyEnvironmentOverrides() error = %v", err)
	}
	if cfg.Timeout != "45s" || cfg.OutputFormat != "json" || cfg.Debug || cfg.Emoji == nil || !*cfg.Emoji {
		t.Fatalf("environment values not applied: timeout=%q format=%q debug=%t emoji=%v", cfg.Timeout, cfg.OutputFormat, cfg.Debug, cfg.Emoji)
	}
	if cfg.Defaults["public"] != "" {
		t.Fatalf("unlisted CASLINK_PUBLIC populated project defaults: %#v", cfg.Defaults)
	}
}

func TestApplyEnvironmentOverridesRejectsInvalidListedValues(t *testing.T) {
	tests := []struct {
		name  string
		value string
		set   func(string)
	}{
		{name: "timeout", value: "0s", set: func(value string) { t.Setenv("CASLINK_SERVER_TIMEOUT", value) }},
		{name: "format", value: "yaml", set: func(value string) { t.Setenv("CASLINK_OUTPUT_FORMAT", value) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			test.set(test.value)
			cfg := defaultConfig()
			if err := ApplyEnvironmentOverrides(&cfg); err == nil {
				t.Fatal("ApplyEnvironmentOverrides() accepted an invalid value")
			}
		})
	}
}

func TestApplyEnvironmentOverridesDefaultsInvalidBooleanValues(t *testing.T) {
	t.Setenv("CASLINK_OUTPUT_EMOJI", "sometimes")
	t.Setenv("CASLINK_DEBUG", "sometimes")
	cfg := defaultConfig()
	if err := ApplyEnvironmentOverrides(&cfg); err != nil {
		t.Fatalf("ApplyEnvironmentOverrides() rejected invalid boolean configuration: %v", err)
	}
	if cfg.Emoji == nil || *cfg.Emoji || cfg.Debug {
		t.Fatalf("invalid boolean configuration did not use false defaults: emoji=%v debug=%t", cfg.Emoji, cfg.Debug)
	}
}

func TestApplyEnvironmentOverridesRejectsNilConfig(t *testing.T) {
	if err := ApplyEnvironmentOverrides(nil); err == nil {
		t.Fatal("ApplyEnvironmentOverrides(nil) succeeded")
	}
}

func TestSaveCLIConfigDoesNotPersistEnvironmentOverrides(t *testing.T) {
	t.Setenv("CASLINK_SERVER_TIMEOUT", "45s")
	t.Setenv("CASLINK_OUTPUT_FORMAT", "json")
	t.Setenv("CASLINK_OUTPUT_EMOJI", "true")
	t.Setenv("CASLINK_DEBUG", "true")
	cfg := defaultConfig()
	cfg.ConfigPath = filepath.Join(projectTempDir(t), "cli.yml")
	cfg.Timeout = "10s"
	cfg.OutputFormat = "table"
	cfg.Debug = false
	cfg.Token = "saved-token"
	cfg.Server = "https://saved.example.test"
	cfg.CachedToken = cfg.Token
	if err := ApplyEnvironmentOverrides(&cfg); err != nil {
		t.Fatalf("ApplyEnvironmentOverrides() error = %v", err)
	}
	cfg.SetEnvironmentServer("https://environment.example.test")
	cfg.SetEnvironmentToken("environment-token")
	if err := SaveCLIConfig(&cfg); err != nil {
		t.Fatalf("SaveCLIConfig() error = %v", err)
	}
	data, err := os.ReadFile(cfg.ConfigPath)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	saved := defaultConfig()
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatalf("parse saved config: %v", err)
	}
	if saved.Timeout != "10s" || saved.OutputFormat != "table" || saved.Debug || saved.Emoji != nil || saved.Token != "saved-token" || saved.Server != "https://saved.example.test" {
		t.Fatalf("environment overrides persisted: timeout=%q format=%q debug=%t emoji=%v token_present=%t server=%q", saved.Timeout, saved.OutputFormat, saved.Debug, saved.Emoji, saved.Token != "", saved.Server)
	}
}
