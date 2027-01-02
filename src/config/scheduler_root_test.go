package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestRootSchedulerPartialOverlayPreservesDefaults(t *testing.T) {
	cfg := DefaultConfig()
	if err := yaml.Unmarshal([]byte("scheduler:\n  timezone: UTC\n  backup_daily:\n    schedule: '@every 2h'\n"), cfg); err != nil {
		t.Fatalf("unmarshal partial scheduler settings: %v", err)
	}
	task := cfg.Server.Scheduler.Tasks["backup_daily"]
	if task.Schedule != "@every 2h" || !task.Enabled {
		t.Fatalf("partial scheduler override lost defaults: %+v", task)
	}
	if cfg.Server.Scheduler.Timezone != "UTC" {
		t.Fatalf("scheduler timezone = %q, want UTC", cfg.Server.Scheduler.Timezone)
	}
}

func TestUnknownSchedulerTaskIDIsRemovedFromFile(t *testing.T) {
	data := []byte("scheduler:\n  future_task:\n    schedule: '@daily'\n")
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	known, err := defaultConfigMap()
	if err != nil {
		t.Fatalf("load configuration defaults: %v", err)
	}
	settings, removed := removeUnknownConfigKeys(path, data, known)
	if len(removed) != 1 || removed[0] != "scheduler.future_task" {
		t.Fatalf("removed scheduler task IDs = %v", removed)
	}
	if _, exists := configPathValue(settings, "scheduler.future_task"); exists {
		t.Fatal("unknown scheduler task remained in the loaded layer")
	}
	cleaned, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cleaned), "future_task") {
		t.Fatalf("unknown scheduler task remained on disk: %s", cleaned)
	}
}
