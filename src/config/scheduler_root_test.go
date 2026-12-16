package config

import (
	"os"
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
	if task.Schedule != "@every 2h" || !task.Enabled || task.Timeout != "1h" {
		t.Fatalf("partial scheduler override lost defaults: %+v", task)
	}
	if cfg.Server.Scheduler.Timezone != "UTC" || cfg.Server.Scheduler.CatchUpWindow != "1h" {
		t.Fatalf("scheduler defaults = timezone:%q catch_up_window:%q", cfg.Server.Scheduler.Timezone, cfg.Server.Scheduler.CatchUpWindow)
	}
}

func TestUnknownSchedulerTaskIDIsIgnoredWithWarning(t *testing.T) {
	data := []byte("scheduler:\n  future_task:\n    schedule: '@daily'\n")
	layer, _, err := parseConfigFile(data)
	if err != nil {
		t.Fatalf("parse scheduler layer: %v", err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("create warning pipe: %v", err)
	}
	previousStderr := os.Stderr
	os.Stderr = writer
	ignoreUnknownSchedulerTaskKeys(layer, "server.yml", data)
	if err := writer.Close(); err != nil {
		t.Fatalf("close warning pipe: %v", err)
	}
	os.Stderr = previousStderr
	defer func() { _ = reader.Close() }()
	warnings := make([]byte, 512)
	n, err := reader.Read(warnings)
	if err != nil && n == 0 {
		t.Fatalf("read warning pipe: %v", err)
	}
	if !strings.Contains(string(warnings[:n]), "key scheduler.future_task is unknown; ignoring") {
		t.Fatalf("unknown task warning = %q", warnings[:n])
	}
	if _, exists := configPathValue(layer, "scheduler.future_task"); exists {
		t.Fatal("unknown scheduler task remained in the configuration layer")
	}
}
