package config

import (
	"path/filepath"
	"testing"
)

func TestLoggingFilePathsResolveWithinConfiguredLogDirectory(t *testing.T) {
	logDir := t.TempDir()
	path, err := ResolveLogPath(logDir, filepath.Join("requests", "access.log"))
	if err != nil {
		t.Fatalf("resolve relative log path: %v", err)
	}
	if want := filepath.Join(logDir, "requests", "access.log"); path != want {
		t.Fatalf("resolved log path = %q, want %q", path, want)
	}
	if !ValidLogFileName(filepath.Join("requests", "access.log")) {
		t.Fatal("safe relative log path was rejected")
	}
	if ValidLogFileName(filepath.Join("..", "outside.log")) {
		t.Fatal("parent traversal was accepted as a log path")
	}
	if _, err := ResolveLogPath(logDir, filepath.Join("..", "outside.log")); err == nil {
		t.Fatal("parent traversal resolved as a log path")
	}
}

func TestLogRotationPoliciesUseCanonicalRetentionAndCustomPaths(t *testing.T) {
	logs := LogsConfig{
		Rotate: "weekly,50MB", Keep: "0", Compress: true,
		Access: AccessLogConfig{File: filepath.Join("requests", "access.log"), Rotate: "daily"},
		Audit:  AuditLogConfig{Filename: "audit.log", Rotate: "daily", Keep: "1y"},
	}
	policies := logs.LogRotationPolicies()
	if len(policies) != 6 {
		t.Fatalf("rotation policy count = %d, want 6", len(policies))
	}
	if policies[0].File != filepath.Join("requests", "access.log") || policies[0].Rotate != "daily" || policies[0].Keep != "0" || !policies[0].Compress {
		t.Fatalf("access rotation policy = %+v", policies[0])
	}
	if policies[3].File != "audit.log" || policies[3].Keep != "1y" {
		t.Fatalf("audit rotation policy = %+v", policies[3])
	}
	for _, value := range []string{"0", "12", "30d", "4w", "6mo", "1y", "30m", "forever"} {
		if err := ValidateLogRetention(value); err != nil {
			t.Errorf("valid retention %q rejected: %v", value, err)
		}
	}
}
