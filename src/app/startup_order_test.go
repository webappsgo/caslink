package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestPreflightNormalStartupChecksPIDBeforeConfigAndReset(t *testing.T) {
	var order []string
	initial := config.ServerConfig{}
	initial.CLI.InputArgs = []string{"--config", t.TempDir()}
	initial.Paths.Config = initial.CLI.InputArgs[1]
	initial.Paths.ConfigInput = initial.Paths.Config
	initial.Paths.DataSource = "flag"
	initial.Paths.Data = t.TempDir()
	initial.Paths.DataInput = initial.Paths.Data
	initial.Paths.CacheSource = "flag"
	initial.Paths.Cache = t.TempDir()
	initial.Paths.CacheInput = initial.Paths.Cache
	initial.Paths.LogSource = "flag"
	initial.Paths.Log = t.TempDir()
	initial.Paths.LogInput = initial.Paths.Log
	initial.Paths.BackupSource = "flag"
	initial.Paths.Backup = t.TempDir()
	initial.Paths.BackupInput = initial.Paths.Backup

	_, err := preflightNormalStartup(
		context.Background(),
		initial,
		func(config.ServerConfig) error {
			order = append(order, "pid")
			return nil
		},
		func(context.Context, config.ServerConfig) (bool, bool, string, error) {
			order = append(order, "reset-preflight")
			return false, false, "", nil
		},
		func([]string) (config.ServerConfig, error) {
			order = append(order, "full-config-load")
			return config.ServerConfig{}, nil
		},
	)
	if err != nil {
		t.Fatalf("preflight normal startup: %v", err)
	}
	if want := []string{"pid", "reset-preflight", "full-config-load"}; !reflect.DeepEqual(order, want) {
		t.Fatalf("startup order = %v, want %v", order, want)
	}
}

func TestResetResolvedPathsUseConfigValuesUnlessCLIOverrides(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("data:\n  dir: /spec-data\ncache:\n  dir: /spec-cache\nlogging:\n  dir: /spec-log\nbackup:\n  dir: /spec-backup\n"), 0600); err != nil {
		t.Fatal(err)
	}
	current := config.ServerPaths{
		Config: configDir, ConfigInput: configDir,
		Data: "/cli-data", DataInput: "/cli-data", DataSource: "flag",
		Cache: "/env-cache", CacheInput: "/env-cache", CacheSource: "env",
		LogSource: "default", BackupSource: "default",
	}
	resolved := resetResolvedPaths(current)
	if resolved.Data != "/cli-data" || resolved.Cache != "/env-cache" {
		t.Fatalf("CLI/env path precedence lost: data=%q cache=%q", resolved.Data, resolved.Cache)
	}
	if resolved.Log != "/spec-log" || resolved.Backup != "/spec-backup" {
		t.Fatalf("config paths not resolved: log=%q backup=%q", resolved.Log, resolved.Backup)
	}
	if resolved.Database != filepath.Join("/cli-data", "db") || resolved.DatabaseInput != filepath.Join("/cli-data", "db") {
		t.Fatalf("database path did not follow resolved data path: %+v", resolved)
	}
}

func TestPreflightNormalStartupStopsBeforeConfigWhenPIDGuardFails(t *testing.T) {
	pidErr := errors.New("another instance is running")
	var order []string
	initial := config.ServerConfig{}
	_, err := preflightNormalStartup(
		context.Background(),
		initial,
		func(config.ServerConfig) error {
			order = append(order, "pid")
			return pidErr
		},
		func(context.Context, config.ServerConfig) (bool, bool, string, error) {
			order = append(order, "reset-preflight")
			return false, false, "", nil
		},
		func([]string) (config.ServerConfig, error) {
			order = append(order, "full-config-load")
			return config.ServerConfig{}, nil
		},
	)
	if !errors.Is(err, pidErr) {
		t.Fatalf("preflight error = %v, want PID error", err)
	}
	if want := []string{"pid"}; !reflect.DeepEqual(order, want) {
		t.Fatalf("startup order after PID failure = %v, want %v", order, want)
	}
}
