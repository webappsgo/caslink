package i2p

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestStartRouterPreparesPrivateConfigurationBeforeExecFailure(t *testing.T) {
	root := t.TempDir()
	dirs := Directories{
		Config: filepath.Join(root, "config"),
		Data:   filepath.Join(root, "data"),
		Log:    filepath.Join(root, "log"),
	}
	for _, dir := range []string{filepath.Join(dirs.Config, "i2p"), filepath.Join(dirs.Data, "i2p"), dirs.Log} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	_, err := startRouter(context.Background(), Config{}, dirs, filepath.Join(root, "missing-i2pd"), &service{})
	if err == nil || !strings.Contains(err.Error(), "start dedicated i2pd") {
		t.Fatalf("startRouter error = %v, want missing-binary startup failure", err)
	}
	configPath := filepath.Join(dirs.Config, "i2p", "i2pd.conf")
	contents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"notransit = true", "floodfill = false", "[sam]", "enabled = true", "[httpproxy]", "enabled = false"} {
		if !strings.Contains(string(contents), required) {
			t.Errorf("generated router config omits %q", required)
		}
	}
	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("router config permissions = %v; want 0600", info.Mode().Perm())
	}
	tunnelConfig := filepath.Join(dirs.Config, "i2p", "tunnels.conf")
	if data, err := os.ReadFile(tunnelConfig); err != nil || len(data) != 0 {
		t.Errorf("tunnel config = %q, error = %v; want an empty config", data, err)
	}
}

func TestStartRouterReportsChildExitStatus(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell child exit status is tested on Unix")
	}
	root := t.TempDir()
	dirs := Directories{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), Log: filepath.Join(root, "log")}
	for _, dir := range []string{filepath.Join(dirs.Config, "i2p"), filepath.Join(dirs.Data, "i2p"), dirs.Log} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(root, "i2pd")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nexit 7\n"), 0700); err != nil {
		t.Fatal(err)
	}
	err := func() error {
		_, err := startRouter(context.Background(), Config{}, dirs, binary, &service{})
		return err
	}()
	if !errors.Is(err, errI2PDExitedDuringStartup) || !strings.Contains(err.Error(), "exit status 7") {
		t.Fatalf("startup exit error = %v, want typed error with exit status 7", err)
	}
}
