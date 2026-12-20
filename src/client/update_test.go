package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	clientcfg "github.com/webappsgo/caslink/src/client/config"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	"github.com/webappsgo/caslink/src/mode"
	"github.com/webappsgo/caslink/src/server"
)

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		current string
		other   string
		want    int
	}{
		{current: "1.2.3", other: "1.2.4", want: -1},
		{current: "v1.2.3", other: "1.2.3", want: 0},
		{current: "V1.2.3", other: "1.2.3", want: 0},
		{current: "1.2.3-beta", other: "1.2.4-beta", want: -1},
		{current: "1.2.3-beta", other: "1.2.3", want: -1},
		{current: "2.0.0", other: "1.99.99", want: 1},
		{current: "a1b2c3d", other: "1.0.0", want: 1},
		{current: "20251205143022-beta", other: "1.0.0", want: 1},
		{current: "20251205143022-beta", other: "20251206143022-beta", want: -1},
		{current: "20251205143022-beta", other: "1.2.3-beta", want: 0},
		{current: "1.2.3-rc1", other: "1.2.3", want: -1},
		{current: "1.2.0", other: "1.2.3", want: -1},
	}
	for _, tt := range tests {
		t.Run(tt.current+"_vs_"+tt.other, func(t *testing.T) {
			if got := compareVersions(tt.current, tt.other); got != tt.want {
				t.Fatalf("compareVersions(%q, %q) = %d, want %d", tt.current, tt.other, got, tt.want)
			}
		})
	}
}

func TestClientBetaFormatComparison(t *testing.T) {
	if !clientUpdateAvailable("20251205143022-beta", "1.2.3-beta") {
		t.Fatal("different beta formats must offer the server artifact")
	}
	if clientMinimumApplies("20251205143022-beta", "1.2.3-beta") {
		t.Fatal("minimum must not be enforced across beta formats")
	}
	if !clientMinimumApplies("1.2.3-beta", "1.2.4-beta") {
		t.Fatal("minimum must apply within the same beta format")
	}
	if err := validateClientUpdateVersions("20251205143022-beta", "1.2.3-beta", "1.2.2-beta"); err != nil {
		t.Fatalf("same channel with different beta formats should be valid: %v", err)
	}
	if err := validateClientUpdateVersions("1.2.3", "1.2.4", "1.2.2"); err != nil {
		t.Fatalf("same stable channel should be valid: %v", err)
	}
	if err := validateClientUpdateVersions("20251205143022-beta", "1.2.3-beta", "20251204143022-beta"); err == nil || !strings.Contains(err.Error(), "another beta format") {
		t.Fatalf("minimum with a different beta format should be rejected as configuration: %v", err)
	}
}

func TestPlatformKeyUsesRuntimePlatform(t *testing.T) {
	if got, want := platformKey(), runtime.GOOS+"-"+runtime.GOARCH; got != want {
		t.Fatalf("platformKey() = %q, want %q", got, want)
	}
}

func TestClientUpdateRunDirUsesProjectScopedRuns(t *testing.T) {
	projectRoot := os.Getenv("PROJECT_TMP_DIR")
	if projectRoot == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		projectRoot = filepath.Join(home, ".local", "tmp", "webappsgo", "caslink")
	}
	fixtureParent := filepath.Join(projectRoot, "runs")
	if err := os.MkdirAll(fixtureParent, 0700); err != nil {
		t.Fatal(err)
	}
	fixtureRoot, err := os.MkdirTemp(fixtureParent, "cli-update-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(fixtureRoot) })
	t.Setenv("PROJECT_TMP_DIR", fixtureRoot)

	runDir, err := clientUpdateRunDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runDir) })
	if filepath.Dir(runDir) != filepath.Join(fixtureRoot, "runs") {
		t.Fatalf("update run directory = %q, want a child of %q", runDir, filepath.Join(fixtureRoot, "runs"))
	}
	if !strings.HasPrefix(filepath.Base(runDir), "caslink-") {
		t.Fatalf("update run directory name = %q, want caslink run ID prefix", filepath.Base(runDir))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(runDir)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0700 {
			t.Fatalf("update run directory permissions = %04o, want 0700", got)
		}
	}
}

func TestClientUpdateDownloadsVerifiedBinaryFromMountedServerRoute(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"config", "data", "logs", "backups", "release"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatalf("create %s directory: %v", name, err)
		}
	}
	platform := platformKey()
	filename := "caslink-cli-" + platform
	if runtime.GOOS == "windows" {
		filename += ".exe"
	}
	binary := []byte("integration-test-cli-binary")
	digest := sha256.Sum256(binary)
	if err := os.WriteFile(filepath.Join(root, "release", filename), binary, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "release", "version.txt"), []byte("9.9.9\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Sprintf("%x  %s\n", digest, filename)
	if err := os.WriteFile(filepath.Join(root, "release", "sha256.txt"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}

	serverConfig := config.DefaultConfig()
	serverConfig.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x4a}, 32))
	serverConfig.Server.Security.EncryptionKeyVersion = 1
	if err := config.Save(filepath.Join(root, "config"), serverConfig); err != nil {
		t.Fatalf("save update test server config: %v", err)
	}
	serverConfig.Server.FQDN = "localhost"
	serverConfig.Server.Domains = []string{"localhost"}
	serverConfig.Server.Mode = "development"
	serverConfig.Client.BinaryDownload.Dir = filepath.Join(root, "release")
	runtimeServer, err := server.New(serverConfig, mode.Development,
		filepath.Join(root, "data"), filepath.Join(root, "logs"), "", (*logger.Logger)(nil),
		"1.0.0", "test-commit", "2026-12-01T00:00:00Z", "",
		filepath.Join(root, "config"), filepath.Join(root, "backups"))
	if err != nil {
		t.Fatalf("construct server: %v", err)
	}
	t.Cleanup(func() { _ = runtimeServer.Stop() })

	mountedServer := httptest.NewTLSServer(runtimeServer)
	defer mountedServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(mountedServer.Certificate())
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	clientConfig := &clientcfg.CLIConfig{Server: mountedServer.URL}
	discovery, err := discoverClientReleaseWithClient(clientConfig, httpClient)
	if err != nil {
		t.Fatalf("discover release from mounted server: %v", err)
	}
	release, ok := discovery.Data.CLIVersions[platform]
	if !ok || release.Version != "9.9.9" || release.SHA256 != fmt.Sprintf("%x", digest) {
		t.Fatalf("autodiscover release = %#v, present=%t", release, ok)
	}

	t.Setenv("PROJECT_TMP_DIR", filepath.Join(root, "update-tmp"))
	installedPath := filepath.Join(root, "install", "caslink-cli")
	if err := os.MkdirAll(filepath.Dir(installedPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(installedPath, []byte("old release"), 0750); err != nil {
		t.Fatal(err)
	}
	clientConfig.LogFile = filepath.Join(root, "logs", "cli.log")
	restarted := false
	err = installClientUpdateWith(clientConfig, discovery, release, httpClient, installedPath, func([]string) error {
		restarted = true
		return nil
	})
	if err != nil {
		t.Fatalf("complete client update flow: %v", err)
	}
	if !restarted {
		t.Fatal("client update did not request re-execution")
	}
	got, err := os.ReadFile(installedPath)
	if err != nil {
		t.Fatalf("read replaced CLI binary: %v", err)
	}
	if !bytes.Equal(got, binary) {
		t.Fatalf("replaced CLI binary = %q, want %q", got, binary)
	}
	info, err := os.Stat(installedPath)
	if err != nil {
		t.Fatalf("stat replaced CLI binary: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0750 {
		t.Fatalf("replaced CLI binary mode = %04o, want 0750", info.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(root, "logs", "cli.log")); err != nil {
		t.Fatalf("update audit log missing: %v", err)
	}
}

func TestReplaceClientBinaryReplacesAndRestoresOnFailure(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "caslink-cli")
	downloaded := filepath.Join(dir, "cli.update.tmp")
	if err := os.WriteFile(current, []byte("old release"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(downloaded, []byte("new release"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := replaceClientBinary(current, downloaded); err != nil {
		t.Fatalf("replace client binary: %v", err)
	}
	got, err := os.ReadFile(current)
	if err != nil {
		t.Fatalf("read replaced client binary: %v", err)
	}
	if string(got) != "new release" {
		t.Fatalf("replaced client bytes = %q, want new release", got)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(current)
		if err != nil {
			t.Fatalf("stat replaced client binary: %v", err)
		}
		if info.Mode().Perm() != 0700 {
			t.Fatalf("replaced client mode = %04o, want 0700", info.Mode().Perm())
		}
	}
	if _, err := os.Stat(current + ".old"); !os.IsNotExist(err) {
		t.Fatalf("old client backup status = %v, want absent", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".caslink-cli.new")); !os.IsNotExist(err) {
		t.Fatalf("replacement staging file status = %v, want absent", err)
	}

	if err := os.WriteFile(current, []byte("stable release"), 0700); err != nil {
		t.Fatal(err)
	}
	err = replaceClientBinary(current, filepath.Join(dir, "missing.update.tmp"))
	if err == nil {
		t.Fatal("replacement with a missing staged binary succeeded")
	}
	got, err = os.ReadFile(current)
	if err != nil {
		t.Fatalf("read client after failed replacement: %v", err)
	}
	if string(got) != "stable release" {
		t.Fatalf("client after failed replacement = %q, want original bytes", got)
	}
	if _, err := os.Stat(current + ".old"); !os.IsNotExist(err) {
		t.Fatalf("old client backup after failed replacement = %v, want absent", err)
	}
}

func TestRestartClientReexecutesReplacedBinary(t *testing.T) {
	const stageKey = "CASLINK_REEXEC_TEST_STAGE"
	const markerKey = "CASLINK_REEXEC_TEST_MARKER"
	switch os.Getenv(stageKey) {
	case "verify":
		if err := os.WriteFile(os.Getenv(markerKey), []byte("reexecuted"), 0600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(91)
		}
		os.Exit(0)
	case "install":
		current, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		downloaded := current + ".update.tmp"
		binary, err := os.ReadFile(current)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(downloaded, binary, 0700); err != nil {
			t.Fatal(err)
		}
		if err := replaceClientBinary(current, downloaded); err != nil {
			t.Fatal(err)
		}
		if err := os.Setenv(stageKey, "verify"); err != nil {
			t.Fatal(err)
		}
		if err := restartClient(os.Args); err != nil {
			t.Fatal(err)
		}
		t.Fatal("restartClient returned after successful replacement")
	}

	current, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := clientUpdateRunDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove re-exec test directory: %v", err)
		}
	})
	copyPath := filepath.Join(dir, "caslink-cli-reexec-test")
	binary, err := os.ReadFile(current)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(copyPath, binary, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "reexec.marker")
	command := exec.Command(copyPath, "-test.run=^TestRestartClientReexecutesReplacedBinary$")
	command.Env = make([]string, 0, len(os.Environ())+2)
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, stageKey+"=") && !strings.HasPrefix(value, markerKey+"=") {
			command.Env = append(command.Env, value)
		}
	}
	command.Env = append(command.Env, stageKey+"=install", markerKey+"="+marker)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("replacement/re-exec process failed: %v\n%s", err, output)
	}
	if got, err := os.ReadFile(marker); err != nil || string(got) != "reexecuted" {
		t.Fatalf("re-exec marker = %q, err=%v", got, err)
	}
}

func TestClientBinaryURLUsesDiscoveredAPIVersion(t *testing.T) {
	tests := []struct {
		name      string
		server    string
		api       string
		platform  string
		windows   bool
		want      string
		wantError bool
	}{
		{name: "configured version", server: "https://example.com", api: "v2", platform: "linux-amd64", want: "https://example.com/api/v2/cli/binaries/caslink-cli-linux-amd64"},
		{name: "default version and Windows suffix", server: "https://example.com/instance/", platform: "windows-arm64", windows: true, want: "https://example.com/instance/api/v1/cli/binaries/caslink-cli-windows-arm64.exe"},
		{name: "reject HTTP", server: "http://example.com", api: "v2", platform: "linux-amd64", wantError: true},
		{name: "reject invalid API version", server: "https://example.com", api: "../v1", platform: "linux-amd64", wantError: true},
		{name: "reject invalid platform", server: "https://example.com", api: "v1", platform: "linux/../../etc", wantError: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := clientBinaryURL(tt.server, tt.api, tt.platform, tt.windows)
			if (err != nil) != tt.wantError {
				t.Fatalf("clientBinaryURL() error = %v, wantError %t", err, tt.wantError)
			}
			if err == nil && got != tt.want {
				t.Fatalf("clientBinaryURL() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDiscoverClientReleaseValidatesAndDecodesResponse(t *testing.T) {
	t.Run("invalid URL", func(t *testing.T) {
		if _, err := discoverClientRelease(&clientcfg.CLIConfig{Server: "file:///tmp/server"}); err == nil {
			t.Fatal("discoverClientRelease() accepted a non-HTTP URL")
		}
	})
	t.Run("HTTP error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer server.Close()
		if _, err := discoverClientRelease(&clientcfg.CLIConfig{Server: server.URL}); err == nil || !strings.Contains(err.Error(), "HTTP 503") {
			t.Fatalf("discoverClientRelease() error = %v, want HTTP 503", err)
		}
	})
	t.Run("invalid response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("not-json"))
		}))
		defer server.Close()
		if _, err := discoverClientRelease(&clientcfg.CLIConfig{Server: server.URL}); err == nil || err.Error() != updateText("en", "autodiscover_decode_failed") {
			t.Fatalf("discoverClientRelease() error = %v, want decode error", err)
		}
	})
	t.Run("unsuccessful envelope", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"ok":false,"data":{}}`))
		}))
		defer server.Close()
		if _, err := discoverClientRelease(&clientcfg.CLIConfig{Server: server.URL}); err == nil || err.Error() != updateText("en", "autodiscover_failed") {
			t.Fatalf("discoverClientRelease() error = %v, want unsuccessful envelope error", err)
		}
	})
	t.Run("success with token", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/autodiscover" {
				t.Errorf("request path = %q", r.URL.Path)
			}
			if r.Header.Get("Authorization") != "Bearer test-token" {
				t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
			}
			_, _ = w.Write([]byte(`{"ok":true,"data":{"api":{"current_version":"v2"},"cli_versions":{"linux-amd64":{"version":"1.2.3","sha256":"abc"}},"cli_min_version":"1.0.0"}}`))
		}))
		defer server.Close()
		discovery, err := discoverClientRelease(&clientcfg.CLIConfig{Server: server.URL, Token: "test-token"})
		if err != nil {
			t.Fatalf("discoverClientRelease() error = %v", err)
		}
		if discovery.Data.API.CurrentVersion != "v2" || discovery.Data.CLIVersions["linux-amd64"].Version != "1.2.3" || discovery.Data.CLIMinVersion != "1.0.0" {
			t.Fatalf("discovery data = %#v", discovery.Data)
		}
	})
}

func TestUpdateCommandReportsUnavailableAndAvailableReleases(t *testing.T) {
	oldVersion := Version
	Version = "1.2.3"
	defer func() { Version = oldVersion }()
	responses := []struct {
		name    string
		body    string
		args    []string
		wantOut string
		wantErr string
	}{
		{name: "no binary", body: `{"ok":true,"data":{"api":{"current_version":"v1"},"cli_versions":{}}}`, args: []string{"--update", "check"}, wantOut: "No client update is available"},
		{name: "reject empty published version", body: `{"ok":true,"data":{"api":{"current_version":"v1"},"cli_versions":{"` + platformKey() + `":{"version":"","sha256":""}}}}`, args: []string{"--update", "check"}, wantErr: "empty CLI version"},
		{name: "check available", body: `{"ok":true,"data":{"api":{"current_version":"v2"},"cli_versions":{"` + platformKey() + `":{"version":"999.0.0","sha256":"abc"}}}}`, args: []string{"--update", "check"}, wantOut: "Update available: 999.0.0"},
		{name: "reject cross-channel minimum", body: `{"ok":true,"data":{"api":{"current_version":"v2"},"cli_versions":{"` + platformKey() + `":{"version":"1.2.4","sha256":"abc"}},"cli_min_version":"20251205143022-beta"}}`, args: []string{"--update", "check"}, wantErr: "does not match server channel"},
		{name: "install requires HTTPS", body: `{"ok":true,"data":{"api":{"current_version":"v1"},"cli_versions":{"` + platformKey() + `":{"version":"999.0.0","sha256":"abc"}}}}`, args: []string{"--update", "yes"}, wantErr: "require HTTPS"},
	}
	for _, test := range responses {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, test.body)
			}))
			defer server.Close()
			cfg := &clientcfg.CLIConfig{Server: server.URL}
			oldStdout := os.Stdout
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			os.Stdout = write
			callErr := runUpdateCommand(cfg, test.args)
			_ = write.Close()
			os.Stdout = oldStdout
			var output bytes.Buffer
			if _, err := io.Copy(&output, read); err != nil {
				t.Fatal(err)
			}
			_ = read.Close()
			if test.wantOut != "" && !strings.Contains(output.String(), test.wantOut) {
				t.Errorf("output = %q, want it to contain %q", output.String(), test.wantOut)
			}
			if test.wantErr == "" && callErr != nil {
				t.Fatalf("runUpdateCommand() error = %v", callErr)
			}
			if test.wantErr != "" && (callErr == nil || !strings.Contains(callErr.Error(), test.wantErr)) {
				t.Fatalf("runUpdateCommand() error = %v, want it to contain %q", callErr, test.wantErr)
			}
		})
	}
}

func TestRunUpdateCommandLogsForcedWhenBinaryUnavailable(t *testing.T) {
	oldVersion := Version
	Version = "1.2.3"
	defer func() { Version = oldVersion }()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true,"data":{"api":{"current_version":"1.2.3"},"cli_versions":{},"cli_min_version":"2.0.0"}}`)
	}))
	defer server.Close()
	logPath := filepath.Join(t.TempDir(), "cli.log")
	cfg := &clientcfg.CLIConfig{Server: server.URL, LogFile: logPath}
	err := runUpdateCommand(cfg, []string{"--update", "yes"})
	if err == nil || !strings.Contains(err.Error(), "too old") {
		t.Fatalf("runUpdateCommand() error = %v, want minimum-version refusal", err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read update audit log: %v", err)
	}
	if !bytes.Contains(data, []byte(`"event":"cli.update_forced"`)) || !bytes.Contains(data, []byte(`"minimum":"2.0.0"`)) {
		t.Fatalf("forced-update event missing from audit log: %s", data)
	}
}

func TestLogPendingClientUpdateRecordsOnNewVersion(t *testing.T) {
	oldVersion := Version
	Version = "2.0.0"
	defer func() { Version = oldVersion }()
	t.Setenv("CASLINK_CLI_UPDATE_OLD_VERSION", "1.2.3")
	t.Setenv("CASLINK_CLI_UPDATE_NEW_VERSION", Version)
	logPath := filepath.Join(t.TempDir(), "cli.log")
	logPendingClientUpdate(&clientcfg.CLIConfig{LogFile: logPath})
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read update audit log: %v", err)
	}
	for _, want := range []string{`"event":"cli.update_completed"`, `"old_version":"1.2.3"`, `"new_version":"2.0.0"`} {
		if !bytes.Contains(data, []byte(want)) {
			t.Errorf("completion event missing %q: %s", want, data)
		}
	}
	if _, oldSet := os.LookupEnv("CASLINK_CLI_UPDATE_OLD_VERSION"); oldSet {
		t.Error("pending old version marker was not consumed")
	}
}

func TestClientVersionChannelValidation(t *testing.T) {
	for _, test := range []struct {
		value   string
		channel string
		valid   bool
	}{
		{value: "1.2.3", channel: "stable", valid: true},
		{value: "v1.2.3", channel: "stable", valid: true},
		{value: "V1.2.3", channel: "stable", valid: true},
		{value: "20251205143022-beta", channel: "beta", valid: true},
		{value: "0.0.9-beta", channel: "beta", valid: true},
		{value: "V1.2.3-beta", channel: "beta", valid: true},
		{value: "V20251205143022-beta", valid: false},
		{value: "abc1234", channel: "devel", valid: true},
		{value: "devel", valid: false},
		{value: "1.2-beta", valid: false},
	} {
		gotChannel, gotValid := clientVersionChannel(test.value)
		if gotChannel != test.channel || gotValid != test.valid {
			t.Errorf("clientVersionChannel(%q) = (%q, %t), want (%q, %t)", test.value, gotChannel, gotValid, test.channel, test.valid)
		}
	}
	if err := validateClientUpdateVersions("1.2.3", "1.2.4", "20251205143022-beta"); err == nil || !strings.Contains(err.Error(), "does not match server channel") {
		t.Fatalf("cross-channel minimum error = %v", err)
	}
	if err := validateClientUpdateVersions("1.2.3", "20251205143022-beta", ""); err != nil {
		t.Fatalf("installed version on another server channel should be offered an update: %v", err)
	}
	if compareVersions("abc1234", "abc1234") != 0 || compareVersions("abc1234", "def5678") >= 0 {
		t.Fatal("devel versions must compare by exact ID match only")
	}
}

func TestCheckClientUpdateNoReleaseAndForcedMinimum(t *testing.T) {
	oldVersion := Version
	Version = "1.2.3"
	defer func() { Version = oldVersion }()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	minimum := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"data":{"api":{"current_version":"v1"},"cli_versions":{},"cli_min_version":"` + minimum + `"}}`))
	}))
	defer server.Close()
	cfg := &clientcfg.CLIConfig{Server: server.URL}
	if allowed, err := checkClientUpdate(cfg, nil, false); err != nil || !allowed {
		t.Fatalf("checkClientUpdate() without a release = (%v, %v), want (true, nil)", allowed, err)
	}
	minimum = "999.0.0"
	if allowed, err := checkClientUpdate(cfg, nil, false); err == nil || allowed {
		t.Fatalf("checkClientUpdate() below minimum = (%v, %v), want (false, error)", allowed, err)
	}
}

func TestCheckClientUpdateAutomaticAndInteractivePolicies(t *testing.T) {
	oldVersion := Version
	Version = "1.2.3"
	t.Cleanup(func() { Version = oldVersion })
	minimum := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true,"data":{"api":{"current_version":"v1"},"cli_versions":{"`+platformKey()+`":{"version":"1.2.4","sha256":"release-digest"}},"cli_min_version":"`+minimum+`"}}`)
	}))
	defer server.Close()

	for _, test := range []struct {
		name        string
		auto        bool
		interactive bool
		answer      string
		minimum     string
		wantInstall bool
		wantAllowed bool
		wantError   string
	}{
		{name: "non-interactive waits without explicit consent", wantAllowed: true},
		{name: "non-interactive auto update", auto: true, wantInstall: true, wantAllowed: true},
		{name: "interactive decline", interactive: true, answer: "no\n", wantAllowed: true},
		{name: "interactive accepts", interactive: true, answer: "yes\n", wantInstall: true, wantAllowed: true},
		{name: "forced minimum requires update when declined", minimum: "1.2.4", wantError: "required"},
		{name: "forced minimum permits auto update", auto: true, minimum: "1.2.4", wantInstall: true, wantAllowed: true},
		{name: "forced minimum permits interactive update", interactive: true, answer: "yes\n", minimum: "1.2.4", wantInstall: true, wantAllowed: true},
		{name: "forced minimum blocks interactive decline", interactive: true, answer: "no\n", minimum: "1.2.4", wantError: "required"},
	} {
		t.Run(test.name, func(t *testing.T) {
			minimum = test.minimum
			cfg := &clientcfg.CLIConfig{Server: server.URL}
			cfg.Update.Auto = test.auto
			var installed bool
			installer := func(_ *clientcfg.CLIConfig, _ clientDiscovery, release clientRelease) error {
				installed = true
				if release.Version != "1.2.4" {
					t.Fatalf("installed version = %q, want 1.2.4", release.Version)
				}
				return nil
			}
			previousStdin := os.Stdin
			if test.interactive {
				read, write, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				os.Stdin = read
				t.Cleanup(func() {
					os.Stdin = previousStdin
					_ = read.Close()
				})
				if _, err := io.WriteString(write, test.answer); err != nil {
					t.Fatal(err)
				}
				if err := write.Close(); err != nil {
					t.Fatal(err)
				}
			}
			allowed, err := checkClientUpdateWithInstaller(cfg, nil, test.interactive, installer)
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) || allowed {
					t.Fatalf("checkClientUpdateWithInstaller() = (%t, %v), want (false, error containing %q)", allowed, err, test.wantError)
				}
			} else if err != nil || allowed != test.wantAllowed {
				t.Fatalf("checkClientUpdateWithInstaller() = (%t, %v), want (%t, nil)", allowed, err, test.wantAllowed)
			}
			if installed != test.wantInstall {
				t.Fatalf("installer called = %t, want %t", installed, test.wantInstall)
			}
		})
	}
}

func TestRunUpdateCommandRejectsInvalidUsageAndMissingServer(t *testing.T) {
	cfg := &clientcfg.CLIConfig{}
	if err := runUpdateCommand(cfg, []string{"--update", "check", "--server"}); err == nil || err.Error() != updateText("en", "invalid_flags") {
		t.Fatalf("runUpdateCommand() malformed flags error = %v", err)
	}
	if err := runUpdateCommand(cfg, []string{"--update", "later"}); err == nil || err.Error() != updateText("en", "usage") {
		t.Fatalf("runUpdateCommand() invalid subcommand error = %v", err)
	}
	if err := runUpdateCommand(cfg, []string{"--update", "check"}); err == nil || err.Error() != updateText("en", "configure_server") {
		t.Fatalf("runUpdateCommand() missing-server error = %v", err)
	}
}

func TestClientUpdateFailureLocalizesMessageAndPreservesCause(t *testing.T) {
	cause := errors.New("transport diagnostic")
	err := clientUpdateFailure("es", "request_failed", cause)
	if err.Error() != updateText("es", "request_failed") || !errors.Is(err, cause) {
		t.Fatalf("client update failure = (%q, unwrap=%v)", err, errors.Is(err, cause))
	}
}

func TestInstallClientUpdateRequiresPublishedChecksum(t *testing.T) {
	err := installClientUpdate(&clientcfg.CLIConfig{Server: "https://example.com"}, clientDiscovery{}, clientRelease{Version: "1.2.3"})
	if err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("installClientUpdate() error = %v, want missing checksum", err)
	}
}

func TestInstallClientUpdateRejectsHTTPBinaryEndpoint(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	err := installClientUpdate(&clientcfg.CLIConfig{Server: server.URL}, clientDiscovery{}, clientRelease{Version: "1.2.3", SHA256: strings.Repeat("0", 64)})
	if err == nil || !strings.Contains(err.Error(), "require HTTPS") {
		t.Fatalf("installClientUpdate() error = %v, want HTTPS requirement", err)
	}
}

func TestLogUpdateEventWritesPrivateAuditRecord(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "cli.log")
	cfg := &clientcfg.CLIConfig{LogFile: logPath}
	oldStderr := os.Stderr
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = write
	logUpdateEvent(cfg, "cli.update_completed", map[string]string{"new_version": "1.2.3"})
	_ = write.Close()
	os.Stderr = oldStderr
	_, _ = io.Copy(io.Discard, read)
	_ = read.Close()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"event":"cli.update_completed"`)) || !bytes.Contains(data, []byte(`"new_version":"1.2.3"`)) {
		t.Fatalf("audit record = %s", data)
	}
	if info, err := os.Stat(logPath); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Errorf("audit file permissions = %04o, want 0600", info.Mode().Perm())
	}
}
