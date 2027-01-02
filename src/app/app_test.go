package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/backup"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/mode"
	"github.com/webappsgo/caslink/src/paths"
	"github.com/webappsgo/caslink/src/server"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/updater"
)

func captureStdout(t *testing.T, run func()) string {
	t.Helper()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = write
	run()
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = previous
	var output bytes.Buffer
	if _, err := io.Copy(&output, read); err != nil {
		t.Fatal(err)
	}
	if err := read.Close(); err != nil {
		t.Fatal(err)
	}
	return output.String()
}

func TestResolveSSLEnabledTriState(t *testing.T) {
	for _, test := range []struct {
		name        string
		mode        string
		letsencrypt bool
		port        int
		want        bool
	}{
		{name: "auto without certificate or issuance", mode: "auto", port: 8080, want: false},
		{name: "auto with issuance enabled", mode: "auto", letsencrypt: true, port: 8080, want: true},
		{name: "forced on", mode: "true", port: 8080, want: true},
		{name: "forced off", mode: "false", letsencrypt: true, port: 443, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.Server.SSL.EnabledMode = test.mode
			cfg.Server.SSL.LetsEncrypt.Enabled = test.letsencrypt
			cfg.Server.Port = test.port
			resolveSSLEnabled(cfg, t.TempDir())
			if cfg.Server.SSL.Enabled != test.want || cfg.SSL.Enabled != test.want {
				t.Fatalf("resolved SSL enabled = server:%t root:%t, want %t", cfg.Server.SSL.Enabled, cfg.SSL.Enabled, test.want)
			}
		})
	}
}

func TestPrintHelpIncludesCoreCommandsAndPaths(t *testing.T) {
	output := captureStdout(t, func() { printHelp("caslink-test") })
	for _, expected := range []string{"Usage: caslink-test", "--maintenance CMD", "--update CMD", "Config:", "https://caslink.casapps.us"} {
		if !strings.Contains(output, expected) {
			t.Errorf("help output does not contain %q", expected)
		}
	}
}

func TestPrintVersionIncludesBuildMetadataWhenAvailable(t *testing.T) {
	oldCommit, oldDate, oldSite := CommitID, BuildDate, OfficialSite
	CommitID, BuildDate, OfficialSite = "abc123", "2026-11-26", "https://example.test"
	t.Cleanup(func() { CommitID, BuildDate, OfficialSite = oldCommit, oldDate, oldSite })
	output := captureStdout(t, func() { printVersion("caslink-test") })
	for _, expected := range []string{"caslink-test version", "Commit: abc123", "Built: 2026-11-26", "https://example.test"} {
		if !strings.Contains(output, expected) {
			t.Errorf("version output does not contain %q", expected)
		}
	}
}

func TestHandleShellCmdPrintsSupportedCompletions(t *testing.T) {
	output := captureStdout(t, func() {
		if err := handleShellCmd("completions", "caslink-test", []string{"fish"}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(output, "# Fish completions for caslink-test") || !strings.Contains(output, "complete -c caslink-test -l port -r") {
		t.Fatalf("unexpected fish completion output: %s", output)
	}
}

func TestHandleShellInitPrintsEvaluationCommand(t *testing.T) {
	output := captureStdout(t, func() {
		if err := handleShellCmd("init", "caslink-test", []string{"fish"}); err != nil {
			t.Fatal(err)
		}
	})
	if output != "caslink-test --shell completions fish | source\n" {
		t.Fatalf("shell init output = %q", output)
	}
}

func TestHandleShellCmdSupportsCompletionAndInitVariants(t *testing.T) {
	for _, test := range []struct {
		name, command, shell, contains string
		wantErrCode                    int
	}{
		{name: "bash completion", command: "completions", shell: "bash", contains: "complete -W"},
		{name: "zsh completion", command: "completions", shell: "zsh", contains: "_arguments"},
		{name: "PowerShell completion", command: "completions", shell: "powershell", contains: "Register-ArgumentCompleter"},
		{name: "bash init", command: "init", shell: "bash", contains: "source <(caslink-test --shell completions bash)"},
		{name: "zsh init", command: "init", shell: "zsh", contains: "source <(caslink-test --shell completions zsh)"},
		{name: "PowerShell init", command: "init", shell: "powershell", contains: "Invoke-Expression"},
		{name: "dash init", command: "init", shell: "dash", contains: "no completions"},
		{name: "dash completion unavailable", command: "completions", shell: "dash", wantErrCode: 2},
		{name: "unsupported shell", command: "init", shell: "csh", wantErrCode: 2},
		{name: "unsupported command", command: "fish", shell: "fish", wantErrCode: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			output := captureStdout(t, func() {
				err := handleShellCmd(test.command, "caslink-test", []string{test.shell})
				if test.wantErrCode == 0 && err != nil {
					t.Fatalf("handleShellCmd() error = %v", err)
				}
				if test.wantErrCode != 0 && (err == nil || ExitCode(err) != test.wantErrCode) {
					t.Fatalf("handleShellCmd() error = %v, want exit code %d", err, test.wantErrCode)
				}
			})
			if test.contains != "" && !strings.Contains(output, test.contains) {
				t.Errorf("output %q does not contain %q", output, test.contains)
			}
		})
	}
}

func TestConfigLoadAcceptsHelpAsImmediateCommandValues(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want func(config.ServerCLI) string
	}{
		{name: "shell", args: []string{"--shell", "--help"}, want: func(cli config.ServerCLI) string { return cli.ShellCommand }},
		{name: "maintenance", args: []string{"--maintenance", "--help"}, want: func(cli config.ServerCLI) string { return cli.MaintenanceCommand }},
		{name: "update", args: []string{"--update", "--help"}, want: func(cli config.ServerCLI) string { return cli.UpdateCommand }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := config.Load(test.args)
			if err != nil {
				t.Fatalf("config.Load(%v): %v", test.args, err)
			}
			if got := test.want(cfg.CLI); got != "--help" {
				t.Fatalf("parsed command = %q, want --help", got)
			}
		})
	}
}

func TestRunHandlesImmediateCommandsWithoutStartingServer(t *testing.T) {
	oldVersion, oldCommitID, oldBuildDate, oldBuildEpoch, oldOfficialSite := Version, CommitID, BuildDate, BuildEpoch, OfficialSite
	t.Cleanup(func() {
		Version, CommitID, BuildDate, BuildEpoch, OfficialSite = oldVersion, oldCommitID, oldBuildDate, oldBuildEpoch, oldOfficialSite
	})

	tests := []struct {
		name string
		cli  config.ServerCLI
		want string
	}{
		{name: "help", cli: config.ServerCLI{ShowHelp: true, BinaryName: "caslink-test"}, want: "Usage: caslink-test"},
		{name: "version", cli: config.ServerCLI{ShowVersion: true, BinaryName: "caslink-test"}, want: "caslink-test version 1.2.3"},
		{name: "shell help", cli: config.ServerCLI{ShellCommand: "--help", BinaryName: "caslink-test"}, want: "Usage: caslink-test --shell"},
		{name: "maintenance help", cli: config.ServerCLI{MaintenanceCommand: "--help", BinaryName: "caslink-test"}, want: "Maintenance commands:"},
		{name: "update help", cli: config.ServerCLI{UpdateCommand: "--help", BinaryName: "caslink-test"}, want: "Update management:"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := config.ServerConfig{
				CLI:          test.cli,
				Version:      "1.2.3",
				CommitID:     "abc123",
				BuildEpoch:   "1795737600",
				OfficialSite: "https://example.test",
			}
			output := captureStdout(t, func() {
				if err := Run(context.Background(), cfg); err != nil {
					t.Fatalf("Run() error = %v", err)
				}
			})
			if !strings.Contains(output, test.want) {
				t.Fatalf("Run() output %q does not contain %q", output, test.want)
			}
		})
	}
}

func TestRunAndExitCodeReportUsageErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := Run(ctx, config.ServerConfig{CLI: config.ServerCLI{ShellCommand: "unknown", BinaryName: "caslink-test"}})
	if err == nil || ExitCode(err) != 2 {
		t.Fatalf("Run() error = %v, exit code = %d; want usage error with code 2", err, ExitCode(err))
	}
	if ExitCode(errors.New("runtime failure")) != 1 {
		t.Fatal("uncoded errors must use exit code 1")
	}
	if ExitCode(server.ErrUpdateRestartRequested) != 75 {
		t.Fatalf("staged-update restart exit code = %d, want 75", ExitCode(server.ErrUpdateRestartRequested))
	}
	if ExitCode(server.ErrRestartRequested) != 75 {
		t.Fatalf("server restart exit code = %d, want 75", ExitCode(server.ErrRestartRequested))
	}
}

func TestMaintenanceModeCommandPersistsWhenElevated(t *testing.T) {
	if !paths.IsSystemMode() {
		t.Skip("end-to-end mode command requires an elevated test process")
	}
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 8443\n"), 0600); err != nil {
		t.Fatal(err)
	}
	output := captureStdout(t, func() {
		if err := handleMaintenance(context.Background(), "mode", []string{"debug"}, configDir, t.TempDir(), "", "", "", "", "caslink-test"); err != nil {
			t.Fatalf("handleMaintenance(mode debug): %v", err)
		}
	})
	cfg, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Mode != "debug" || cfg.Server.Port != 8443 {
		t.Fatalf("server configuration = mode %q, port %d", cfg.Server.Mode, cfg.Server.Port)
	}
	if !strings.Contains(output, "Restart the server") {
		t.Fatalf("mode command output = %q", output)
	}
}

func TestMaintenanceModeCommandRejectsInvalidModeBeforeAuthorization(t *testing.T) {
	err := handleMaintenance(context.Background(), "mode", []string{"staging"}, t.TempDir(), t.TempDir(), "", "", "", "", "caslink-test")
	if err == nil || ExitCode(err) != 2 {
		t.Fatalf("invalid mode error = %v, exit code %d; want usage code 2", err, ExitCode(err))
	}
}

func TestHandleUpdateBranchPersistsOnlySupportedChannels(t *testing.T) {
	configDir := t.TempDir()
	dataDir := t.TempDir()
	for _, branch := range []struct{ input, want string }{{"stable", "stable"}, {"beta", "beta"}, {"devel", "devel"}, {"daily", "devel"}, {"development", "devel"}} {
		if err := handleUpdate(context.Background(), "branch", []string{branch.input}, "caslink-test", configDir, dataDir, t.TempDir()); err != nil {
			t.Fatalf("handleUpdate(branch %s): %v", branch.input, err)
		}
		if got := currentBranch(configDir); got != branch.want {
			t.Fatalf("current branch = %q, want %q", got, branch.want)
		}
	}
	if err := handleUpdate(context.Background(), "branch", []string{"canary"}, "caslink-test", configDir, dataDir, t.TempDir()); err == nil || ExitCode(err) != 2 {
		t.Fatalf("unsupported branch error = %v; want usage code 2", err)
	}
	if err := handleUpdate(context.Background(), "branch", nil, "caslink-test", configDir, dataDir, t.TempDir()); err == nil || ExitCode(err) != 2 {
		t.Fatalf("missing branch error = %v; want usage code 2", err)
	}
}

func TestStageAndRestartServerUpdate(t *testing.T) {
	release := &updater.Release{TagName: "v1.2.3"}
	configDir, logDir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(logDir, "audit.log"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stageErr := errors.New("stage failed")
	restartErr := errors.New("restart failed")
	tests := []struct {
		name             string
		elevated         bool
		stageResult      error
		restartResult    error
		wantCode         int
		wantRestartCalls int
		wantRestarted    bool
	}{
		{name: "not elevated", elevated: false, wantCode: 1},
		{name: "stage failure", elevated: true, stageResult: stageErr, wantCode: 1},
		{name: "restart failure", elevated: true, restartResult: restartErr, wantCode: 75, wantRestartCalls: 1},
		{name: "restart requested", elevated: true, wantCode: 75, wantRestartCalls: 1, wantRestarted: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			stageCalls, restartCalls := 0, 0
			err := stageAndRestartServerUpdate(
				context.Background(), release, configDir, "/data", logDir, test.elevated,
				func(_ context.Context, got *updater.Release, dataDir string) error {
					stageCalls++
					if got != release || dataDir != "/data" {
						t.Fatalf("stage args = (%p, %q), want (%p, %q)", got, dataDir, release, "/data")
					}
					return test.stageResult
				},
				func() error {
					restartCalls++
					return test.restartResult
				},
			)
			if err == nil || ExitCode(err) != test.wantCode {
				t.Fatalf("update error = %v, exit code %d; want %d", err, ExitCode(err), test.wantCode)
			}
			wantStageCalls := 0
			if test.elevated {
				wantStageCalls = 1
			}
			if stageCalls != wantStageCalls {
				t.Errorf("stage calls = %d, want %d", stageCalls, wantStageCalls)
			}
			if restartCalls != test.wantRestartCalls {
				t.Errorf("restart calls = %d, want %d", restartCalls, test.wantRestartCalls)
			}
			if errors.Is(err, server.ErrUpdateRestartRequested) != test.wantRestarted {
				t.Errorf("restart-request sentinel present = %t, want %t", errors.Is(err, server.ErrUpdateRestartRequested), test.wantRestarted)
			}
			if test.stageResult != nil && !errors.Is(err, test.stageResult) {
				t.Errorf("stage error %v not preserved in %v", test.stageResult, err)
			}
			if test.restartResult != nil && !errors.Is(err, test.restartResult) {
				t.Errorf("restart error %v not preserved in %v", test.restartResult, err)
			}
		})
	}
}

func TestAppendWindowsRollbackAuditWritesVersionOnlyDetails(t *testing.T) {
	configDir, logDir := t.TempDir(), t.TempDir()
	record := updater.PendingUpdateRecord{PreviousVersion: "v1.2.2", AttemptedVersion: "v1.2.3"}
	if err := appendWindowsRollbackAudit(configDir, logDir, "update.rolled_back", record, "readiness", "candidate did not reach local readiness", "success"); err != nil {
		t.Fatalf("appendWindowsRollbackAudit() error = %v", err)
	}
	data, err := os.ReadFile(filepath.Join(logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	for _, expected := range []string{"update.rolled_back", `"previous_version":"v1.2.2"`, `"attempted_version":"v1.2.3"`, `"failure_stage":"readiness"`} {
		if !strings.Contains(content, expected) {
			t.Errorf("audit log missing %q: %s", expected, content)
		}
	}
	if strings.Contains(content, "InstallPath") || strings.Contains(content, logDir) {
		t.Errorf("audit event exposed a filesystem path: %s", content)
	}
}

func TestShowServerStatusReportsHealthAndI2PState(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/server/healthz":
			_, _ = io.WriteString(w, "healthy\n")
		case "/api/healthz":
			_, _ = io.WriteString(w, `{"data":{"features":{"i2p":{"enabled":true,"running":true,"provider":"i2pd","hostname":""}}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(parsed.Host, "127.0.0.1:%d", &port); err != nil {
		t.Fatalf("parse test server port: %v", err)
	}
	dataDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dataDir, "i2p", "site"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "i2p", "site", "hostname"), []byte("abc.b32.i2p"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{Server: config.ServerSettings{Port: port}, Paths: config.ServerPaths{Data: dataDir}}
	output := captureStdout(t, func() {
		if err := showServerStatus("caslink-test", cfg, mode.Detect("", "production"), filepath.Join(t.TempDir(), "missing.pid")); err != nil {
			t.Fatalf("showServerStatus(): %v", err)
		}
	})
	for _, want := range []string{"caslink-test is running", "Health:  healthy", "I2P Eepsite: Running (i2pd)", "abc.b32.i2p"} {
		if !strings.Contains(output, want) {
			t.Errorf("status output %q does not contain %q", output, want)
		}
	}
}

func TestShowServerStatusRetriesTransientHealthResponse(t *testing.T) {
	healthRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/server/healthz":
			healthRequests++
			if healthRequests == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, "healthy\n")
		case "/api/healthz":
			_, _ = io.WriteString(w, `{"data":{"features":{"i2p":{"enabled":false,"state":"disabled"}}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(parsed.Host, "127.0.0.1:%d", &port); err != nil {
		t.Fatalf("parse test server port: %v", err)
	}
	output := captureStdout(t, func() {
		if err := showServerStatus("caslink-test", &config.ServerConfig{Server: config.ServerSettings{Port: port}}, mode.Detect("", "production"), filepath.Join(t.TempDir(), "missing.pid")); err != nil {
			t.Fatalf("showServerStatus() error = %v", err)
		}
	})
	if healthRequests != 2 || !strings.Contains(output, "Health:  healthy") {
		t.Fatalf("health requests=%d output=%q, want retry and healthy status", healthRequests, output)
	}
}

func TestFormatPersistedUpdateStatusUsesFreshnessVersionAndTaskState(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, time.December, 3, 15, 0, 0, 0, time.UTC)
	if err := st.PersistUpdateCheck(context.Background(), "stable", "1.2.3", "1.2.4", true, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	status := formatPersistedUpdateStatus(st, "1.2.3", now)
	if !strings.Contains(status, "Update available: 1.2.4") {
		t.Fatalf("fresh available status = %q, want available release", status)
	}
	status = formatPersistedUpdateStatus(st, "1.2.2", now)
	if !strings.HasPrefix(status, "Unknown (Last successful check: ") {
		t.Fatalf("version-mismatched status = %q, want unknown with timestamp", status)
	}
	status = formatPersistedUpdateStatus(st, "1.2.3", now.Add(49*time.Hour))
	if !strings.HasPrefix(status, "Unknown (Last successful check: ") {
		t.Fatalf("stale status = %q, want unknown with timestamp", status)
	}
	if _, err := st.ServerDB.ExecContext(context.Background(), `INSERT INTO scheduler_history(task_id,started_at,finished_at,status,error,duration_ms) VALUES('update_check',1,2,'failed','network unavailable',20)`); err != nil {
		t.Fatal(err)
	}
	status = formatPersistedUpdateStatus(st, "1.2.3", now)
	if !strings.Contains(status, "Latest scheduled check failed") {
		t.Fatalf("failed task state missing from status %q", status)
	}
	if _, err := st.ServerDB.ExecContext(context.Background(), `DELETE FROM update_check_state WHERE id='server'`); err != nil {
		t.Fatal(err)
	}
	status = formatPersistedUpdateStatus(st, "1.2.3", now)
	if !strings.Contains(status, "Unknown") || !strings.Contains(status, "Latest scheduled check failed") || strings.Contains(status, "last successful result") {
		t.Fatalf("failed task without a successful result = %q", status)
	}
}

func TestPersistManualUpdateCheckStoresAvailableAndCurrentResults(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	checkedAt := time.Date(2026, time.December, 3, 15, 0, 0, 0, time.UTC)
	if err := persistManualUpdateCheck(context.Background(), st, "beta", "1.2.3", &updater.Release{TagName: "1.2.4-beta"}, checkedAt); err != nil {
		t.Fatal(err)
	}
	got, err := st.ReadUpdateCheck(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Channel != "beta" || got.Current != "1.2.3" || got.Latest != "1.2.4-beta" || !got.Available || !got.CheckedAt.Equal(checkedAt) {
		t.Fatalf("available manual result = %+v", got)
	}
	if err := persistManualUpdateCheck(context.Background(), st, "stable", "1.2.3", nil, checkedAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err = st.ReadUpdateCheck(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Channel != "stable" || got.Latest != got.Current || got.Available {
		t.Fatalf("current manual result = %+v", got)
	}
}

func TestHandleUpdateCheckPersistsSuccessAndPreservesItOnFailure(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "config")
	dataDir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	oldVersion, oldChecker := Version, checkCLIUpdate
	Version = "1.2.3"
	checkCLIUpdate = func(_ context.Context, current, _, branch string) (*updater.Release, error) {
		if current != "1.2.3" || branch != "stable" {
			t.Fatalf("manual check args current=%q branch=%q", current, branch)
		}
		return &updater.Release{TagName: "v1.2.4"}, nil
	}
	t.Cleanup(func() { Version, checkCLIUpdate = oldVersion, oldChecker })
	output := captureStdout(t, func() {
		if err := handleUpdate(context.Background(), "check", nil, "caslink-test", configDir, dataDir, t.TempDir()); err != nil {
			t.Fatalf("successful --update check: %v", err)
		}
	})
	if !strings.Contains(output, "Update available: 1.2.3 -> v1.2.4") {
		t.Fatalf("manual check output = %q", output)
	}
	serverConfig, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenStoreWithRuntimeConfig(serverConfig.Server.Database, config.CacheConfig{}, configDir, dataDir, serverConfig.Paths.Backup)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	persisted, err := st.ReadUpdateCheck(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if persisted.Channel != "stable" || persisted.Current != Version || persisted.Latest != "v1.2.4" || !persisted.Available {
		t.Fatalf("manual CLI result = %+v", persisted)
	}
	checkedAt := persisted.CheckedAt
	checkCLIUpdate = func(context.Context, string, string, string) (*updater.Release, error) {
		return nil, errors.New("upstream unavailable")
	}
	if err := handleUpdate(context.Background(), "check", nil, "caslink-test", configDir, dataDir, t.TempDir()); err == nil || ExitCode(err) != 1 {
		t.Fatalf("failed --update check error = %v, want exit 1", err)
	}
	persisted, err = st.ReadUpdateCheck(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !persisted.CheckedAt.Equal(checkedAt) || persisted.Latest != "v1.2.4" || !persisted.Available {
		t.Fatalf("failed manual check overwrote the last success: %+v", persisted)
	}
}

func TestShowServerStatusReturnsFailureForUnhealthyResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(parsed.Host, "127.0.0.1:%d", &port); err != nil {
		t.Fatalf("parse test server port: %v", err)
	}
	err = showServerStatus("caslink-test", &config.ServerConfig{Server: config.ServerSettings{Port: port}}, mode.Detect("", "production"), filepath.Join(t.TempDir(), "missing.pid"))
	if err == nil || ExitCode(err) != 1 {
		t.Fatalf("showServerStatus() error = %v, exit code %d; want health failure code 1", err, ExitCode(err))
	}
}

func TestShowServerStatusReportsDisabledAndStartingI2P(t *testing.T) {
	for _, test := range []struct {
		name, payload, want string
	}{
		{name: "disabled", payload: `{"data":{"features":{"i2p":{"enabled":false,"state":"disabled"}}}}`, want: "I2P Eepsite: disabled"},
		{name: "starting", payload: `{"data":{"features":{"i2p":{"enabled":true,"running":false,"state":"starting"}}}}`, want: "I2P Eepsite: starting"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/server/healthz" {
					_, _ = io.WriteString(w, "healthy\n")
					return
				}
				_, _ = io.WriteString(w, test.payload)
			}))
			defer server.Close()
			parsed, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			var port int
			if _, err := fmt.Sscanf(parsed.Host, "127.0.0.1:%d", &port); err != nil {
				t.Fatalf("parse test server port: %v", err)
			}
			output := captureStdout(t, func() {
				if err := showServerStatus("caslink-test", &config.ServerConfig{Server: config.ServerSettings{Port: port}}, mode.Detect("", "production"), filepath.Join(t.TempDir(), "missing.pid")); err != nil {
					t.Fatalf("showServerStatus() error = %v", err)
				}
			})
			if !strings.Contains(output, test.want) {
				t.Errorf("output %q does not contain %q", output, test.want)
			}
		})
	}
}

func TestServiceCommandHelpAndUnknownCommand(t *testing.T) {
	output := captureStdout(t, func() {
		if err := runServiceCommand("help", "", "", "", "", "", ""); err != nil {
			t.Fatalf("runServiceCommand(help): %v", err)
		}
	})
	if !strings.Contains(strings.ToLower(output), "service") {
		t.Fatalf("service help output = %q", output)
	}
	err := runServiceCommand("unknown", "", "", "", "", "", "")
	if err == nil || ExitCode(err) != 2 {
		t.Fatalf("unknown service command error = %v, exit code %d; want usage code 2", err, ExitCode(err))
	}
}

func TestMaintenanceCommandsHandleHelpSetupAndUnknown(t *testing.T) {
	output := captureStdout(t, func() {
		if err := handleMaintenance(context.Background(), "help", nil, "", "", "", "/tmp/backups", "", "", "caslink-test"); err != nil {
			t.Fatalf("handleMaintenance(help): %v", err)
		}
	})
	if !strings.Contains(output, "Maintenance commands:") || !strings.Contains(output, "/tmp/backups/caslink-<timestamp>.tar.gz") {
		t.Fatalf("maintenance help output = %q", output)
	}
	configDir, dataDir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	setupOutput := captureStdout(t, func() {
		if err := handleMaintenance(context.Background(), "setup", nil, configDir, dataDir, "", "", t.TempDir(), "", "caslink-test"); err != nil {
			t.Fatalf("maintenance first-run setup: %v", err)
		}
	})
	setupToken, err := os.ReadFile(filepath.Join(configDir, "setup_token.txt"))
	if err != nil || len(strings.TrimSpace(string(setupToken))) != 64 || setupOutput != "" {
		t.Fatalf("first-run setup token length=%d output=%q err=%v", len(strings.TrimSpace(string(setupToken))), setupOutput, err)
	}
	if err := handleMaintenance(context.Background(), "setup", []string{"unexpected"}, configDir, dataDir, "", "", "", "", "caslink-test"); err == nil || ExitCode(err) != 2 {
		t.Fatalf("maintenance setup arguments error = %v, want usage code 2", err)
	}
	if err := handleMaintenance(context.Background(), "unknown", nil, "", "", "", "", "", "", "caslink-test"); err == nil || ExitCode(err) != 2 {
		t.Fatalf("unknown maintenance error = %v, want usage code 2", err)
	}
	if err := handleMaintenance(context.Background(), "restore", nil, "", "", "", "", "", "", "caslink-test"); err == nil || ExitCode(err) != 2 {
		t.Fatalf("restore without a file error = %v, want usage code 2", err)
	}
}

func TestRotatePendingSetupTokenChecksPersistedSetupState(t *testing.T) {
	for _, setup := range []struct {
		name      string
		primary   bool
		secondary bool
		recovery  bool
	}{{name: "pending"}, {name: "secondary admin without primary", secondary: true}, {name: "complete", primary: true}, {name: "recovery", primary: true, recovery: true}} {
		t.Run(setup.name, func(t *testing.T) {
			configDir, dataDir := t.TempDir(), t.TempDir()
			previous, err := config.EnsureSetupToken(configDir, true)
			if err != nil || previous == "" {
				t.Fatalf("create setup token: token=%q err=%v", previous, err)
			}
			cfg, err := config.LoadServerConfigFromDir(configDir)
			if err != nil {
				t.Fatal(err)
			}
			st, err := store.OpenStoreWithRuntimeConfig(cfg.Server.Database, cfg.Server.Cache, configDir, dataDir, cfg.Paths.Backup)
			if err != nil {
				t.Fatal(err)
			}
			if setup.primary {
				if err := service.NewAuthService(st).CreatePrimaryAdmin(context.Background(), "primary", "primary-password", "primary@example.test"); err != nil {
					t.Fatal(err)
				}
			}
			if setup.secondary {
				if _, err := st.UsersDB.ExecContext(context.Background(), `INSERT INTO admins (username,email,password_hash,is_primary) VALUES ('secondary','secondary@example.test','hash',0)`); err != nil {
					t.Fatal(err)
				}
			}
			if setup.recovery {
				previous, err = config.CreateSetupRecoveryToken(configDir)
				if err != nil || previous == "" {
					t.Fatalf("create recovery token: token=%q err=%v", previous, err)
				}
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			usersDBPath := filepath.Join(dataDir, "db", "users.db")
			before, err := os.ReadFile(usersDBPath)
			if err != nil {
				t.Fatal(err)
			}

			rotated, err := rotatePendingSetupToken(context.Background(), configDir, dataDir)
			if setup.primary && !setup.recovery {
				if rotated != "" || err == nil || ExitCode(err) != 2 || err.Error() != "setup is already complete" {
					t.Fatalf("completed setup rotation = (%q, %v), want usage refusal", rotated, err)
				}
				if !config.ValidateSetupToken(configDir, previous) {
					t.Fatal("completed setup refusal changed the stored setup token")
				}
				after, readErr := os.ReadFile(usersDBPath)
				if readErr != nil || !bytes.Equal(after, before) {
					t.Fatalf("completed setup refusal changed the database: read error=%v", readErr)
				}
				return
			}
			if err != nil || rotated == "" || rotated == previous {
				t.Fatalf("pending/recovery setup rotation = (%q, %v)", rotated, err)
			}
			if config.ValidateSetupToken(configDir, previous) || !config.ValidateSetupToken(configDir, rotated) {
				t.Fatal("pending setup rotation did not replace the token")
			}
		})
	}
}

func TestMaintenanceBackupAndRestoreRoundTrip(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	cacheDir := filepath.Join(root, "cache")
	backupDir := filepath.Join(root, "backups")
	for _, dir := range []string{configDir, dataDir, filepath.Join(cacheDir, "tmp")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := handleMaintenance(context.Background(), "backup", nil, configDir, dataDir, cacheDir, backupDir, "", "", "caslink-test"); err != nil {
		if errors.Is(err, backup.ErrSkippedDiskFull) {
			t.Skipf("maintenance backup correctly enforced the 90%% disk limit: %v", err)
		}
		t.Fatalf("maintenance backup error = %v", err)
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatal(err)
	}
	var archive string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tar.gz") {
			archive = filepath.Join(backupDir, entry.Name())
			break
		}
	}
	if archive == "" {
		t.Fatalf("backup directory %q contains no archive", backupDir)
	}
	restoredConfig := filepath.Join(root, "restored-config")
	restoredData := filepath.Join(root, "restored-data")
	if err := handleMaintenance(context.Background(), "restore", []string{archive}, restoredConfig, restoredData, "", "", "", "", "caslink-test"); err != nil {
		t.Fatalf("maintenance restore error = %v", err)
	}
	if info, err := os.Stat(filepath.Join(restoredData, "db", "server.db")); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		t.Fatalf("restored SQLite database = %v, error = %v", info, err)
	}
}

func TestRunWaitsForReadinessServesRequestAndStopsOnCancel(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		finished <- run(ctx, listener, func(runCtx context.Context, ln net.Listener, ready chan<- struct{}) error {
			mux := http.NewServeMux()
			mux.HandleFunc("/ready", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ready") })
			srv := &http.Server{Handler: mux}
			go func() {
				<-runCtx.Done()
				shutdownCtx, stop := context.WithTimeout(context.Background(), time.Second)
				defer stop()
				_ = srv.Shutdown(shutdownCtx)
			}()
			close(ready)
			err := srv.Serve(ln)
			if errors.Is(err, http.ErrServerClosed) && runCtx.Err() != nil {
				return nil
			}
			return err
		})
	}()
	response, err := http.Get("http://" + listener.Addr().String() + "/ready")
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK || string(body) != "ready" {
		t.Fatalf("response = %d %q, err %v", response.StatusCode, body, readErr)
	}
	cancel()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("run() after cancellation = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("run() did not return after cancellation")
	}
}

func TestRunWithReadyReturnsStartupFailureWithoutCallingReadyHook(t *testing.T) {
	wantErr := errors.New("server startup failed")
	readyHookCalled := false
	err := runWithReady(context.Background(), nil, func(_ context.Context, _ net.Listener, _ chan<- struct{}) error {
		return wantErr
	}, func() { readyHookCalled = true })
	if !errors.Is(err, wantErr) {
		t.Fatalf("runWithReady() error = %v, want %v", err, wantErr)
	}
	if readyHookCalled {
		t.Fatal("runWithReady() called the ready hook after startup failed")
	}
}

func TestClusterRestartEnvironmentOmitsDatabaseAndCacheSecrets(t *testing.T) {
	t.Setenv("DB_PASSWORD", "database-secret")
	t.Setenv("DB_TOKEN", "database-token")
	t.Setenv("CACHE_PASSWORD", "cache-secret")
	t.Setenv("CASLINK_TEST_ENV", "preserved")
	for _, entry := range clusterRestartEnvironment() {
		if strings.HasPrefix(entry, "DB_PASSWORD=") || strings.HasPrefix(entry, "DB_TOKEN=") || strings.HasPrefix(entry, "CACHE_PASSWORD=") {
			t.Errorf("restart environment leaked a service secret: %q", entry)
		}
	}
	if !strings.Contains(strings.Join(clusterRestartEnvironment(), "\n"), "CASLINK_TEST_ENV=preserved") {
		t.Fatal("restart environment dropped an unrelated variable")
	}
}

func TestStatusHealthURLUsesCanonicalPathAndBaseURL(t *testing.T) {
	for _, test := range []struct {
		name    string
		baseURL string
		want    string
	}{
		{name: "root", baseURL: "/", want: "http://127.0.0.1:64580/server/healthz"},
		{name: "prefix", baseURL: "/caslink/", want: "http://127.0.0.1:64580/caslink/server/healthz"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := statusHealthURL("http", 64580, test.baseURL)
			if got != test.want {
				t.Fatalf("statusHealthURL() = %q, want %q", got, test.want)
			}
		})
	}
	if got := statusHealthURL("https", 8443, "/"); got != "https://127.0.0.1:8443/server/healthz" {
		t.Fatalf("HTTPS statusHealthURL() = %q", got)
	}
}

func TestStartupEndpointURLsMatchBoundListenerSchemes(t *testing.T) {
	t.Setenv("DOMAIN", "")
	tests := []struct {
		name       string
		fqdn       string
		baseURL    string
		httpPort   int
		httpsPort  int
		sslEnabled bool
		want       []string
	}{
		{name: "dual ports", fqdn: "caslink.example.test", baseURL: "/links/", httpPort: 8090, httpsPort: 8443, sslEnabled: true, want: []string{"http://caslink.example.test:8090/links", "https://caslink.example.test:8443/links"}},
		{name: "standard dual ports", fqdn: "caslink.example.test", baseURL: "/", httpPort: 80, httpsPort: 443, sslEnabled: true, want: []string{"http://caslink.example.test", "https://caslink.example.test"}},
		{name: "single HTTPS port", fqdn: "caslink.example.test", baseURL: "/", httpPort: 8443, sslEnabled: true, want: []string{"https://caslink.example.test:8443"}},
		{name: "unresolved FQDN", baseURL: "/", httpPort: 8090, want: []string{""}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := startupEndpointURLs(test.fqdn, test.baseURL, test.httpPort, test.httpsPort, test.sslEnabled); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("startupEndpointURLs() = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestStatusHTTPClientVerifiesTLSUsingConfiguredFQDN(t *testing.T) {
	client := statusHTTPClient("caslink.example.test")
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		t.Fatal("expected a configured TLS transport")
	}
	if transport.TLSClientConfig.ServerName != "caslink.example.test" || transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("TLS config = %+v; expected verified FQDN certificate", transport.TLSClientConfig)
	}
}

func TestReadinessEndpointSelectsActiveListener(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.ServerSettings
		want string
	}{
		{name: "HTTP with TLS on a separate port", cfg: config.ServerSettings{Port: 8080, HTTPSPort: 8443, SSL: config.SSLConfig{Enabled: true}}, want: "http"},
		{name: "HTTPS listener", cfg: config.ServerSettings{Port: 8443, SSL: config.SSLConfig{Enabled: true}}, want: "https"},
		{name: "implicit HTTPS port", cfg: config.ServerSettings{Port: 443}, want: "https"},
		{name: "plain HTTP", cfg: config.ServerSettings{Port: 8080}, want: "http"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			protocol, port := readinessEndpoint(test.cfg)
			if protocol != test.want || port != test.cfg.Port {
				t.Fatalf("readinessEndpoint() = (%q, %d), want (%q, %d)", protocol, port, test.want, test.cfg.Port)
			}
		})
	}
}

func TestProbeUpdateReadiness(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close readiness listener: %v", err)
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	// The readiness probe targets loopback by design; serve on that exact URL.
	httpServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })}
	go func() { _ = httpServer.Serve(listener) }()
	t.Cleanup(func() { _ = httpServer.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := probeUpdateReadiness(ctx, "http", port, "/", ""); err != nil {
		t.Fatalf("probeUpdateReadiness() error = %v", err)
	}

	failureCtx, failureCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer failureCancel()
	if err := probeUpdateReadiness(failureCtx, "http", port+1, "/", ""); err == nil {
		t.Fatal("probeUpdateReadiness() accepted an unavailable health endpoint")
	}
}

func TestPrepareElevatedUpdateWithoutStagedFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("elevated staged updates are not applied on Windows")
	}
	version, err := prepareElevatedUpdate(context.Background(), t.TempDir(), t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatalf("prepareElevatedUpdate() error = %v", err)
	}
	if version != "" {
		t.Fatalf("prepareElevatedUpdate() version = %q, want no update", version)
	}
}

func TestRemoveStagedUpdateRemovesCandidateAndMetadata(t *testing.T) {
	dataDir := t.TempDir()
	for _, path := range []string{updater.StagedBinaryPath(dataDir), updater.StagedDigestPath(dataDir), updater.StagedUpdateMetadataPath(dataDir)} {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("staged"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeStagedUpdate(dataDir); err != nil {
		t.Fatalf("removeStagedUpdate() error = %v", err)
	}
	for _, path := range []string{updater.StagedBinaryPath(dataDir), updater.StagedDigestPath(dataDir), updater.StagedUpdateMetadataPath(dataDir)} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("staged path %q remains or could not be checked: %v", path, err)
		}
	}
}

func TestDefaultListenPortUsesContainerPort(t *testing.T) {
	got, err := defaultListenPort(true)
	if err != nil {
		t.Fatal(err)
	}
	if got != 80 {
		t.Fatalf("defaultListenPort(true) = %d, want 80", got)
	}
}

func TestDefaultListenPortSelectsDocumentedRandomRange(t *testing.T) {
	got, err := defaultListenPort(false)
	if err != nil {
		t.Fatal(err)
	}
	if got < 64000 || got > 64999 {
		t.Fatalf("defaultListenPort(false) = %d, want 64000-64999", got)
	}
}

// TestCurrentBranchMissingFileDefaultsStable verifies a config dir with no
// persisted branch selection falls back to "stable".
func TestCurrentBranchMissingFileDefaultsStable(t *testing.T) {
	dir := t.TempDir()
	if got := currentBranch(dir); got != "stable" {
		t.Errorf("currentBranch() = %q, want stable", got)
	}
}

// TestCurrentBranchValidValues verifies each of the three valid channel
// names round-trips through saveBranch/currentBranch.
func TestCurrentBranchValidValues(t *testing.T) {
	for _, branch := range []string{"stable", "beta", "devel", "daily"} {
		t.Run(branch, func(t *testing.T) {
			dir := t.TempDir()
			if err := saveBranch(dir, branch); err != nil {
				t.Fatalf("saveBranch() error: %v", err)
			}
			want := branch
			if branch == "daily" {
				want = "devel"
			}
			if got := currentBranch(dir); got != want {
				t.Errorf("currentBranch() = %q, want %q", got, want)
			}
		})
	}
}

// TestCurrentBranchInvalidValueFallsBackToStable verifies a corrupted or
// hand-edited marker file with an unrecognized value is not trusted and
// falls back to "stable" rather than propagating garbage.
func TestCurrentBranchInvalidValueFallsBackToStable(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(areaDir, "maintenance.yml"), []byte("update:\n  branch: nonsense\n"), 0o600); err != nil {
		t.Fatalf("failed to seed branch file: %v", err)
	}
	if got := currentBranch(dir); got != "stable" {
		t.Errorf("currentBranch() = %q, want stable for invalid persisted value", got)
	}
}

// TestCurrentBranchTrimsWhitespace verifies surrounding whitespace/newlines
// in the persisted file do not prevent a match.
func TestCurrentBranchTrimsWhitespace(t *testing.T) {
	dir := t.TempDir()
	areaDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(areaDir, "maintenance.yml"), []byte("update:\n  branch: '  beta  '\n"), 0o600); err != nil {
		t.Fatalf("failed to seed branch file: %v", err)
	}
	if got := currentBranch(dir); got != "beta" {
		t.Errorf("currentBranch() = %q, want beta", got)
	}
}

// TestSaveBranchCreatesConfigDir verifies saveBranch creates a missing
// config directory rather than failing.
func TestSaveBranchCreatesConfigDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "config")
	if err := saveBranch(dir, "daily"); err != nil {
		t.Fatalf("saveBranch() error: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatalf("failed to read persisted update config: %v", err)
	}
	if !strings.Contains(string(data), "branch: devel") {
		t.Errorf("maintenance config did not persist canonical devel branch: %s", data)
	}
}
