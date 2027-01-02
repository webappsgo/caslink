package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	clientcfg "github.com/webappsgo/caslink/src/client/config"
)

// captureStdout redirects os.Stdout for the duration of f and returns
// everything written to it. Reading happens concurrently in a goroutine so
// output larger than the pipe buffer cannot deadlock the writer.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe() error = %v", err)
	}
	os.Stdout = w
	outCh := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		outCh <- buf.String()
	}()
	f()
	os.Stdout = orig
	_ = w.Close()
	out := <-outCh
	_ = r.Close()
	return out
}

func TestFlagValue(t *testing.T) {
	tests := []struct {
		name string
		args []string
		flag string
		want string
	}{
		{"space separated", []string{"--server", "https://x.com"}, "--server", "https://x.com"},
		{"equals separated", []string{"--server=https://x.com"}, "--server", "https://x.com"},
		{"last repeated value wins", []string{"--server", "https://first.example", "--server=https://second.example"}, "--server", "https://second.example"},
		{"command flags do not hide later global flags", []string{"create", "--code", "short", "--server=https://x.com"}, "--server", "https://x.com"},
		{"missing", []string{"list"}, "--server", ""},
		{"flag is last token, no value", []string{"list", "--server"}, "--server", ""},
		{"empty args", nil, "--server", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := flagValue(tt.args, tt.flag); got != tt.want {
				t.Errorf("flagValue(%v, %q) = %q, want %q", tt.args, tt.flag, got, tt.want)
			}
		})
	}
}

func TestParseCLIFlags(t *testing.T) {
	defaults, _, err := parseCLIFlags(nil)
	if err != nil {
		t.Fatalf("parseCLIFlags() defaults error = %v", err)
	}
	if defaults.Color != "auto" {
		t.Fatalf("default color mode = %q, want auto", defaults.Color)
	}
	parsed, remaining, err := parseCLIFlags([]string{"--server", "https://caslink.test", "--color=no", "--shell", "completions", "fish"})
	if err != nil {
		t.Fatalf("parseCLIFlags() error = %v", err)
	}
	if parsed.Server != "https://caslink.test" || parsed.Color != "no" || parsed.Shell != "completions" {
		t.Fatalf("parsed flags = %#v", parsed)
	}
	if len(remaining) != 1 || remaining[0] != "fish" {
		t.Fatalf("remaining args = %v, want [fish]", remaining)
	}

	parsed, _, err = parseCLIFlags([]string{"--update=yes", "-h", "-v", "--debug", "--prompt"})
	if err != nil {
		t.Fatalf("parseCLIFlags() special flags error = %v", err)
	}
	if parsed.Update != "yes" || !parsed.Help || !parsed.Version || !parsed.Debug || !parsed.Prompt {
		t.Fatalf("parsed special flags = %#v", parsed)
	}
}

func TestStripGlobalFlags(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "removes valued flags and their values",
			args: []string{"--server", "https://x.com", "list"},
			want: []string{"list"},
		},
		{
			name: "removes selected config profile",
			args: []string{"--config", "dev", "list"},
			want: []string{"list"},
		},
		{
			name: "removes equals-style valued flags",
			args: []string{"--output=json", "list"},
			want: []string{"list"},
		},
		{
			name: "removes bool flags without consuming next token",
			args: []string{"--debug", "list", "abc"},
			want: []string{"list", "abc"},
		},
		{
			name: "leaves subcommand args untouched",
			args: []string{"create", "https://caslink.test", "--code", "abc"},
			want: []string{"create", "https://caslink.test", "--code", "abc"},
		},
		{
			name: "empty input yields nil",
			args: nil,
			want: nil,
		},
		{
			name: "all flags stripped yields nil",
			args: []string{"--debug", "--server", "https://x.com"},
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := stripGlobalFlags(tt.args)
			if len(got) != len(tt.want) {
				t.Fatalf("stripGlobalFlags(%v) = %v, want %v", tt.args, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("stripGlobalFlags(%v)[%d] = %q, want %q", tt.args, i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestFullVersionString(t *testing.T) {
	origV, origC, origB, origS := Version, CommitID, BuildDate, OfficialSite
	defer func() { Version, CommitID, BuildDate, OfficialSite = origV, origC, origB, origS }()

	Version = "1.2.3"
	CommitID = "N/A"
	BuildDate = "N/A"
	OfficialSite = ""
	if got, want := fullVersionString(), "caslink-cli 1.2.3"; got != want {
		t.Errorf("fullVersionString() = %q, want %q", got, want)
	}

	CommitID = "abc1234"
	BuildDate = "2026-01-01"
	OfficialSite = "https://caslink.casapps.us"
	got := fullVersionString()
	want := "caslink-cli 1.2.3 (abc1234) built 2026-01-01 — https://caslink.casapps.us"
	if got != want {
		t.Errorf("fullVersionString() = %q, want %q", got, want)
	}
}

func TestResolveToken_Priority(t *testing.T) {
	dir := t.TempDir()

	tokenFilePath := filepath.Join(dir, "tokenfile")
	if err := os.WriteFile(tokenFilePath, []byte("  from-token-file  \n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	t.Run("token-file flag wins first", func(t *testing.T) {
		cfg := &clientcfg.CLIConfig{Token: "from-config"}
		t.Setenv("CASLINK_TOKEN", "from-env")
		got := resolveToken(cfg, []string{"--token-file", tokenFilePath})
		if got != "from-token-file" {
			t.Errorf("resolveToken() = %q, want %q", got, "from-token-file")
		}
	})

	t.Run("env var wins over config", func(t *testing.T) {
		cfg := &clientcfg.CLIConfig{Token: "from-config"}
		t.Setenv("CASLINK_TOKEN", "from-env")
		got := resolveToken(cfg, nil)
		if got != "from-env" {
			t.Errorf("resolveToken() = %q, want %q", got, "from-env")
		}
	})

	t.Run("config token used when no flag or env", func(t *testing.T) {
		cfg := &clientcfg.CLIConfig{Token: "from-config"}
		t.Setenv("CASLINK_TOKEN", "")
		got := resolveToken(cfg, nil)
		if got != "from-config" {
			t.Errorf("resolveToken() = %q, want %q", got, "from-config")
		}
	})

	t.Run("empty when nothing configured", func(t *testing.T) {
		cfg := &clientcfg.CLIConfig{}
		t.Setenv("CASLINK_TOKEN", "")
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		got := resolveToken(cfg, nil)
		if got != "" {
			t.Errorf("resolveToken() = %q, want empty", got)
		}
	})

	t.Run("nonexistent token-file falls through to env", func(t *testing.T) {
		cfg := &clientcfg.CLIConfig{}
		t.Setenv("CASLINK_TOKEN", "from-env")
		got := resolveToken(cfg, []string{"--token-file", filepath.Join(dir, "does-not-exist")})
		if got != "from-env" {
			t.Errorf("resolveToken() = %q, want %q", got, "from-env")
		}
	})
}

func TestApplyFlagOverrides(t *testing.T) {
	cfg := &clientcfg.CLIConfig{Lang: "en", Color: "auto"}
	applyFlagOverrides(cfg, []string{"--lang", "fr", "--color", "no"})
	if cfg.Lang != "fr" {
		t.Errorf("Lang = %q, want fr", cfg.Lang)
	}
	if cfg.Color != "no" {
		t.Errorf("Color = %q, want no", cfg.Color)
	}
}

func TestApplyFlagOverrides_NoFlagsLeavesDefaults(t *testing.T) {
	cfg := &clientcfg.CLIConfig{Lang: "en", Color: "auto"}
	applyFlagOverrides(cfg, nil)
	if cfg.Lang != "en" {
		t.Errorf("Lang = %q, want en (unchanged)", cfg.Lang)
	}
	if cfg.Color != "auto" {
		t.Errorf("Color = %q, want auto (unchanged)", cfg.Color)
	}
}

func TestPrintHelp(t *testing.T) {
	out := captureStdout(t, printHelp)
	for _, want := range []string{
		"Usage:", "-h, --help", "-v, --version", "--server URL", "--prompt", "--shell completions [SHELL]", "--shell init [SHELL]",
		"login", "logout", "list", "create <url>", "get <code>", "delete <code>",
		"qr <code>", "stats <code>", "version",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printHelp() output missing %q:\n%s", want, out)
		}
	}
}

func TestPrintVersion(t *testing.T) {
	origV := Version
	defer func() { Version = origV }()
	Version = "9.9.9"

	out := captureStdout(t, printVersion)
	want := "caslink-cli 9.9.9\n"
	if out != want {
		t.Errorf("printVersion() output = %q, want %q", out, want)
	}
}

func TestPrintCompletions_Bash(t *testing.T) {
	out := captureStdout(t, func() { printCompletions("bash") })
	if !strings.Contains(out, "bash completion for") {
		t.Errorf("printCompletions(bash) missing header:\n%s", out)
	}
	if !strings.Contains(out, "login logout list create get delete qr stats version") {
		t.Errorf("printCompletions(bash) missing commands list:\n%s", out)
	}
	if !strings.Contains(out, "complete -F _") {
		t.Errorf("printCompletions(bash) missing complete directive:\n%s", out)
	}
}

func TestPrintCompletions_Zsh(t *testing.T) {
	out := captureStdout(t, func() { printCompletions("zsh") })
	if !strings.Contains(out, "zsh completion for") {
		t.Errorf("printCompletions(zsh) missing header:\n%s", out)
	}
	if !strings.Contains(out, "compdef _") {
		t.Errorf("printCompletions(zsh) missing compdef directive:\n%s", out)
	}
	if !strings.Contains(out, "login:Authenticate") {
		t.Errorf("printCompletions(zsh) missing command description:\n%s", out)
	}
}

func TestPrintCompletions_Fish(t *testing.T) {
	out := captureStdout(t, func() { printCompletions("fish") })
	if !strings.Contains(out, "__fish_use_subcommand -a login") {
		t.Errorf("printCompletions(fish) missing login subcommand:\n%s", out)
	}
	if !strings.Contains(out, "-l output") {
		t.Errorf("printCompletions(fish) missing --output flag:\n%s", out)
	}
}

func TestPrintCompletions_POSIXAndPowerShell(t *testing.T) {
	for _, shell := range []string{"sh", "dash", "ksh", "powershell", "pwsh"} {
		t.Run(shell, func(t *testing.T) {
			out := captureStdout(t, func() { printCompletions(shell) })
			if !strings.Contains(out, "login") || !strings.Contains(out, "create") {
				t.Fatalf("completion output for %s omitted commands: %s", shell, out)
			}
		})
	}
}

func TestHandleShellCommand(t *testing.T) {
	if code := handleShellCommand([]string{"completions", "bash"}); code != 0 {
		t.Fatalf("completion command exit code = %d, want 0", code)
	}
	if code := handleShellCommand([]string{"init", "powershell"}); code != 0 {
		t.Fatalf("init command exit code = %d, want 0", code)
	}
	if code := handleShellCommand(nil); code != 2 {
		t.Fatalf("missing shell command exit code = %d, want 2", code)
	}
}

func TestShellDetectionHelpAndInitCommands(t *testing.T) {
	t.Setenv("SHELL", "/usr/bin/zsh")
	if got := detectShell(); got != "zsh" {
		t.Fatalf("detectShell() = %q, want zsh", got)
	}
	t.Setenv("SHELL", "")
	if got := detectShell(); got != "bash" {
		t.Fatalf("detectShell() without SHELL = %q, want bash", got)
	}
	if !supportedShell("pwsh") || supportedShell("fishy") {
		t.Fatal("supportedShell returned an invalid result")
	}
	if got := captureStdout(t, printShellHelp); !strings.Contains(got, "Supported shells") {
		t.Fatalf("shell help omitted supported shells: %s", got)
	}
	for _, shell := range []string{"bash", "zsh", "fish", "sh", "dash", "ksh", "powershell", "pwsh"} {
		t.Run(shell, func(t *testing.T) {
			out := captureStdout(t, func() { printShellInit(shell) })
			if out == "" || !strings.Contains(out, "--shell completions") {
				t.Fatalf("shell init for %s = %q", shell, out)
			}
		})
	}
}

// runHelperProcess re-invokes the current test binary, selecting only the
// named test, with GO_TEST_HELPER=1 set so the target test can branch into
// its "run the exit-triggering code and return" half instead of asserting.
// This is the standard idiom for testing os.Exit paths in Go, since exiting
// the actual test process would abort the whole `go test` run.
func runHelperProcess(t *testing.T, testName string) (stdout, stderr string, exitCode int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^"+testName+"$")
	cmd.Env = append(os.Environ(), "GO_TEST_HELPER=1")
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("runHelperProcess(%s) unexpected error type: %v", testName, err)
		}
	}
	return outBuf.String(), errBuf.String(), code
}

func runMainProcess(t *testing.T, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestMainProcessHelper$")
	cmd.Env = append(os.Environ(), "GO_TEST_MAIN_HELPER=1", "GO_TEST_MAIN_ARGS="+strings.Join(args, "\x1f"))
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("runMainProcess() unexpected error: %v", err)
		}
	}
	return outBuf.String(), errBuf.String(), code
}

func TestMainProcessHelper(t *testing.T) {
	if os.Getenv("GO_TEST_MAIN_HELPER") != "1" {
		return
	}
	os.Args = append([]string{"caslink-cli"}, strings.Split(os.Getenv("GO_TEST_MAIN_ARGS"), "\x1f")...)
	main()
}

func TestMainFastPaths(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "help", args: []string{"--help"}, want: "Usage:"},
		{name: "version", args: []string{"--version"}, want: "caslink-cli"},
		{name: "shell help", args: []string{"--shell", "--help"}, want: "shell"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, code := runMainProcess(t, tt.args...)
			if code != 0 {
				t.Fatalf("main() exit code = %d; stderr=%q", code, stderr)
			}
			if !strings.Contains(strings.ToLower(stdout), strings.ToLower(tt.want)) {
				t.Fatalf("main() output %q does not contain %q", stdout, tt.want)
			}
		})
	}
	stdout, stderr, code := runMainProcess(t, "--version")
	if code != 0 {
		t.Fatalf("one-shot version command exit code = %d; stderr=%q", code, stderr)
	}
	if strings.Contains(stdout, "Server:") {
		t.Fatalf("one-shot version command printed startup banner: %q", stdout)
	}
}

func TestMainFastPathsDoNotCreateClientState(t *testing.T) {
	base := t.TempDir()
	configHome := filepath.Join(base, "config")
	t.Setenv("XDG_CONFIG_HOME", configHome)
	t.Setenv("APPDATA", configHome)
	for _, args := range [][]string{{"--help"}, {"--version"}, {"--shell", "completions", "bash"}} {
		_, stderr, code := runMainProcess(t, args...)
		if code != 0 {
			t.Fatalf("main(%v) exit code = %d; stderr=%q", args, code, stderr)
		}
		if _, err := os.Lstat(configHome); !os.IsNotExist(err) {
			t.Fatalf("main(%v) created client configuration state: %v", args, err)
		}
	}
}

func TestPrintCompletions_UnknownShell(t *testing.T) {
	if os.Getenv("GO_TEST_HELPER") == "1" {
		os.Exit(handleShellCommand([]string{"completions", "unknown"}))
	}
	_, stderr, code := runHelperProcess(t, "TestPrintCompletions_UnknownShell")
	if code != 2 {
		t.Errorf("exit code = %d, want 2", code)
	}
	if strings.TrimSpace(stderr) == "" {
		t.Error("unsupported shell error was not written to stderr")
	}
}

func TestColorPreference(t *testing.T) {
	for _, test := range []struct {
		value string
		want  *bool
		bad   bool
	}{
		{value: "auto"},
		{value: "yes", want: boolPointer(true)},
		{value: "no", want: boolPointer(false)},
		{value: "sometimes", bad: true},
	} {
		got, err := colorPreference(test.value)
		if (err != nil) != test.bad {
			t.Fatalf("colorPreference(%q) error = %v, want bad=%t", test.value, err, test.bad)
		}
		if !test.bad && (got == nil) != (test.want == nil) {
			t.Fatalf("colorPreference(%q) = %v, want %v", test.value, got, test.want)
		}
		if got != nil && test.want != nil && *got != *test.want {
			t.Fatalf("colorPreference(%q) = %t, want %t", test.value, *got, *test.want)
		}
	}
}

func TestOutputPreferencesApplyEnvironmentAndFlagPrecedence(t *testing.T) {
	t.Setenv("CASLINK_OUTPUT_COLOR", "no")
	t.Setenv("CASLINK_OUTPUT_EMOJI", "true")
	cfg := &clientcfg.CLIConfig{Color: "yes", Emoji: boolPointer(false)}
	if err := clientcfg.ApplyEnvironmentOverrides(cfg); err != nil {
		t.Fatalf("ApplyEnvironmentOverrides() error = %v", err)
	}

	color, emoji, err := outputPreferences(cfg, "")
	if err != nil {
		t.Fatalf("outputPreferences() error = %v", err)
	}
	if color == nil || *color {
		t.Fatalf("environment color = %v, want false", color)
	}
	if emoji == nil || !*emoji {
		t.Fatalf("environment emoji = %v, want true", emoji)
	}

	color, emoji, err = outputPreferences(cfg, "yes")
	if err != nil {
		t.Fatalf("outputPreferences() with flag error = %v", err)
	}
	if color == nil || !*color {
		t.Fatalf("flag color = %v, want true", color)
	}
	if emoji == nil || !*emoji {
		t.Fatalf("flag changed environment emoji preference = %v, want true", emoji)
	}

}
