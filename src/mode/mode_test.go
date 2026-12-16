package mode

import (
	"os"
	"testing"
)

// TestModeStringAndPredicates verifies the small accessor methods on Mode.
func TestModeStringAndPredicates(t *testing.T) {
	if Production.String() != "production" {
		t.Errorf("Production.String() = %q, want %q", Production.String(), "production")
	}
	if Development.String() != "development" {
		t.Errorf("Development.String() = %q, want %q", Development.String(), "development")
	}
	if !Production.IsProduction() {
		t.Error("Production.IsProduction() = false, want true")
	}
	if Production.IsDevelopment() {
		t.Error("Production.IsDevelopment() = true, want false")
	}
	if !Development.IsDevelopment() {
		t.Error("Development.IsDevelopment() = false, want true")
	}
	if Development.IsProduction() {
		t.Error("Development.IsProduction() = true, want false")
	}
	if Debug.String() != "debug" || !Debug.IsDevelopment() || Debug.IsProduction() {
		t.Error("Debug mode accessors do not match the debug mode contract")
	}
}

// clearModeEnv unsets every environment variable Detect consults so each
// test starts from a clean slate regardless of the host's own environment.
func clearModeEnv(t *testing.T) {
	t.Helper()
	for _, v := range []string{"MODE", "CASLINK_MODE", "APP_ENV", "ENV", "ENVIRONMENT", "DEBUG"} {
		t.Setenv(v, "")
	}
}

// TestDetectDefaultIsProduction verifies that with no CLI flag, no env vars,
// and no config value, Detect falls back to Production (safe default).
func TestDetectDefaultIsProduction(t *testing.T) {
	clearModeEnv(t)
	if got := Detect("", ""); got != Production {
		t.Errorf("Detect(\"\", \"\") = %q, want %q", got, Production)
	}
}

// TestDetectCLIFlagWinsOverEverything verifies priority 1: the CLI flag
// wins even when env vars and DEBUG disagree.
func TestDetectCLIFlagWinsOverEverything(t *testing.T) {
	clearModeEnv(t)
	t.Setenv("MODE", "development")
	t.Setenv("DEBUG", "true")

	if got := Detect("production", "development"); got != Production {
		t.Errorf("Detect(\"production\", \"development\") = %q, want %q (CLI flag must win)", got, Production)
	}
}

// TestDetectEnvVarWinsOverConfig verifies priority 2: an env var wins over
// the config file value, independently of the DEBUG flag.
func TestDetectEnvVarWinsOverConfigAndDebug(t *testing.T) {
	clearModeEnv(t)
	t.Setenv("MODE", "production")
	t.Setenv("DEBUG", "true")

	if got := Detect("", "development"); got != Production {
		t.Errorf("Detect(\"\", \"development\") with MODE=production, DEBUG=true = %q, want %q", got, Production)
	}
}

// TestDetectIgnoresUnsupportedModeEnvironmentAliases verifies PART 5 limits
// mode selection to MODE and does not treat generic aliases as overrides.
func TestDetectIgnoresUnsupportedModeEnvironmentAliases(t *testing.T) {
	clearModeEnv(t)
	t.Setenv("CASLINK_MODE", "development")
	t.Setenv("APP_ENV", "development")
	t.Setenv("ENV", "development")
	t.Setenv("ENVIRONMENT", "development")
	if got := Detect("", "production"); got != Production {
		t.Errorf("Detect with unsupported mode aliases = %q, want %q", got, Production)
	}
}

// TestDetectDebugEnvDoesNotChangeMode verifies that DEBUG controls diagnostic
// endpoints independently of the selected application mode.
func TestDetectDebugEnvDoesNotChangeMode(t *testing.T) {
	clearModeEnv(t)
	t.Setenv("DEBUG", "true")

	if got := Detect("", "production"); got != Production {
		t.Errorf("Detect(\"\", \"production\") with DEBUG=true = %q, want %q", got, Production)
	}
}

// TestDetectConfigModeUsedWhenNoFlagOrEnv verifies priority 3: the config
// file's mode is used only when CLI and MODE are absent.
func TestDetectConfigModeUsedWhenNoFlagOrEnv(t *testing.T) {
	clearModeEnv(t)
	if got := Detect("", "development"); got != Development {
		t.Errorf("Detect(\"\", \"development\") = %q, want %q", got, Development)
	}
}

// TestDetectModeDebugDebugFalseEdgeCase verifies MODE=debug defaults the
// mode to debug even when the independent DEBUG flag is false.
func TestDetectModeDebugDebugFalseEdgeCase(t *testing.T) {
	clearModeEnv(t)
	t.Setenv("MODE", "debug")
	t.Setenv("DEBUG", "false")

	got := Detect("", "")
	if got != Debug {
		t.Errorf("Detect with MODE=debug DEBUG=false = %q, want %q", got, Debug)
	}
	if !got.IsDevelopment() {
		t.Error("resolved mode should report IsDevelopment() = true")
	}
}

// TestDetectFalsyDebugDoesNotChangeMode verifies a falsy DEBUG value does
// not select a different application mode.
func TestDetectFalsyDebugDoesNotChangeMode(t *testing.T) {
	clearModeEnv(t)
	t.Setenv("DEBUG", "false")

	if got := Detect("", ""); got != Production {
		t.Errorf("Detect(\"\", \"\") with DEBUG=false = %q, want %q", got, Production)
	}
}

// TestParseModeNormalization exercises parseMode's case-insensitivity,
// whitespace trimming, and safe fallback to Production for unknown input,
// via the exported Detect(cliMode, "") entry point.
func TestParseModeNormalization(t *testing.T) {
	clearModeEnv(t)

	tests := []struct {
		input string
		want  Mode
	}{
		{"development", Development},
		{"dev", Development},
		{"devel", Development},
		{"debug", Debug},
		{"DEVELOPMENT", Development},
		{"  development  ", Development},
		{"Dev", Development},
		{"production", Production},
		{"prod", Production},
		{"release", Production},
		{"PRODUCTION", Production},
		{"", Production},
		{"nonsense", Production},
		{"  ", Production},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			if got := Detect(tt.input, ""); got != tt.want {
				t.Errorf("Detect(%q, \"\") = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

// TestIsContainerEnvVarDetection verifies that any of the recognized
// container-indicator environment variables cause IsContainer to report
// true. It does not assert the false case, since the host running this
// test suite may itself be a container (e.g. the CI Docker toolchain
// image), which would make a "not a container" assertion environment
// dependent and flaky.
func TestIsContainerEnvVarDetection(t *testing.T) {
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("RC_SVCNAME", "")
	for _, envVar := range []string{"KUBERNETES_SERVICE_HOST", "CONTAINER", "DOCKER_CONTAINER"} {
		t.Run(envVar, func(t *testing.T) {
			t.Setenv(envVar, "1")
			if !IsContainer() {
				t.Errorf("IsContainer() = false with %s set, want true", envVar)
			}
		})
	}
}

func TestDetectContainerSignals(t *testing.T) {
	tests := []struct {
		name       string
		env        map[string]string
		files      map[string]bool
		cgroup     string
		parentName string
		want       bool
	}{
		{name: "docker marker", files: map[string]bool{"/.dockerenv": true}, want: true},
		{name: "container environment", env: map[string]string{"container": "incus"}, want: true},
		{name: "container cgroup", cgroup: "0::/docker/abc", want: true},
		{name: "container init", parentName: "catatonit", want: true},
		{name: "plain host cgroup", cgroup: "0::/user.slice", want: false},
		{name: "service manager wins", env: map[string]string{"container": "lxc", "INVOCATION_ID": "systemd"}, files: map[string]bool{"/.dockerenv": true}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getenv := func(key string) string { return tt.env[key] }
			fileExists := func(path string) bool { return tt.files[path] }
			readFile := func(path string) ([]byte, error) {
				if path == "/proc/1/cgroup" {
					return []byte(tt.cgroup), nil
				}
				return nil, os.ErrNotExist
			}
			got := detectContainer(getenv, fileExists, readFile, func() string { return tt.parentName })
			if got != tt.want {
				t.Errorf("detectContainer() = %t, want %t", got, tt.want)
			}
		})
	}
}
