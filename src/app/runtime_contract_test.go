package app

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/mode"
	"github.com/webappsgo/caslink/src/server"
)

var serviceManagerEnvironment = []string{
	"INVOCATION_ID",
	"NOTIFY_SOCKET",
	"RC_SVCNAME",
	"LAUNCHD_SOCKET",
	"RUNSVC",
	"S6_SERVICE_NAME",
}

func clearRuntimeEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range append(append([]string(nil), serviceManagerEnvironment...), "_DAEMON_CHILD") {
		t.Setenv(name, "")
	}
}

func TestResolveOutputPreferencesUsesEnvironmentAndCLIOverrides(t *testing.T) {
	t.Setenv("CASLINK_OUTPUT_COLOR", "no")
	t.Setenv("CASLINK_OUTPUT_EMOJI", "true")
	cfg := config.DefaultConfig()
	cfg.Output.Color = "yes"
	emoji := false
	cfg.Output.Emoji = &emoji

	color, configuredEmoji, err := resolveOutputPreferences(cfg)
	if err != nil {
		t.Fatalf("resolveOutputPreferences() error = %v", err)
	}
	if color == nil || *color {
		t.Fatalf("environment color = %v, want false", color)
	}
	if configuredEmoji == nil || !*configuredEmoji {
		t.Fatalf("environment emoji = %v, want true", configuredEmoji)
	}

	cfg.CLI.ColorFlagSet = true
	cfg.CLI.ColorMode = "yes"
	color, _, err = resolveOutputPreferences(cfg)
	if err != nil {
		t.Fatalf("resolveOutputPreferences() with CLI override error = %v", err)
	}
	if color == nil || !*color {
		t.Fatalf("CLI color = %v, want true", color)
	}

	t.Setenv("CASLINK_OUTPUT_COLOR", "sometimes")
	cfg.CLI.ColorFlagSet = false
	if _, _, err := resolveOutputPreferences(cfg); err == nil {
		t.Fatal("resolveOutputPreferences() with invalid color environment succeeded")
	}
}

func TestShouldDaemonizeHonorsManualStartAndRuntimeGuards(t *testing.T) {
	clearRuntimeEnvironment(t)

	tests := []struct {
		name       string
		flag       bool
		configured bool
		container  bool
		service    bool
		child      string
		manager    string
		want       bool
	}{
		{name: "explicit manual daemon", flag: true, want: true},
		{name: "configured manual daemon", configured: true, want: true},
		{name: "foreground default", want: false},
		{name: "container stays foreground", flag: true, container: true, want: false},
		{name: "service start stays foreground", flag: true, service: true, want: false},
		{name: "daemon child does not recurse", flag: true, child: "1", want: false},
		{name: "service manager stays foreground", configured: true, manager: "test", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clearRuntimeEnvironment(t)
			if test.child != "" {
				t.Setenv("_DAEMON_CHILD", test.child)
			}
			if test.manager != "" {
				t.Setenv("INVOCATION_ID", test.manager)
			}
			if got := shouldDaemonize(test.flag, test.configured, test.container, test.service); got != test.want {
				t.Fatalf("shouldDaemonize() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestUnderServiceManagerRecognizesEachSupportedEnvironment(t *testing.T) {
	clearRuntimeEnvironment(t)
	if underServiceManager() {
		t.Fatal("empty service-manager variables were detected as active")
	}
	for _, name := range serviceManagerEnvironment {
		t.Run(name, func(t *testing.T) {
			clearRuntimeEnvironment(t)
			t.Setenv(name, "active")
			if !underServiceManager() {
				t.Fatalf("underServiceManager() = false with %s set", name)
			}
		})
	}
}

func TestHasCLIFlagSupportsEqualsAndStopsAfterSeparator(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want bool
	}{
		{name: "empty", args: nil, want: false},
		{name: "exact", args: []string{"--address", "127.0.0.1"}, want: true},
		{name: "equals", args: []string{"--address=127.0.0.1"}, want: true},
		{name: "longer flag is distinct", args: []string{"--address-family=ipv6"}, want: false},
		{name: "separator ends flag scan", args: []string{"--", "--address"}, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hasCLIFlag(test.args, "address"); got != test.want {
				t.Fatalf("hasCLIFlag(%v, address) = %v, want %v", test.args, got, test.want)
			}
		})
	}
}

func TestBindPrivilegedListenersSkipsUnprivilegedAndRejectsInvalidAddress(t *testing.T) {
	listeners, err := bindPrivilegedListeners("127.0.0.1", 1024, 65535)
	if err != nil {
		t.Fatalf("unprivileged ports should be bound later: %v", err)
	}
	if listeners.HTTP != nil || listeners.HTTPS != nil {
		t.Fatal("unprivileged ports were pre-bound")
	}
	if _, err := bindPrivilegedListeners("invalid address", 80, 0); err == nil || !strings.Contains(err.Error(), "bind privileged HTTP port 80") {
		t.Fatalf("invalid privileged HTTP bind error = %v", err)
	}
}

func TestCloseListenersClosesBothAndAcceptsNil(t *testing.T) {
	closeListeners(server.ServerListeners{})
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for HTTP test socket: %v", err)
	}
	second, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = first.Close()
		t.Fatalf("listen for HTTPS test socket: %v", err)
	}
	firstAddress, secondAddress := first.Addr().String(), second.Addr().String()
	closeListeners(server.ServerListeners{HTTP: first, HTTPS: second})
	for _, address := range []string{firstAddress, secondAddress} {
		connection, err := net.Dial("tcp", address)
		if err == nil {
			_ = connection.Close()
			t.Errorf("listener at %s remained open after closeListeners", address)
		}
	}
}

func TestBuildStartupBannerInfoIncludesPublicURLsAndDisclosures(t *testing.T) {
	oldVersion := Version
	Version = "test-version"
	t.Cleanup(func() { Version = oldVersion })
	cfg := &config.ServerConfig{
		CLI: config.ServerCLI{Debug: true},
		Server: config.ServerSettings{
			Domains:       []string{"links.example.com"},
			BaseURL:       "/links",
			ListenPort:    8080,
			TLSListenPort: 8443,
		},
	}
	startedAt := time.Date(2026, time.December, 5, 18, 19, 15, 0, time.UTC)
	info := buildStartupBannerInfo(cfg, mode.Detect("", "production"), "caslink", "adm_once", true, nil, startedAt)
	if !strings.HasSuffix(info.URLs[0], "/links") || !strings.HasSuffix(info.URLs[1], "/links") {
		t.Fatalf("startup URLs = %#v", info.URLs)
	}
	if info.SetupURL != "http://links.example.com:8080/links/server/administration/setup" {
		t.Fatalf("setup URL = %q", info.SetupURL)
	}
	if info.AdminToken != "adm_once" || !strings.Contains(info.AppMode, "[debugging]") {
		t.Fatalf("startup disclosure or mode = %+v", info)
	}
	if strings.Contains(info.SetupURL, "setup-token") {
		t.Fatalf("setup token appeared in setup URL: %q", info.SetupURL)
	}
}

func TestBuildStartupBannerInfoOmitsURLsWhenFQDNIsUnresolved(t *testing.T) {
	cfg := &config.ServerConfig{Server: config.ServerSettings{ListenPort: 8080, BaseURL: "/"}}
	info := buildStartupBannerInfoWithFQDN(cfg, mode.Detect("", "production"), "caslink", "", true, nil, time.Now(), "")
	if len(info.URLs) != 0 || info.SetupURL != "" {
		t.Fatalf("unresolved FQDN produced startup addresses: %+v", info)
	}
}

func TestSetupTokenDisclosureRequiresInteractiveOutput(t *testing.T) {
	var output strings.Builder
	if err := writeSetupTokenDisclosure(&output, false, "one-time-setup-token", "en"); err != nil {
		t.Fatal(err)
	}
	if output.Len() != 0 {
		t.Fatalf("non-interactive output disclosed setup token: %q", output.String())
	}
	if err := writeSetupTokenDisclosure(&output, true, "one-time-setup-token", "en"); err != nil {
		t.Fatal(err)
	}
	if strings.Count(output.String(), "one-time-setup-token") != 1 {
		t.Fatalf("interactive output = %q", output.String())
	}
}

func TestDaemonizeChildReturnsWithoutSpawningAnotherProcess(t *testing.T) {
	t.Setenv("_DAEMON_CHILD", "1")
	parent, err := daemonize([]string{"--daemon"})
	if err != nil {
		t.Fatalf("daemonize child guard returned error: %v", err)
	}
	if parent {
		t.Fatal("daemonize child guard reported that it spawned a parent process")
	}
}
