package tor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

// TestFindTorBinaryConfiguredExists verifies that an explicitly configured
// path wins immediately when it exists on disk, without touching PATH or the
// hardcoded candidate list.
func TestFindTorBinaryConfiguredExists(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "tor-fake")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}

	if got := findTorBinary(fake); got != fake {
		t.Errorf("findTorBinary(%q) = %q, want %q", fake, got, fake)
	}
}

// TestFindTorBinaryConfiguredMissingFallsBackToPath verifies that a
// configured path which does not exist is ignored, and PATH is consulted
// next by isolating $PATH to a directory containing a fake "tor" executable.
func TestFindTorBinaryConfiguredMissingFallsBackToPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("PATH-based executable lookup semantics differ on windows")
	}

	dir := t.TempDir()
	fake := filepath.Join(dir, "tor")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}

	t.Setenv("PATH", dir)

	got := findTorBinary(filepath.Join(dir, "does-not-exist"))
	if got != fake {
		t.Errorf("findTorBinary() = %q, want %q (from PATH)", got, fake)
	}
}

// TestFindTorBinaryNotFound verifies that when neither the configured path
// nor PATH resolves a tor binary, and none of the hardcoded OS candidate
// paths exist on this machine, an empty string is returned rather than a
// panic or a guessed path.
func TestFindTorBinaryNotFound(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hardcoded candidate paths are OS-specific; this test targets unix defaults")
	}

	for _, c := range []string{"/usr/bin/tor", "/usr/local/bin/tor", "/usr/sbin/tor"} {
		if _, err := os.Stat(c); err == nil {
			t.Skipf("skipping: %s exists on this system, would make the test non-deterministic", c)
		}
	}

	dir := t.TempDir()
	t.Setenv("PATH", dir)

	if got := findTorBinary(""); got != "" {
		t.Errorf("findTorBinary() = %q, want empty string", got)
	}
}

func TestTorHealthStatusSnapshot(t *testing.T) {
	tm := NewTorManager(context.Background(), 8080, &config.TorConfig{}, t.TempDir(), t.TempDir())
	want := TorHealthStatus{Enabled: true, State: "starting", Status: "starting"}
	tm.setHealth(want)
	if got := tm.HealthStatus(); got != want {
		t.Fatalf("HealthStatus() = %+v, want %+v", got, want)
	}
}

func TestTorExplicitlyDisabledSkipsAvailableProvider(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tor")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatalf("write Tor fixture: %v", err)
	}
	tm := NewTorManager(context.Background(), 8080, &config.TorConfig{EnabledSet: true, Enabled: false, Binary: path}, t.TempDir(), t.TempDir())
	listenerReady := false
	tm.SetBackendListenerReady(func(net.Listener) error {
		listenerReady = true
		return nil
	})
	if err := tm.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if status := tm.HealthStatus(); status.Enabled || status.Status != "disabled" || status.State != "disabled" {
		t.Fatalf("explicitly disabled Tor status = %+v", status)
	}
	if listenerReady {
		t.Fatal("disabled Tor started its backend listener")
	}
}

// TestEnsureTorDirsCreatesAllSubdirs verifies all three required directories
// (config, data/tor/data, data/tor/site) are created with 0700 permissions.
func TestEnsureTorDirsCreatesAllSubdirs(t *testing.T) {
	base := t.TempDir()
	configDir := filepath.Join(base, "config")
	dataDir := filepath.Join(base, "data")

	if err := ensureTorDirs(configDir, dataDir); err != nil {
		t.Fatalf("ensureTorDirs: %v", err)
	}

	for _, d := range []string{
		filepath.Join(configDir, "tor"),
		filepath.Join(dataDir, "tor"),
		filepath.Join(dataDir, "tor", "site"),
	} {
		info, err := os.Stat(d)
		if err != nil {
			t.Fatalf("expected directory %s to exist: %v", d, err)
		}
		if !info.IsDir() {
			t.Errorf("%s is not a directory", d)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0700 {
			t.Errorf("%s permissions = %04o, want 0700", d, info.Mode().Perm())
		}
	}
}

// TestEnsureTorDirsIdempotent verifies calling it twice on an existing tree
// does not error (startup calls this on every Start()).
func TestEnsureTorDirsIdempotent(t *testing.T) {
	base := t.TempDir()
	configDir := filepath.Join(base, "config")
	dataDir := filepath.Join(base, "data")

	if err := ensureTorDirs(configDir, dataDir); err != nil {
		t.Fatalf("first ensureTorDirs: %v", err)
	}
	if err := ensureTorDirs(configDir, dataDir); err != nil {
		t.Fatalf("second ensureTorDirs: %v", err)
	}
}

// TestUpdateTorrcAlwaysOverwrites verifies updateTorrc unconditionally
// replaces existing content because each Tor start must regenerate its config.
func TestUpdateTorrcAlwaysOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "torrc")

	if err := os.WriteFile(path, []byte("old\n"), 0600); err != nil {
		t.Fatalf("seed file: %v", err)
	}

	if err := updateTorrc(path, []byte("new\n")); err != nil {
		t.Fatalf("updateTorrc: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading torrc: %v", err)
	}
	if string(data) != "new\n" {
		t.Errorf("torrc content = %q, want %q", data, "new\n")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat torrc: %v", err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("torrc permissions = %04o, want 0600", info.Mode().Perm())
		}
	}
}

// TestGetTorConfig checks every conditional branch of torrc generation
// against a representative config, per AI.md PART 32 (dedicated non-default
// SocksPort/ControlPort, no exit relay, safe logging, bandwidth caps).
func TestGetTorConfig(t *testing.T) {
	tests := []struct {
		name    string
		cfg     *config.TorConfig
		want    []string
		mustNot []string
	}{
		{
			name: "network disabled, no bandwidth caps",
			cfg: &config.TorConfig{
				UseNetwork:  false,
				SafeLogging: true,
			},
			want: []string{
				"SocksPort 0\n",
				"PidFile /data/tor/tor.pid\n",
				"ControlPort 127.0.0.1:auto\n",
				"ControlPortWriteToFile /data/tor/control_port\n",
				"Log notice file /logs/tor.log\n",
				"HiddenServicePort 80 127.0.0.1:45678\n",
				"HiddenServiceExportCircuitID haproxy\n",
				"SafeLogging 1\n",
				"ExitRelay 0\n",
				"ExitPolicy reject *:*\n",
				"PublishServerDescriptor 0\n",
				"ORPort 0\n",
				"DirPort 0\n",
				"SocksPolicy accept 127.0.0.1\n",
			},
			mustNot: []string{"SocksPort auto", "BandwidthRate", "AccountingStart"},
		},
		{
			name: "network enabled, safe logging off, bandwidth set",
			cfg: &config.TorConfig{
				UseNetwork:          true,
				SafeLogging:         false,
				BandwidthRate:       "1 MB",
				BandwidthBurst:      "2 MB",
				MaxMonthlyBandwidth: "100 GB",
			},
			want: []string{
				"SocksPort 127.0.0.1:auto\n",
				"SafeLogging 0\n",
				"BandwidthRate 1 MB\n",
				"BandwidthBurst 2 MB\n",
				"AccountingStart month 1 00:00\n",
				"AccountingMax 100 GB\n",
			},
			mustNot: []string{"SocksPort 0\n"},
		},
		{
			name: "unlimited bandwidth omits accounting",
			cfg: &config.TorConfig{
				MaxMonthlyBandwidth: "unlimited",
			},
			mustNot: []string{"AccountingStart", "AccountingMax"},
		},
		{
			name: "empty bandwidth strings omitted",
			cfg:  &config.TorConfig{},
			mustNot: []string{
				"BandwidthRate \n",
				"BandwidthBurst \n",
				"AccountingStart",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := getTorConfig(tt.cfg, "/data/tor/site", "/data/tor", "/logs", 45678, 1234)
			for _, w := range tt.want {
				if !strings.Contains(got, w) {
					t.Errorf("getTorConfig() missing %q\nfull output:\n%s", w, got)
				}
			}
			for _, nw := range tt.mustNot {
				if strings.Contains(got, nw) {
					t.Errorf("getTorConfig() unexpectedly contains %q\nfull output:\n%s", nw, got)
				}
			}
		})
	}
}

// TestGetTorConfigNeverExitRelay is a regression-style check on the
// non-negotiable AI.md PART 32 rule: this app's Tor instance must never
// become an exit relay, regardless of any other config combination.
func TestGetTorConfigNeverExitRelay(t *testing.T) {
	cfg := &config.TorConfig{UseNetwork: true, MaxMonthlyBandwidth: "unlimited"}
	got := getTorConfig(cfg, "/data/tor/site", "/data/tor", "/logs", 45678, 1234)
	for _, want := range []string{"ExitRelay 0\n", "ExitPolicy reject *:*\n", "ORPort 0\n", "DirPort 0\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("getTorConfig() missing mandatory non-exit-relay directive %q", want)
		}
	}
}

func TestTorrcPathValueQuotesWhitespaceAndWindowsSeparators(t *testing.T) {
	for _, path := range []string{`C:\Program Files\webappsgo\caslink`, "/var/lib/web apps/caslink"} {
		got := torrcPathValue(path)
		if !strings.HasPrefix(got, `"`) || !strings.HasSuffix(got, `"`) {
			t.Errorf("torrcPathValue(%q) = %q, want a quoted value", path, got)
		}
	}
	if got := torrcPathValue("/var/lib/webappsgo/caslink"); got != "/var/lib/webappsgo/caslink" {
		t.Errorf("torrcPathValue(simple path) = %q, want unquoted path", got)
	}
}

// TestParseDuration covers valid, invalid, and empty inputs.
func TestParseDuration(t *testing.T) {
	tests := []struct {
		name     string
		in       string
		fallback time.Duration
		want     time.Duration
	}{
		{"valid duration", "45s", time.Minute, 45 * time.Second},
		{"valid minutes", "3m", time.Second, 3 * time.Minute},
		{"empty string uses fallback", "", 90 * time.Second, 90 * time.Second},
		{"unparseable uses fallback", "not-a-duration", 30 * time.Second, 30 * time.Second},
		{"negative duration uses fallback", "-5s", time.Minute, time.Minute},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseDuration(tt.in, tt.fallback); got != tt.want {
				t.Errorf("parseDuration(%q, %v) = %v, want %v", tt.in, tt.fallback, got, tt.want)
			}
		})
	}
}

func TestCircuitIDUsesLow32BitsOfIPv6Source(t *testing.T) {
	got := CircuitID("[fd12:3456:789a:bcde:1122:3344:5566:7788]:1234")
	if got != "1432778632" {
		t.Fatalf("CircuitID() = %q, want %q", got, "1432778632")
	}
	if got := CircuitID("127.0.0.1:1234"); got != "" {
		t.Fatalf("CircuitID(IPv4) = %q, want empty", got)
	}
}

func TestIsTorAuthenticationFailure(t *testing.T) {
	if !isTorAuthenticationFailure(errors.New("515 Authentication failed: cookie rejected")) {
		t.Fatal("authentication response should trigger the one-time cookie recovery")
	}
	if isTorAuthenticationFailure(errors.New("connection refused")) {
		t.Fatal("unrelated control error should not trigger cookie recovery")
	}
	if isTorAuthenticationFailure(nil) {
		t.Fatal("nil error should not trigger cookie recovery")
	}
}

func TestIsTorDataDirectoryLockError(t *testing.T) {
	for _, test := range []struct {
		message string
		want    bool
	}{
		{message: "Tor failed: DataDirectory lock is held", want: true},
		{message: "Tor failed: data directory is already running", want: true},
		{message: "Tor failed: control authentication failed", want: false},
		{message: "Tor failed: cannot resolve relay", want: false},
	} {
		if got := isTorDataDirectoryLockError(errors.New(test.message)); got != test.want {
			t.Errorf("isTorDataDirectoryLockError(%q) = %t, want %t", test.message, got, test.want)
		}
	}
}

// TestTorManagerZeroValueBehaviorWithoutStart verifies the manager's public
// accessors are safe to call before Start() ever succeeds (e.g. Start()
// returned nil because no tor binary was found — the common CI case). We
// deliberately do not call Start()/Restart() in this package's tests since
// they require a real tor binary and OS-level process control, which is out
// of scope for pure unit tests (per task instructions).
func TestTorManagerZeroValueBehaviorWithoutStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tm := NewTorManager(ctx, 8080, &config.TorConfig{}, t.TempDir(), t.TempDir())

	if tm.IsRunning() {
		t.Errorf("IsRunning() = true before Start(), want false")
	}
	if addr := tm.OnionAddress(); addr != "" {
		t.Errorf("OnionAddress() = %q before Start(), want empty", addr)
	}
	if err := tm.Stop(); err != nil {
		t.Errorf("Stop() with no running service returned error: %v", err)
	}

	client := tm.GetHTTPClient(false)
	if client == nil {
		t.Fatal("GetHTTPClient(false) returned nil")
	}
	if client.Transport != nil {
		t.Errorf("GetHTTPClient(false) has a non-nil Transport, want default client")
	}

	// useTor=true but no dialer exists yet (Start never ran) — must still
	// fall back to a usable default client rather than panicking.
	torClient := tm.GetHTTPClient(true)
	if torClient == nil {
		t.Fatal("GetHTTPClient(true) returned nil when no tor dialer is available")
	}
}

// TestRegenerateAddressWithoutTorReportsUnavailable verifies that a missing
// key file is tolerated, while an address cannot be regenerated without Tor.
func TestRegenerateAddressWithoutTorReportsUnavailable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dataDir := t.TempDir()
	// Force findTorBinary to fail deterministically (empty PATH, bogus
	// configured binary) so Restart()->Start() no-ops immediately instead of
	// launching a real tor process and blocking on bootstrap, regardless of
	// whether the CI container happens to have a tor binary installed.
	t.Setenv("PATH", t.TempDir())
	cfg := &config.TorConfig{Binary: filepath.Join(t.TempDir(), "no-such-tor")}
	tm := NewTorManager(ctx, 8080, cfg, t.TempDir(), dataDir)

	// The missing key is harmless. The operation then reports that Tor is
	// unavailable instead of claiming a new address was generated.
	if _, err := tm.RegenerateAddress(); err == nil || !strings.Contains(err.Error(), "tor binary is not available") {
		t.Errorf("RegenerateAddress() without Tor error = %v, want unavailable error", err)
	}
}

func TestTorManagerConfigLifecycleAndStatus(t *testing.T) {
	configDir, dataDir := t.TempDir(), t.TempDir()
	t.Setenv("PATH", t.TempDir())
	tm := NewTorManager(context.Background(), 8080, &config.TorConfig{Binary: filepath.Join(t.TempDir(), "missing")}, configDir, dataDir)
	if tm.HealthStatus().Status != "disabled" {
		t.Fatalf("initial status = %+v", tm.HealthStatus())
	}
	if err := tm.Start(); err != nil {
		t.Fatalf("Start without Tor binary: %v", err)
	}
	if status := tm.AdminStatus(); status.Enabled || status.Status != "disabled" {
		t.Fatalf("missing Tor status = %+v", status)
	}
	if err := tm.Restart(); err != nil {
		t.Fatalf("Restart without Tor binary: %v", err)
	}
	updated := &config.TorConfig{UseNetwork: true, Binary: filepath.Join(t.TempDir(), "other-missing")}
	if err := tm.UpdateConfig(updated); err != nil {
		t.Fatalf("UpdateConfig without Tor binary: %v", err)
	}
	updated.UseNetwork = false
	if !tm.cfg.UseNetwork {
		t.Fatal("UpdateConfig retained the caller's mutable config pointer")
	}
	if err := tm.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestTorConfigurationHelpers(t *testing.T) {
	if got := cloneTorConfig(nil); got == nil {
		t.Fatal("cloneTorConfig(nil) returned nil")
	}
	original := &config.TorConfig{UseNetwork: true, MaxCircuits: 9}
	cloned := cloneTorConfig(original)
	cloned.UseNetwork = false
	if !original.UseNetwork {
		t.Fatal("cloneTorConfig returned the original pointer")
	}
	if boolInt(true) != 1 || boolInt(false) != 0 {
		t.Fatal("boolInt returned an invalid integer")
	}
	for _, tc := range []struct{ value, fallback, min, max, want int }{
		{5, 3, 1, 9, 5}, {0, 3, 1, 9, 3}, {-4, 3, 1, 9, 3}, {20, 3, 1, 9, 3},
	} {
		if got := clampInt(tc.value, tc.fallback, tc.min, tc.max); got != tc.want {
			t.Errorf("clampInt(%d) = %d, want %d", tc.value, got, tc.want)
		}
	}
	for _, tc := range []struct {
		value, fallback string
		want            int
	}{{"20s", "5", 20}, {"1m", "5", 60}, {"bad", "7", 7}} {
		if got := durationSeconds(tc.value, mustAtoi(t, tc.fallback)); got != tc.want {
			t.Errorf("durationSeconds(%q) = %d, want %d", tc.value, got, tc.want)
		}
	}
	buffer := &lockedBuffer{}
	if n, err := buffer.Write([]byte("one\ntwo\nthree")); err != nil || n != len("one\ntwo\nthree") {
		t.Fatalf("lockedBuffer.Write() = %d, %v", n, err)
	}
	if got := buffer.tail(); got != "one | two | three" {
		t.Fatalf("lockedBuffer.tail() = %q", got)
	}
	long := make([]string, 12)
	for i := range long {
		long[i] = fmt.Sprintf("line-%d", i)
	}
	buffer = &lockedBuffer{}
	_, _ = buffer.Write([]byte(strings.Join(long, "\n")))
	if got := buffer.tail(); strings.Contains(got, "line-0") || !strings.Contains(got, "line-11") {
		t.Fatalf("lockedBuffer.tail() did not retain the last ten lines: %q", got)
	}
}

func mustAtoi(t *testing.T, value string) int {
	t.Helper()
	n, err := strconv.Atoi(value)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTorPrivateFilesAndWaitHelpers(t *testing.T) {
	dir := t.TempDir()
	if err := ensurePrivatePath(filepath.Join(dir, "missing"), 0600); err == nil {
		t.Fatal("ensurePrivatePath accepted a missing file")
	}
	if err := ensurePrivatePath(dir, 0700); err != nil {
		t.Fatalf("ensurePrivatePath on private directory: %v", err)
	}
	file := filepath.Join(dir, "tor.pid")
	if err := os.WriteFile(file, []byte("123\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivatePath(file, 0600); err != nil {
		t.Fatalf("ensurePrivatePath on file: %v", err)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private file mode = %v, %v", info, err)
	}
	if err := updateTorrc(filepath.Join(dir, "tor", "torrc"), []byte("SocksPort 0\n")); err != nil {
		t.Fatalf("updateTorrc creates parent directory: %v", err)
	}

	hostname := filepath.Join(dir, "hostname")
	wantHostname := strings.Repeat("a", 56) + ".onion"
	if err := os.WriteFile(hostname, []byte(wantHostname+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	got, err := waitHostname(context.Background(), hostname)
	if err != nil || got != wantHostname {
		t.Fatalf("waitHostname() = %q, %v", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := waitHostname(ctx, filepath.Join(dir, "not-ready")); !errors.Is(err, context.Canceled) {
		t.Fatalf("waitHostname canceled error = %v", err)
	}
	if sleepContext(ctx, time.Millisecond) {
		t.Fatal("sleepContext returned true for a canceled context")
	}
	if !sleepContext(context.Background(), time.Millisecond) {
		t.Fatal("sleepContext returned false after its timer elapsed")
	}
}

func TestTorControlPortWaitAndDedicatedStartupFailure(t *testing.T) {
	dir := t.TempDir()
	controlPort := filepath.Join(dir, "control_port")
	if err := os.WriteFile(controlPort, []byte("PORT=127.0.0.1:9051\n"), 0644); err != nil {
		t.Fatal(err)
	}
	service := &TorService{stderr: &lockedBuffer{}, processDone: make(chan struct{})}
	address, err := waitControlPort(context.Background(), service.processDone, service, controlPort, time.Second)
	if err != nil || address != "127.0.0.1:9051" {
		t.Fatalf("waitControlPort() = %q, %v", address, err)
	}
	if info, err := os.Stat(controlPort); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("control-port file mode = %v, %v", info, err)
	}
	if _, err := waitControlPort(context.Background(), service.processDone, service, filepath.Join(dir, "missing"), time.Millisecond); err == nil || !strings.Contains(err.Error(), "was not ready") {
		t.Fatalf("missing control port error = %v", err)
	}
	close(service.processDone)
	if _, err := waitControlPort(context.Background(), service.processDone, service, filepath.Join(dir, "missing"), time.Second); err == nil || !strings.Contains(err.Error(), "exited before opening") {
		t.Fatalf("exited process control-port error = %v", err)
	}

	if runtime.GOOS == "windows" {
		t.Skip("fake shell Tor process is Unix-specific")
	}
	bin := filepath.Join(dir, "tor-failing")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Tor version 0.4.8.12'; exit 0; fi\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close control listener: %v", err)
		}
	}()
	_, err = startDedicatedTor(context.Background(), bin, &config.TorConfig{}, filepath.Join(dir, "config"), filepath.Join(dir, "data"), filepath.Join(dir, "logs"), listener)
	if err == nil || !strings.Contains(err.Error(), "exited before opening the control port") {
		t.Fatalf("startDedicatedTor failure = %v", err)
	}
}

func TestAccountingLimitAndBandwidthWarningThresholds(t *testing.T) {
	cfg := &config.TorConfig{MaxMonthlyBandwidth: "100 GB"}
	if got, want := accountingLimit(cfg), uint64(100)<<30; got != want {
		t.Fatalf("accountingLimit() = %d, want %d", got, want)
	}
	cfg.MaxMonthlyBandwidth = "unlimited"
	if got := accountingLimit(cfg); got != 0 {
		t.Fatalf("unlimited accountingLimit() = %d, want 0", got)
	}
	manager := &TorManager{}
	if got := manager.BandwidthWarnings(79); len(got) != 0 {
		t.Fatalf("warnings below 80%% = %v, want none", got)
	}
	if got, want := manager.BandwidthWarnings(80), []int{80}; !reflect.DeepEqual(got, want) {
		t.Fatalf("warnings at 80%% = %v, want %v", got, want)
	}
	if got, want := manager.BandwidthWarnings(95), []int{90, 95}; !reflect.DeepEqual(got, want) {
		t.Fatalf("warnings at 95%% = %v, want %v", got, want)
	}
	if got := manager.BandwidthWarnings(95); len(got) != 0 {
		t.Fatalf("repeated warnings = %v, want none", got)
	}
	manager.BandwidthWarnings(10)
	if got, want := manager.BandwidthWarnings(90), []int{80, 90}; !reflect.DeepEqual(got, want) {
		t.Fatalf("warnings after accounting reset = %v, want %v", got, want)
	}
}
