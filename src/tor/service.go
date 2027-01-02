package tor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cretz/bine/control"
	"github.com/pires/go-proxyproto"
	"golang.org/x/net/proxy"

	"github.com/webappsgo/caslink/src/config"
)

const torRestartDelay = 30 * time.Second

var controlPortRe = regexp.MustCompile(`^PORT=(127\.0\.0\.1:[0-9]{1,5})\n$`)
var onionHostRe = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)
var torVersionRe = regexp.MustCompile(`(?m)^Tor version ([^\s]+)`)

// TorService owns one Tor process and its authenticated control connection.
type TorService struct {
	cmd            *exec.Cmd
	control        *control.Conn
	onionAddr      string
	torBackendPort int
	outDialer      proxy.ContextDialer
	binaryPath     string
	binaryVersion  string
	startedAt      time.Time
	circuits       atomic.Int64
	controlAddr    string
	processDone    chan struct{}
	processMu      sync.RWMutex
	processErr     error
	controlErr     chan error
	stderr         *lockedBuffer
	logFile        *os.File
	logCloseOnce   sync.Once
}

// TorHealthStatus is the public, non-sensitive state of the managed hidden service.
type TorHealthStatus struct {
	Enabled  bool
	Running  bool
	State    string
	Status   string
	Hostname string
}

// TorAdminStatus contains runtime details for authenticated admin views.
type TorAdminStatus struct {
	TorHealthStatus
	BinaryPath            string
	BinaryVersion         string
	UptimeSeconds         int64
	Circuits              int64
	BandwidthReadBytes    uint64 `json:"bandwidth_read_bytes"`
	BandwidthWrittenBytes uint64 `json:"bandwidth_written_bytes"`
	BandwidthUsedBytes    uint64 `json:"bandwidth_used_bytes"`
	BandwidthLimitBytes   uint64 `json:"bandwidth_limit_bytes"`
	BandwidthPercent      int    `json:"bandwidth_percent"`
}

// TorManager owns the Tor child process, its control connection, and backend listener.
type TorManager struct {
	mu                   sync.Mutex
	healthMu             sync.RWMutex
	service              *TorService
	health               TorHealthStatus
	cfg                  *config.TorConfig
	configDir            string
	dataDir              string
	logDir               string
	parent               context.Context
	cancel               context.CancelFunc
	runDone              chan struct{}
	backendListener      net.Listener
	backendListenerReady func(net.Listener) error
	started              bool
	restartRequested     bool
	closed               bool
	binaryPath           string
	vanity               *VanitySearch
	bandwidthMu          sync.Mutex
	bandwidthWarned      map[int]bool
}

// HealthStatus returns a snapshot without waiting for Tor bootstrap or control operations.
func (tm *TorManager) HealthStatus() TorHealthStatus {
	tm.healthMu.RLock()
	defer tm.healthMu.RUnlock()
	return tm.health
}

// AdminStatus returns health and local Tor process details for the admin panel.
func (tm *TorManager) AdminStatus() TorAdminStatus {
	status := TorAdminStatus{TorHealthStatus: tm.HealthStatus()}
	tm.mu.Lock()
	service := tm.service
	cfg := cloneTorConfig(tm.cfg)
	status.BinaryPath = tm.binaryPath
	tm.mu.Unlock()
	if service == nil {
		return status
	}
	status.BinaryPath = service.binaryPath
	status.BinaryVersion = service.binaryVersion
	status.Circuits = service.circuits.Load()
	if !service.startedAt.IsZero() {
		status.UptimeSeconds = int64(time.Since(service.startedAt).Seconds())
	}
	if read, written, ok := service.accountingBytes(); ok {
		status.BandwidthReadBytes, status.BandwidthWrittenBytes = read, written
		status.BandwidthUsedBytes = read + written
		limit := accountingLimit(cfg)
		status.BandwidthLimitBytes = limit
		if limit > 0 {
			status.BandwidthPercent = int(float64(status.BandwidthUsedBytes) / float64(limit) * 100)
			if status.BandwidthPercent > 100 {
				status.BandwidthPercent = 100
			}
		}
	}
	return status
}

// BandwidthWarnings returns thresholds crossed since the previous status read.
func (tm *TorManager) BandwidthWarnings(percent int) []int {
	tm.bandwidthMu.Lock()
	defer tm.bandwidthMu.Unlock()
	if tm.bandwidthWarned == nil {
		tm.bandwidthWarned = make(map[int]bool)
	}
	if percent < 80 {
		tm.bandwidthWarned = make(map[int]bool)
	}
	var crossed []int
	for _, threshold := range []int{80, 90, 95} {
		if percent >= threshold && !tm.bandwidthWarned[threshold] {
			tm.bandwidthWarned[threshold] = true
			crossed = append(crossed, threshold)
		}
	}
	return crossed
}

func accountingLimit(cfg *config.TorConfig) uint64 {
	if cfg == nil {
		return 0
	}
	fields := strings.Fields(strings.ToUpper(strings.TrimSpace(cfg.MaxMonthlyBandwidth)))
	if len(fields) != 2 {
		return 0
	}
	amount, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0
	}
	power := map[string]uint{"GB": 3, "TB": 4}[fields[1]]
	if power == 0 {
		return 0
	}
	multiplier := uint64(1) << (10 * power)
	if amount > ^uint64(0)/multiplier {
		return ^uint64(0)
	}
	return amount * multiplier
}

func (s *TorService) accountingBytes() (uint64, uint64, bool) {
	if s == nil || s.control == nil {
		return 0, 0, false
	}
	values, err := s.control.GetInfo("accounting/bytes")
	if err != nil || len(values) == 0 {
		return 0, 0, false
	}
	var read, written uint64
	for _, part := range strings.Fields(values[0].Val) {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		parsed, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			continue
		}
		switch key {
		case "READ":
			read = parsed
		case "WRITTEN":
			written = parsed
		}
	}
	return read, written, true
}

func (tm *TorManager) setHealth(status TorHealthStatus) {
	tm.healthMu.Lock()
	tm.health = status
	tm.healthMu.Unlock()
}

// NewTorManager creates a manager whose Start method launches Tor asynchronously.
func NewTorManager(ctx context.Context, _ int, cfg *config.TorConfig, configDir, dataDir string, logDirs ...string) *TorManager {
	if ctx == nil {
		ctx = context.Background()
	}
	logDir := ""
	if len(logDirs) > 0 {
		logDir = logDirs[0]
	}
	return &TorManager{
		cfg:       cfg,
		configDir: configDir,
		dataDir:   dataDir,
		logDir:    logDir,
		parent:    ctx,
		health:    TorHealthStatus{State: "disabled", Status: "disabled"},
		vanity:    NewVanitySearch(dataDir),
	}
}

// VanityStatus returns the current key search state and persisted candidates.
func (tm *TorManager) VanityStatus() VanityStatus {
	if tm.vanity == nil {
		tm.vanity = NewVanitySearch(tm.dataDir)
	}
	return tm.vanity.Status()
}

// StartVanitySearch starts one bounded vanity search.
func (tm *TorManager) StartVanitySearch(prefix string, workers int, onFound ...func(string)) error {
	if tm.vanity == nil {
		tm.vanity = NewVanitySearch(tm.dataDir)
	}
	return tm.vanity.Start(prefix, workers, onFound...)
}

// CancelVanitySearch cancels the active search while preserving candidates.
func (tm *TorManager) CancelVanitySearch() {
	if tm.vanity != nil {
		tm.vanity.Cancel()
	}
}

// ImportKeyCandidate validates and stores an external Tor key set without
// replacing the currently active hidden service.
func (tm *TorManager) ImportKeyCandidate(input io.Reader, filename string) (string, error) {
	address, _, err := ImportKeyArchive(tm.dataDir, input, filename)
	return address, err
}

// SetBackendListenerReady registers the callback that serves the dedicated Tor listener.
func (tm *TorManager) SetBackendListenerReady(ready func(net.Listener) error) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if !tm.started && !tm.closed {
		tm.backendListenerReady = ready
	}
}

// Start returns immediately; Tor startup and network bootstrap run in the background.
func (tm *TorManager) Start() error {
	tm.mu.Lock()
	if tm.closed {
		tm.mu.Unlock()
		return errors.New("tor manager is closed")
	}
	if tm.started {
		tm.mu.Unlock()
		return nil
	}
	if tm.cfg != nil && tm.cfg.EnabledSet && !tm.cfg.Enabled {
		tm.setHealth(TorHealthStatus{State: "disabled", Status: "disabled"})
		tm.mu.Unlock()
		return nil
	}
	torBin := findTorBinary(tm.configBinary())
	if torBin == "" {
		tm.setHealth(TorHealthStatus{State: "no_provider", Status: "disabled"})
		log.Printf("[tor] INFO: tor binary not found, hidden service disabled")
		tm.mu.Unlock()
		return nil
	}
	tm.setHealth(TorHealthStatus{Enabled: true, State: "starting", Status: "starting"})
	tm.binaryPath = torBin
	rawListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		tm.setHealth(TorHealthStatus{Enabled: true, State: "error", Status: "unavailable"})
		tm.mu.Unlock()
		log.Printf("[tor] WARN: could not bind Tor backend listener: %v", err)
		return nil
	}
	listener := &proxyproto.Listener{
		Listener:          rawListener,
		ConnPolicy:        proxyproto.TrustProxyHeaderFrom(net.ParseIP("127.0.0.1")),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if tm.backendListenerReady != nil {
		if err := tm.backendListenerReady(listener); err != nil {
			_ = listener.Close()
			tm.setHealth(TorHealthStatus{Enabled: true, State: "error", Status: "unavailable"})
			tm.mu.Unlock()
			log.Printf("[tor] WARN: could not start Tor backend listener: %v", err)
			return nil
		}
	}
	ctx, cancel := context.WithCancel(tm.parent)
	tm.cancel = cancel
	tm.backendListener = listener
	tm.started = true
	tm.runDone = make(chan struct{})
	runDone := tm.runDone
	cfg := cloneTorConfig(tm.cfg)
	dataDir, configDir, logDir := tm.dataDir, tm.configDir, tm.logDir
	tm.mu.Unlock()

	go tm.run(ctx, runDone, torBin, cfg, configDir, dataDir, logDir, listener)
	return nil
}

func (tm *TorManager) configBinary() string {
	if tm.cfg == nil {
		return ""
	}
	return tm.cfg.Binary
}

func cloneTorConfig(cfg *config.TorConfig) *config.TorConfig {
	if cfg == nil {
		return &config.TorConfig{}
	}
	copy := *cfg
	return &copy
}

func (tm *TorManager) run(ctx context.Context, done chan struct{}, torBin string, cfg *config.TorConfig, configDir, dataDir, logDir string, listener net.Listener) {
	defer close(done)
	for {
		tm.setHealth(TorHealthStatus{Enabled: true, State: "building", Status: "starting"})
		service, err := startDedicatedTor(ctx, torBin, cfg, configDir, dataDir, logDir, listener)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			tm.setHealth(TorHealthStatus{Enabled: true, State: "error", Status: "unavailable"})
			log.Printf("[tor] WARN: failed to start hidden service using %s: %v", filepath.Join(configDir, "tor", "torrc"), err)
			if !sleepContext(ctx, torRestartDelay) {
				return
			}
			continue
		}
		tm.mu.Lock()
		tm.service = service
		tm.mu.Unlock()
		tm.setHealth(TorHealthStatus{Enabled: true, Running: true, State: "running", Status: "healthy", Hostname: service.onionAddr})
		log.Printf("[tor] tor: %s", service.onionAddr)

		select {
		case <-ctx.Done():
			_ = service.Close()
			tm.clearService(service)
			return
		case err := <-service.controlErr:
			log.Printf("[tor] WARN: control connection lost; restarting Tor: %v", err)
		case <-service.processDone:
			log.Printf("[tor] WARN: Tor process exited; restarting Tor: %v", service.exitError())
		}
		_ = service.Close()
		tm.clearService(service)
		tm.setHealth(TorHealthStatus{Enabled: true, State: "error", Status: "unavailable"})
		if !sleepContext(ctx, torRestartDelay) {
			return
		}
	}
}

func (tm *TorManager) clearService(service *TorService) {
	tm.mu.Lock()
	if tm.service == service {
		tm.service = nil
	}
	tm.mu.Unlock()
}

func sleepContext(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// Stop cancels the manager, waits for the child process to exit, and closes its backend listener.
func (tm *TorManager) Stop() error {
	tm.mu.Lock()
	if !tm.started {
		tm.mu.Unlock()
		return nil
	}
	cancel, done, listener := tm.cancel, tm.runDone, tm.backendListener
	tm.started = false
	tm.cancel = nil
	tm.runDone = nil
	tm.backendListener = nil
	tm.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
	if listener != nil {
		_ = listener.Close()
	}
	status := tm.HealthStatus()
	if status.Enabled {
		tm.setHealth(TorHealthStatus{Enabled: true, State: "error", Status: "unavailable"})
	} else {
		tm.setHealth(TorHealthStatus{State: "disabled", Status: "disabled"})
	}
	return nil
}

// Restart requests an asynchronous Tor restart.
func (tm *TorManager) Restart() error {
	if err := tm.Stop(); err != nil {
		return err
	}
	return tm.Start()
}

// RequestRestart queues a manager-owned restart and returns without waiting for
// the Tor process or its restart backoff.
func (tm *TorManager) RequestRestart(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tm.mu.Lock()
	if tm.closed {
		tm.mu.Unlock()
		return errors.New("tor manager is closed")
	}
	if tm.restartRequested {
		tm.mu.Unlock()
		return nil
	}
	tm.restartRequested = true
	tm.mu.Unlock()
	go func() {
		defer func() {
			tm.mu.Lock()
			tm.restartRequested = false
			tm.mu.Unlock()
		}()
		if err := tm.Restart(); err != nil {
			log.Printf("[tor] WARN: requested restart failed: %v", err)
		}
	}()
	return nil
}

// UpdateConfig applies new settings and restarts the Tor process.
func (tm *TorManager) UpdateConfig(cfg *config.TorConfig) error {
	if err := tm.Stop(); err != nil {
		return err
	}
	tm.mu.Lock()
	tm.cfg = cloneTorConfig(cfg)
	tm.mu.Unlock()
	return tm.Start()
}

// RegenerateAddress removes the persistent hidden-service identity and starts a new one.
func (tm *TorManager) RegenerateAddress() (string, error) {
	if err := tm.Stop(); err != nil {
		return "", err
	}
	keyDir := filepath.Join(tm.dataDir, "tor", "site")
	if err := os.RemoveAll(keyDir); err != nil {
		return "", fmt.Errorf("remove hidden-service keys: %w", err)
	}
	if err := tm.Start(); err != nil {
		return "", err
	}
	return tm.waitForAddress(5 * time.Minute)
}

// ApplyKeys replaces the persistent identity and restarts the hidden service.
func (tm *TorManager) ApplyKeys(privateKeyBlob []byte) (string, error) {
	if err := tm.Stop(); err != nil {
		return "", err
	}
	keyDir := filepath.Join(tm.dataDir, "tor", "site")
	if err := os.MkdirAll(keyDir, 0700); err != nil {
		return "", fmt.Errorf("create hidden-service key directory: %w", err)
	}
	if err := ensurePrivatePath(keyDir, 0700); err != nil {
		return "", err
	}
	keyPath := filepath.Join(keyDir, "hs_ed25519_secret_key")
	if err := os.WriteFile(keyPath, privateKeyBlob, 0600); err != nil {
		return "", fmt.Errorf("write hidden-service key: %w", err)
	}
	if err := ensurePrivatePath(keyPath, 0600); err != nil {
		return "", err
	}
	if err := tm.Start(); err != nil {
		return "", err
	}
	return tm.waitForAddress(5 * time.Minute)
}

func (tm *TorManager) waitForAddress(timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		status := tm.HealthStatus()
		if status.Status == "healthy" && status.Hostname != "" {
			return status.Hostname, nil
		}
		if status.Status == "disabled" {
			return "", errors.New("tor binary is not available")
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("waiting for Tor hostname: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// Close is an alias for Stop.
func (tm *TorManager) Close() error { return tm.Stop() }

// OnionAddress returns the active .onion address or an empty string.
func (tm *TorManager) OnionAddress() string { return tm.HealthStatus().Hostname }

// IsRunning reports whether the hidden service is serving.
func (tm *TorManager) IsRunning() bool { return tm.HealthStatus().Running }

// GetHTTPClient returns an HTTP client, optionally routed through Tor.
func (tm *TorManager) GetHTTPClient(useTor bool) *http.Client {
	tm.mu.Lock()
	var dialer proxy.ContextDialer
	if tm.service != nil {
		dialer = tm.service.outDialer
	}
	tm.mu.Unlock()
	if useTor && dialer != nil {
		return &http.Client{Transport: &http.Transport{DialContext: dialer.DialContext}}
	}
	return &http.Client{}
}

// findTorBinary resolves an explicit path, PATH, and common platform locations.
func findTorBinary(configured string) string {
	if configured != "" {
		if path, err := exec.LookPath(configured); err == nil {
			return path
		}
	}
	if path, err := exec.LookPath("tor"); err == nil {
		return path
	}
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		candidates = []string{`C:\Program Files\Tor\tor.exe`}
	case "darwin":
		candidates = []string{"/usr/local/bin/tor", "/opt/homebrew/bin/tor"}
	case "freebsd":
		candidates = []string{"/usr/local/bin/tor"}
	default:
		candidates = []string{"/usr/bin/tor", "/usr/local/bin/tor", "/usr/sbin/tor"}
	}
	for _, candidate := range candidates {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	return ""
}

// ensureTorDirs creates and enforces private Tor storage directories.
func ensureTorDirs(configDir, dataDir string) error {
	for _, dir := range []string{
		filepath.Join(configDir, "tor"),
		filepath.Join(dataDir, "tor"),
		filepath.Join(dataDir, "tor", "site"),
	} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create Tor directory %s: %w", dir, err)
		}
		if err := ensurePrivatePath(dir, 0700); err != nil {
			return err
		}
	}
	return nil
}

func ensurePrivatePath(path string, mode os.FileMode) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat private Tor path %s: %w", path, err)
	}
	if info.Mode().Perm() != mode {
		if err := os.Chmod(path, mode); err != nil {
			info, statErr := os.Stat(path)
			if statErr != nil || info.Mode().Perm()&0077 != 0 {
				return fmt.Errorf("enforce private Tor path %s mode %04o: %w", path, info.Mode().Perm(), err)
			}
		}
	}
	if info.IsDir() {
		file, err := os.CreateTemp(path, ".tor-write-check-")
		if err != nil {
			return fmt.Errorf("private Tor path is not writable %s: %w", path, err)
		}
		name := file.Name()
		if err := file.Close(); err != nil {
			_ = os.Remove(name)
			return fmt.Errorf("close private Tor write check %s: %w", path, err)
		}
		if err := os.Remove(name); err != nil {
			return fmt.Errorf("remove private Tor write check %s: %w", path, err)
		}
	}
	return nil
}

// updateTorrc rewrites the generated configuration for the current backend port.
func updateTorrc(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create Tor configuration directory: %w", err)
	}
	if err := ensurePrivatePath(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if err := os.WriteFile(path, content, 0600); err != nil {
		return fmt.Errorf("write Tor configuration: %w", err)
	}
	return ensurePrivatePath(path, 0600)
}

func getTorConfig(cfg *config.TorConfig, hsDir, dataDir, logDir string, backendPort, serverPID int) string {
	virtualPort := cfg.VirtualPort
	if virtualPort < 1 || virtualPort > 65535 {
		virtualPort = 80
	}
	socksPort := "SocksPort 0"
	if cfg.UseNetwork || cfg.AllowUserPreference {
		socksPort = "SocksPort 127.0.0.1:auto"
	}
	closeOnLimit := 0
	if cfg.CloseCircuitOnStreamLimit {
		closeOnLimit = 1
	}
	lines := []string{
		"DataDirectory " + torrcPathValue(dataDir),
		"PidFile " + torrcPathValue(filepath.Join(dataDir, "tor.pid")),
		"ControlPort 127.0.0.1:auto",
		"ControlPortWriteToFile " + torrcPathValue(filepath.Join(dataDir, "control_port")),
		"CookieAuthentication 1",
		"Log notice file " + torrcPathValue(filepath.Join(logDir, "tor.log")),
		"DisableNetwork 1",
		fmt.Sprintf("__OwningControllerProcess %d", serverPID),
		socksPort,
		fmt.Sprintf("SafeLogging %d", boolInt(cfg.SafeLogging)),
		"ExitRelay 0",
		"ExitPolicy reject *:*",
		"PublishServerDescriptor 0",
		"ORPort 0",
		"DirPort 0",
		"SocksPolicy accept 127.0.0.1",
		"MaxCircuitDirtiness 600",
		fmt.Sprintf("MaxClientCircuitsPending %d", clampInt(cfg.MaxCircuits, 32, 1, 128)),
		"LearnCircuitBuildTimeout 0",
		fmt.Sprintf("CircuitBuildTimeout %d", clampInt(cfg.CircuitTimeout, 60, 10, 300)),
		fmt.Sprintf("HiddenServiceDir %s", torrcPathValue(hsDir)),
		"HiddenServiceVersion 3",
		fmt.Sprintf("HiddenServiceNumIntroductionPoints %d", clampInt(cfg.NumIntroPoints, 3, 3, 10)),
		fmt.Sprintf("HiddenServiceMaxStreams %d", clampInt(cfg.MaxStreamsPerCircuit, 100, 10, 500)),
		fmt.Sprintf("HiddenServiceMaxStreamsCloseCircuit %d", closeOnLimit),
		fmt.Sprintf("HiddenServicePort %d 127.0.0.1:%d", virtualPort, backendPort),
		"HiddenServiceExportCircuitID haproxy",
		"VanguardsLiteEnabled 1",
		"HiddenServiceSingleHopMode 0",
		"FetchDirInfoEarly 1",
		"FetchDirInfoExtraEarly 1",
		"DisableDebuggerAttachment 1",
	}
	if cfg.BandwidthRate != "" {
		lines = append(lines, "BandwidthRate "+cfg.BandwidthRate)
	}
	if cfg.BandwidthBurst != "" {
		lines = append(lines, "BandwidthBurst "+cfg.BandwidthBurst)
	}
	if cfg.MaxMonthlyBandwidth != "" && cfg.MaxMonthlyBandwidth != "unlimited" {
		lines = append(lines, "AccountingStart month 1 00:00", "AccountingMax "+cfg.MaxMonthlyBandwidth)
	}
	return strings.Join(lines, "\n") + "\n"
}

func torrcPathValue(path string) string {
	if strings.ContainsAny(path, " \t\\\"") {
		return strconv.Quote(path)
	}
	return path
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func clampInt(value, fallback, minimum, maximum int) int {
	if value < minimum || value > maximum {
		return fallback
	}
	return value
}

func durationSeconds(value string, fallback int) int {
	duration, err := time.ParseDuration(value)
	if err != nil || duration%time.Second != 0 {
		return fallback
	}
	return int(duration / time.Second)
}

func startDedicatedTor(ctx context.Context, torBinary string, cfg *config.TorConfig, configDir, dataDir, logDir string, backend net.Listener) (*TorService, error) {
	service, err := startDedicatedTorAttempt(ctx, torBinary, cfg, configDir, dataDir, logDir, backend, true)
	if err == nil || !isTorDataDirectoryLockError(err) {
		return service, err
	}
	torrcPath := filepath.Join(configDir, "tor", "torrc")
	pidPath := filepath.Join(dataDir, "tor", "tor.pid")
	recovered, recoverErr := recoverStaleTorProcess(torBinary, torrcPath, pidPath)
	if recoverErr != nil {
		return nil, fmt.Errorf("recover locked Tor data directory: %w", recoverErr)
	}
	if !recovered {
		return nil, err
	}
	log.Printf("[tor] WARN: stopped the previous app-owned Tor process recorded in %s after a data-directory lock", pidPath)
	return startDedicatedTorAttempt(ctx, torBinary, cfg, configDir, dataDir, logDir, backend, true)
}

func isTorDataDirectoryLockError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	hasDirectory := strings.Contains(message, "datadirectory") || strings.Contains(message, "data directory") ||
		strings.Contains(message, "tor/lock") || strings.Contains(message, `tor\lock`)
	return hasDirectory && (strings.Contains(message, "lock") || strings.Contains(message, "already running") || strings.Contains(message, "could not bind"))
}

func recoverStaleTorProcess(torBinary, torrcPath, pidPath string) (bool, error) {
	if err := ensurePrivatePath(pidPath, 0600); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	pidBytes, err := os.ReadFile(pidPath)
	if err != nil {
		return false, fmt.Errorf("read Tor PID file: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if err != nil || pid <= 1 || pid == os.Getpid() {
		return false, nil
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return false, nil
	}
	commandLine, err := torProcessCommandLine(pid)
	if err != nil {
		return false, nil
	}
	if !strings.Contains(commandLine, torBinary) || !strings.Contains(commandLine, torrcPath) {
		return false, nil
	}
	if runtime.GOOS == "windows" {
		if err := process.Kill(); err != nil {
			return false, err
		}
	} else {
		if err := process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return false, err
		}
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) && torProcessExists(process) {
			time.Sleep(100 * time.Millisecond)
		}
		if torProcessExists(process) {
			if err := process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				return false, err
			}
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && torProcessExists(process) {
		time.Sleep(100 * time.Millisecond)
	}
	if torProcessExists(process) {
		return false, fmt.Errorf("tor process %d did not stop after termination", pid)
	}
	return true, nil
}

func torProcessCommandLine(pid int) (string, error) {
	if runtime.GOOS == "linux" {
		data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
		return strings.ReplaceAll(string(data), "\x00", " "), err
	}
	if runtime.GOOS == "windows" {
		command := fmt.Sprintf("(Get-CimInstance Win32_Process -Filter 'ProcessId = %d').CommandLine", pid)
		output, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", command).CombinedOutput()
		return string(output), err
	}
	output, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "command=").CombinedOutput()
	return string(output), err
}

func torProcessExists(process *os.Process) bool {
	if runtime.GOOS == "windows" {
		output, err := exec.Command("tasklist", "/FI", fmt.Sprintf("PID eq %d", process.Pid), "/NH").CombinedOutput()
		return err == nil && strings.Contains(string(output), strconv.Itoa(process.Pid))
	}
	return process.Signal(syscall.Signal(0)) == nil
}

func startDedicatedTorAttempt(ctx context.Context, torBinary string, cfg *config.TorConfig, configDir, dataDir, logDir string, backend net.Listener, retryAuth bool) (*TorService, error) {
	if err := ensureTorDirs(configDir, dataDir); err != nil {
		return nil, err
	}
	backendAddr, ok := backend.Addr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("tor backend listener has an invalid address")
	}
	hsDir := filepath.Join(dataDir, "tor", "site")
	torDataDir := filepath.Join(dataDir, "tor")
	torrcPath := filepath.Join(configDir, "tor", "torrc")
	if logDir == "" {
		logDir = filepath.Join(dataDir, "logs")
	}
	if err := updateTorrc(torrcPath, []byte(getTorConfig(cfg, hsDir, torDataDir, logDir, backendAddr.Port, os.Getpid()))); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return nil, fmt.Errorf("create Tor log directory: %w", err)
	}
	logPath := filepath.Join(logDir, "tor.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("open Tor log file: %w", err)
	}
	if err := ensurePrivatePath(logPath, 0600); err != nil {
		_ = logFile.Close()
		return nil, err
	}
	if err := os.Remove(filepath.Join(torDataDir, "control_port")); err != nil && !os.IsNotExist(err) {
		_ = logFile.Close()
		return nil, fmt.Errorf("remove stale Tor control-port file: %w", err)
	}

	stderr := &lockedBuffer{}
	cmd := exec.Command(torBinary, "-f", torrcPath)
	cmd.Stdout, cmd.Stderr = stderr, stderr
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return nil, fmt.Errorf("start Tor child process: %w", err)
	}
	service := &TorService{cmd: cmd, processDone: make(chan struct{}), controlErr: make(chan error, 1), stderr: stderr, torBackendPort: backendAddr.Port, logFile: logFile}
	service.binaryPath = torBinary
	service.binaryVersion = detectTorVersion(ctx, torBinary)
	go func() {
		service.processMu.Lock()
		service.processErr = cmd.Wait()
		service.processMu.Unlock()
		close(service.processDone)
	}()

	startupTimeout := time.Duration(clampInt(cfg.StartupTimeout, 60, 10, 300)) * time.Second
	controlAddr, err := waitControlPort(ctx, service.processDone, service, filepath.Join(torDataDir, "control_port"), startupTimeout)
	if err != nil {
		_ = service.Close()
		return nil, err
	}
	if err := ensurePrivatePath(filepath.Join(torDataDir, "tor.pid"), 0600); err != nil {
		_ = service.Close()
		return nil, err
	}
	if err := ensurePrivatePath(logPath, 0600); err != nil {
		_ = service.Close()
		return nil, err
	}
	ctrl, err := dialControl(ctx, controlAddr)
	if err != nil {
		_ = service.Close()
		if retryAuth && isTorAuthenticationFailure(err) {
			cookiePath := filepath.Join(torDataDir, "control_auth_cookie")
			if removeErr := os.Remove(cookiePath); removeErr != nil && !os.IsNotExist(removeErr) {
				return nil, fmt.Errorf("remove stale Tor control cookie: %w", removeErr)
			}
			log.Printf("[tor] WARN: control authentication failed; retrying once after clearing the stale cookie")
			return startDedicatedTorAttempt(ctx, torBinary, cfg, configDir, dataDir, logDir, backend, false)
		}
		return nil, fmt.Errorf("tor control authentication failed: %w", err)
	}
	service.control = ctrl
	service.controlAddr = controlAddr
	events := make(chan control.Event, 64)
	if err := ctrl.AddEventListener(events, control.EventCodeStatusClient, control.EventCodeHSDesc); err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("subscribe to Tor control events: %w", err)
	}
	go func() {
		if err := ctrl.HandleEvents(ctx); err != nil && ctx.Err() == nil {
			select {
			case service.controlErr <- err:
			default:
			}
		}
	}()
	bootstrapTimeout := time.Duration(clampInt(cfg.BootstrapTimeout, 180, 30, 600)) * time.Second
	bootCtx, cancel := context.WithTimeout(ctx, bootstrapTimeout)
	if err := bootstrapTor(bootCtx, ctrl, events); err != nil {
		cancel()
		_ = service.Close()
		return nil, fmt.Errorf("tor bootstrap failed: %w", err)
	}
	hostnamePath := filepath.Join(hsDir, "hostname")
	onionAddr, err := waitHostname(bootCtx, hostnamePath)
	cancel()
	if err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("tor hostname unavailable: %w", err)
	}
	service.onionAddr = onionAddr
	service.startedAt = time.Now().UTC()
	go monitorCircuitCount(ctx, service)
	if cfg.UseNetwork || cfg.AllowUserPreference {
		service.outDialer = socksDialer(ctrl)
		if service.outDialer == nil {
			log.Printf("[tor] WARN: Tor hidden service is healthy but no outbound dialer is available")
		}
	}
	go waitForDescriptorUpload(ctx, events)
	return service, nil
}

func detectTorVersion(ctx context.Context, binary string) string {
	versionCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	output, err := exec.CommandContext(versionCtx, binary, "--version").CombinedOutput()
	if err != nil {
		return ""
	}
	match := torVersionRe.FindSubmatch(output)
	if len(match) != 2 {
		return ""
	}
	return string(match[1])
}

func monitorCircuitCount(ctx context.Context, service *TorService) {
	update := func() {
		values, err := service.control.GetInfo("circuit-status")
		if err != nil || len(values) == 0 {
			return
		}
		var count int64
		for _, line := range strings.Split(strings.TrimSpace(values[0].Val), "\n") {
			if strings.TrimSpace(line) != "" {
				count++
			}
		}
		service.circuits.Store(count)
	}
	update()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-service.processDone:
			return
		case <-ticker.C:
			update()
		}
	}
}

func isTorAuthenticationFailure(err error) bool {
	return err != nil && strings.Contains(err.Error(), "515 Authentication failed")
}

func waitControlPort(ctx context.Context, processDone <-chan struct{}, service *TorService, path string, timeout time.Duration) (string, error) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-processDone:
			return "", fmt.Errorf("tor exited before opening the control port (exit %v): %s", service.exitError(), service.stderr.tail())
		default:
		}
		if contents, err := os.ReadFile(path); err == nil {
			if match := controlPortRe.FindSubmatch(contents); match != nil {
				host, portText, splitErr := net.SplitHostPort(string(match[1]))
				port, portErr := strconv.Atoi(portText)
				if splitErr == nil && portErr == nil && host == "127.0.0.1" && port > 0 && port <= 65535 {
					if err := ensurePrivatePath(path, 0600); err != nil {
						return "", err
					}
					return string(match[1]), nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-deadline.C:
			return "", fmt.Errorf("tor control-port file %s was not ready after %s: %s", path, timeout, service.stderr.tail())
		case <-tick.C:
		}
	}
}

func dialControl(ctx context.Context, address string) (*control.Conn, error) {
	dialer := net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	ctrl := control.NewConn(textproto.NewConn(conn))
	if err := ctrl.Authenticate(""); err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ctrl, nil
}

func bootstrapTor(ctx context.Context, ctrl *control.Conn, events <-chan control.Event) error {
	if err := ctrl.SetConf(&control.KeyVal{Key: "DisableNetwork", Val: "0"}); err != nil {
		return err
	}
	if values, err := ctrl.GetInfo("status/bootstrap-phase"); err == nil && len(values) > 0 && strings.Contains(values[0].Val, "PROGRESS=100") {
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event := <-events:
			status, ok := event.(*control.StatusEvent)
			if !ok || status.Type != control.EventCodeStatusClient || status.Action != "BOOTSTRAP" {
				continue
			}
			if (status.Severity == "WARN" || status.Severity == "ERR") && status.Arguments["REASON"] != "" {
				log.Printf("[tor] DEBUG: bootstrap %s: %s", status.Severity, status.Arguments["REASON"])
				continue
			}
			if status.Arguments["PROGRESS"] == "100" {
				return nil
			}
		}
	}
}

func waitHostname(ctx context.Context, path string) (string, error) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if data, err := os.ReadFile(path); err == nil {
			address := strings.TrimSpace(string(data))
			if onionHostRe.MatchString(address) {
				if err := ensurePrivatePath(path, 0600); err != nil {
					return "", err
				}
				return address, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
		}
	}
}

func waitForDescriptorUpload(ctx context.Context, events <-chan control.Event) {
	timer := time.NewTimer(60 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			log.Printf("[tor] WARN: hidden-service descriptor upload was not confirmed within 60 seconds")
			return
		case event := <-events:
			descriptor, ok := event.(*control.HSDescEvent)
			if !ok {
				continue
			}
			if descriptor.Action == "UPLOADED" {
				return
			}
			if descriptor.Action == "FAILED" {
				log.Printf("[tor] WARN: hidden-service descriptor upload failed: %s", descriptor.Reason)
			}
		}
	}
}

func socksDialer(ctrl *control.Conn) proxy.ContextDialer {
	values, err := ctrl.GetInfo("net/listeners/socks")
	if err != nil || len(values) == 0 {
		return nil
	}
	address := strings.TrimSpace(values[0].Val)
	if strings.HasPrefix(address, "[") {
		if end := strings.IndexByte(address, ']'); end > 0 {
			address = address[1:end] + address[end+1:]
		}
	}
	dialer, err := proxy.SOCKS5("tcp", address, nil, proxy.Direct)
	if err != nil {
		return nil
	}
	contextDialer, _ := dialer.(proxy.ContextDialer)
	return contextDialer
}

// Close shuts down Tor through SIGNAL SHUTDOWN and escalates only after waiting.
func (service *TorService) Close() error {
	if service.control != nil {
		_ = service.control.Signal("SHUTDOWN")
		_ = service.control.Close()
	}
	if service.cmd == nil || service.cmd.Process == nil {
		service.closeLog()
		return nil
	}
	select {
	case <-service.processDone:
		service.closeLog()
		return nil
	case <-time.After(10 * time.Second):
	}
	if runtime.GOOS == "windows" {
		_ = service.cmd.Process.Kill()
	} else {
		_ = service.cmd.Process.Signal(syscall.SIGTERM)
	}
	select {
	case <-service.processDone:
		service.closeLog()
		return nil
	case <-time.After(5 * time.Second):
	}
	_ = service.cmd.Process.Kill()
	<-service.processDone
	service.closeLog()
	return nil
}

func (service *TorService) closeLog() {
	service.logCloseOnce.Do(func() {
		if service.logFile != nil {
			_ = service.logFile.Close()
		}
	})
}

func (service *TorService) exitError() error {
	service.processMu.RLock()
	defer service.processMu.RUnlock()
	return service.processErr
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) tail() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	text := b.buf.String()
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) > 10 {
		lines = lines[len(lines)-10:]
	}
	return strings.Join(lines, " | ")
}

// CircuitID extracts Tor's opaque circuit ID from the low 32 bits of the PROXY IPv6 source.
func CircuitID(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || ip.To4() != nil {
		return ""
	}
	bytes := ip.To16()
	if bytes == nil {
		return ""
	}
	return strconv.FormatUint(uint64(uint32(bytes[12])<<24|uint32(bytes[13])<<16|uint32(bytes[14])<<8|uint32(bytes[15])), 10)
}

// parseDuration parses a duration and uses fallback for missing or invalid values.
func parseDuration(value string, fallback time.Duration) time.Duration {
	if value == "" {
		return fallback
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return fallback
	}
	return duration
}

var _ io.Writer = (*lockedBuffer)(nil)
var _ net.Listener = (*proxyproto.Listener)(nil)
