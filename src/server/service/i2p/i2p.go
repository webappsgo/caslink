// Package i2p runs an application-owned I2P eepsite through SAMv3.
package i2p

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Provider identifies the router implementation used for an eepsite.
type Provider string

const (
	ProviderNone Provider = "none"
	ProviderI2PD Provider = "i2pd"
	ProviderSAM  Provider = "sam"
)

// State describes the current eepsite lifecycle state.
type State string

const (
	StateDisabled   State = "disabled"
	StateNoProvider State = "no_provider"
	StateStarting   State = "starting"
	StateBuilding   State = "building"
	StateRunning    State = "running"
	StateError      State = "error"
)

const (
	i2pVirtualPort      = 80
	i2pInboundLength    = 3
	i2pOutboundLength   = 3
	i2pInboundQuantity  = 5
	i2pOutboundQuantity = 5
	i2pSignatureType    = 7
	i2pBootstrapTimeout = 300
)

// Config contains the PART 32.2 I2P settings. The application config layer
// owns parsing, container defaults, and user-facing validation.
type Config struct {
	Enabled          bool   `yaml:"enabled" json:"enabled"`
	Binary           string `yaml:"binary" json:"binary"`
	SAMAddress       string `yaml:"sam_address" json:"sam_address"`
	VirtualPort      int    `yaml:"virtual_port" json:"virtual_port"`
	InboundLength    int    `yaml:"inbound_length" json:"inbound_length"`
	OutboundLength   int    `yaml:"outbound_length" json:"outbound_length"`
	InboundQuantity  int    `yaml:"inbound_quantity" json:"inbound_quantity"`
	OutboundQuantity int    `yaml:"outbound_quantity" json:"outbound_quantity"`
	SignatureType    int    `yaml:"signature_type" json:"signature_type"`
	BootstrapTimeout int    `yaml:"bootstrap_timeout" json:"bootstrap_timeout"`
}

// NewConfig applies the fixed tunnel and bootstrap values to operator settings.
func NewConfig(enabled bool, binary, samAddress string) Config {
	return Config{
		Enabled: enabled, Binary: binary, SAMAddress: samAddress,
		VirtualPort: i2pVirtualPort, InboundLength: i2pInboundLength,
		OutboundLength: i2pOutboundLength, InboundQuantity: i2pInboundQuantity,
		OutboundQuantity: i2pOutboundQuantity, SignatureType: i2pSignatureType,
		BootstrapTimeout: i2pBootstrapTimeout,
	}
}

// Directories supplies the app-owned config, data, and log roots.
type Directories struct {
	Config string
	Data   string
	Log    string
}

// Status is a non-secret snapshot suitable for authenticated status views.
type Status struct {
	State          State     `json:"state"`
	Provider       Provider  `json:"provider"`
	BinaryPath     string    `json:"binary_path,omitempty"`
	SAMAddress     string    `json:"sam_address,omitempty"`
	EepsiteAddress string    `json:"eepsite_address,omitempty"`
	UptimeSeconds  int64     `json:"uptime_seconds"`
	StartedAt      time.Time `json:"-"`
	LastError      string    `json:"-"`
}

// ErrDisabled indicates that I2P was disabled and no provider work was done.
var ErrDisabled = errors.New("i2p disabled")

var errNoProvider = errors.New("no I2P provider available")
var errI2PDSAMNotReady = errors.New("dedicated i2pd SAM startup timeout")
var errI2PDExitedDuringStartup = errors.New("dedicated i2pd exited during startup")

// Manager owns the SAM session, dedicated backend listener, and optional i2pd
// child process. Start is asynchronous so I2P bootstrap never delays HTTP.
type Manager struct {
	mu               sync.RWMutex
	cfg              Config
	dirs             Directories
	status           Status
	service          *service
	listener         net.Listener
	parent           context.Context
	ctx              context.Context
	cancel           context.CancelFunc
	done             chan struct{}
	started          bool
	restartRequested bool
	closed           bool
	listenerReady    func(net.Listener) error
}

// NewManager creates an I2P manager without contacting a provider or touching
// the filesystem.
func NewManager(parent context.Context, cfg Config, dirs Directories) *Manager {
	if parent == nil {
		parent = context.Background()
	}
	return &Manager{
		cfg:    cfg,
		dirs:   dirs,
		parent: parent,
		status: Status{State: StateDisabled, Provider: ProviderNone},
	}
}

// SetBackendListenerReady registers the server callback invoked after binding the
// private listener and before SAM STREAM FORWARD is issued. Set it before Start.
func (m *Manager) SetBackendListenerReady(ready func(net.Listener) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.started && !m.closed {
		m.listenerReady = ready
	}
}

// Start starts the provider asynchronously. Disabled I2P is a silent no-op.
func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("i2p manager is closed")
	}
	if m.started {
		return nil
	}
	m.started = true
	if !m.cfg.Enabled {
		m.status = Status{State: StateDisabled, Provider: ProviderNone}
		return nil
	}
	m.status = Status{State: StateStarting, Provider: ProviderNone}
	m.ctx, m.cancel = context.WithCancel(m.parent)
	m.done = make(chan struct{})
	go m.run(m.ctx, m.done)
	return nil
}

// Status returns a snapshot with uptime calculated at read time.
func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := m.status
	if out.State == StateRunning && !out.StartedAt.IsZero() {
		out.UptimeSeconds = int64(time.Since(out.StartedAt).Seconds())
	}
	return out
}

// BackendListener returns the plain loopback listener used by SAM forwarding.
// It is nil until a provider has been confirmed and the first start is running.
// The primary server must serve HTTP on this listener and close it at shutdown.
func (m *Manager) BackendListener() net.Listener {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.listener
}

// WaitReady waits until the eepsite is running or the caller's context ends.
func (m *Manager) WaitReady(ctx context.Context) (net.Listener, error) {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		m.mu.RLock()
		state, listener, err := m.status.State, m.listener, m.status.LastError
		m.mu.RUnlock()
		if state == StateRunning && listener != nil {
			return listener, nil
		}
		if state == StateDisabled {
			return nil, ErrDisabled
		}
		if state == StateNoProvider {
			return nil, errNoProvider
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
			if state == StateError && err != "" {
				return nil, errors.New(err)
			}
		}
	}
}

// UpdateConfig stops the current provider and starts it again with cfg.
func (m *Manager) UpdateConfig(cfg Config) error {
	m.stopRun()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errors.New("i2p manager is closed")
	}
	m.cfg = cfg
	m.started = false
	m.status = Status{State: StateDisabled, Provider: ProviderNone}
	m.mu.Unlock()
	return m.Start()
}

// RequestRestart asks the manager to restart using its current configuration
// without making the caller wait for shutdown or provider startup.
func (m *Manager) RequestRestart(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.RLock()
	closed := m.closed
	cfg := m.cfg
	m.mu.RUnlock()
	if closed {
		return errors.New("i2p manager is closed")
	}
	m.mu.Lock()
	if m.restartRequested {
		m.mu.Unlock()
		return nil
	}
	m.restartRequested = true
	m.mu.Unlock()
	go func() {
		defer func() {
			m.mu.Lock()
			m.restartRequested = false
			m.mu.Unlock()
		}()
		if err := m.UpdateConfig(cfg); err != nil {
			log.Printf("WARN: requested I2P restart failed: %v", err)
		}
	}()
	return nil
}

// RegenerateAddress deletes the persisted destination, then starts I2P and
// waits for the replacement address.
func (m *Manager) RegenerateAddress(ctx context.Context) (string, error) {
	m.stopRun()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return "", errors.New("i2p manager is closed")
	}
	dir := filepath.Join(m.dirs.Data, "i2p", "site")
	listener := m.listener
	m.listener = nil
	m.service = nil
	m.started = false
	m.status = Status{State: StateStarting, Provider: ProviderNone}
	m.mu.Unlock()
	if listener != nil {
		_ = listener.Close()
	}
	if err := os.RemoveAll(dir); err != nil {
		return "", fmt.Errorf("remove persisted I2P destination: %w", err)
	}
	if err := m.Start(); err != nil {
		return "", err
	}
	listener, err := m.WaitReady(ctx)
	if err != nil {
		return "", err
	}
	_ = listener
	return m.Status().EepsiteAddress, nil
}

// Close stops the manager and closes the backend listener.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.mu.Unlock()
	m.stopRun()
	m.mu.Lock()
	listener := m.listener
	m.listener = nil
	m.mu.Unlock()
	if listener != nil {
		return listener.Close()
	}
	return nil
}

func (m *Manager) stopRun() {
	m.mu.Lock()
	cancel, done := m.cancel, m.done
	m.cancel, m.done, m.started = nil, nil, false
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (m *Manager) run(ctx context.Context, done chan struct{}) {
	defer close(done)
	delay := 5 * time.Second
	startupRetries := 0
	for {
		m.setState(StateStarting, ProviderNone, "", "")
		m.mu.RLock()
		cfg, dirs, listener, ready := m.cfg, m.dirs, m.listener, m.listenerReady
		m.mu.RUnlock()
		onListener := func(bound net.Listener) error {
			m.mu.Lock()
			m.listener = bound
			m.mu.Unlock()
			if listener == nil && ready != nil {
				if err := ready(bound); err != nil {
					m.mu.Lock()
					if m.listener == bound {
						m.listener = nil
					}
					m.mu.Unlock()
					return err
				}
			}
			return nil
		}
		svc, readyListener, err := start(ctx, cfg, dirs, listener, func(state State, provider Provider, binary, sam string) {
			m.setState(state, provider, binary, sam)
		}, onListener)
		if err != nil {
			state := StateError
			if errors.Is(err, errNoProvider) {
				state = StateNoProvider
				log.Printf("WARN: I2P eepsite unavailable: %v", err)
			} else if ctx.Err() == nil {
				log.Printf("WARN: I2P eepsite startup failed: %v", err)
			}
			m.setErrorState(state, err.Error())
			if errors.Is(err, errNoProvider) {
				<-ctx.Done()
				return
			}
			if errors.Is(err, errI2PDExitedDuringStartup) {
				<-ctx.Done()
				return
			}
			if errors.Is(err, errI2PDSAMNotReady) && m.Status().Provider == ProviderI2PD {
				if startupRetries >= 3 {
					<-ctx.Done()
					return
				}
				delay = i2pdStartupBackoff(startupRetries)
				startupRetries++
				if !sleepContext(ctx, delay) {
					return
				}
				continue
			}
			if errors.Is(err, errInvalidKey) {
				<-ctx.Done()
				return
			}
			if errors.Is(err, errDuplicateDestination) {
				delay = 60 * time.Second
			}
			if !sleepContext(ctx, delay) {
				return
			}
			delay = nextDelay(delay)
			continue
		}
		delay = 5 * time.Second
		startupRetries = 0
		m.mu.Lock()
		m.service, m.listener = svc, readyListener
		m.status = Status{
			State: StateRunning, Provider: svc.provider, BinaryPath: svc.binaryPath,
			SAMAddress: svc.samAddress, EepsiteAddress: svc.address, StartedAt: time.Now(),
		}
		m.mu.Unlock()
		if !m.monitor(ctx, svc) {
			return
		}
		_ = svc.close()
		m.mu.Lock()
		if m.service == svc {
			m.service = nil
			m.status.State = StateError
			m.status.LastError = "I2P session disconnected"
		}
		m.mu.Unlock()
		if !sleepContext(ctx, delay) {
			return
		}
		delay = nextDelay(delay)
	}
}

func (m *Manager) monitor(ctx context.Context, svc *service) bool {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	failures := 0
	for {
		select {
		case <-ctx.Done():
			_ = svc.close()
			return false
		case <-svc.lost:
			return true
		case <-svc.forwardLost:
			return true
		case <-svc.exited:
			if svc.provider == ProviderI2PD {
				return true
			}
		case <-ticker.C:
			if svc.provider == ProviderI2PD {
				select {
				case <-svc.exited:
					return true
				default:
				}
				continue
			}
			if probeSAM(ctx, svc.samAddress) != nil {
				failures++
				if failures >= 3 {
					return true
				}
			} else {
				failures = 0
			}
		}
	}
}

func (m *Manager) setState(state State, provider Provider, binary, sam string) {
	m.mu.Lock()
	m.status.State, m.status.Provider = state, provider
	m.status.BinaryPath, m.status.SAMAddress = binary, sam
	m.mu.Unlock()
}

func (m *Manager) setErrorState(state State, message string) {
	m.mu.Lock()
	m.status.State, m.status.LastError = state, message
	m.mu.Unlock()
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func nextDelay(d time.Duration) time.Duration {
	if d >= 150*time.Second {
		return 300 * time.Second
	}
	d *= 2
	if d > 300*time.Second {
		return 300 * time.Second
	}
	return d
}

func i2pdStartupBackoff(retry int) time.Duration {
	backoffs := [...]time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}
	if retry < 0 || retry >= len(backoffs) {
		return 0
	}
	return backoffs[retry]
}
