package i2p

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

var errDuplicateDestination = errors.New("I2P destination is already in use")

type service struct {
	provider      Provider
	binaryPath    string
	samAddress    string
	address       string
	control       net.Conn
	controlReader *bufio.Reader
	forward       net.Conn
	process       *exec.Cmd
	exited        chan struct{}
	processErr    error
	lost          chan struct{}
	forwardLost   chan struct{}
	lostOnce      sync.Once
	stopOnce      sync.Once
}

func start(ctx context.Context, cfg Config, dirs Directories, existing net.Listener, report func(State, Provider, string, string), listenerReady func(net.Listener) error) (*service, net.Listener, error) {
	if !cfg.Enabled {
		return nil, nil, errNoProvider
	}
	binary, err := resolveBinary(cfg.Binary)
	provider := ProviderSAM
	samAddress := cfg.SAMAddress
	if err == nil {
		provider = ProviderI2PD
	} else if samAddress == "" {
		samAddress = "127.0.0.1:7656"
	}
	if provider == ProviderSAM {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		probeErr := probeSAM(probeCtx, samAddress)
		cancel()
		if probeErr != nil {
			return nil, nil, fmt.Errorf("%w: SAM bridge unavailable", errNoProvider)
		}
	}
	if report != nil {
		report(StateStarting, provider, binary, samAddress)
	}
	if err := ensureDirectories(dirs); err != nil {
		return nil, nil, err
	}
	listener := existing
	newListener := listener == nil
	published := false
	if listener == nil {
		listener, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, nil, fmt.Errorf("bind I2P backend listener: %w", err)
		}
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if newListener && listenerReady != nil {
		if err := listenerReady(listener); err != nil {
			_ = listener.Close()
			return nil, nil, fmt.Errorf("start I2P backend listener: %w", err)
		}
		published = true
	}
	svc := &service{provider: provider, binaryPath: binary, samAddress: samAddress, lost: make(chan struct{}), forwardLost: make(chan struct{})}
	if provider == ProviderI2PD {
		samAddress, err = startRouter(ctx, cfg, dirs, binary, svc)
		if err != nil {
			if newListener && !published {
				_ = listener.Close()
			}
			_ = svc.close()
			return nil, nil, err
		}
		svc.samAddress = samAddress
	}
	keyPath := filepath.Join(dirs.Data, "i2p", "site", "site-keys.dat")
	priv, address, err := loadOrCreateKey(ctx, samAddress, keyPath, cfg.SignatureType, 10)
	if err != nil {
		if newListener && !published {
			_ = listener.Close()
		}
		_ = svc.close()
		return nil, nil, err
	}
	hostnamePath := filepath.Join(dirs.Data, "i2p", "site", "hostname")
	if err := atomicPrivateWrite(hostnamePath, []byte(address)); err != nil {
		if newListener && !published {
			_ = listener.Close()
		}
		_ = svc.close()
		return nil, nil, fmt.Errorf("persist I2P hostname: %w", err)
	}
	svc.address = address
	if report != nil {
		report(StateBuilding, provider, binary, samAddress)
	}
	if err := svc.openSession(ctx, cfg, priv, port); err != nil {
		if newListener && !published {
			_ = listener.Close()
		}
		_ = svc.close()
		return nil, nil, err
	}
	return svc, listener, nil
}

func (s *service) openSession(ctx context.Context, cfg Config, priv string, port int) error {
	timeout := time.Duration(cfg.BootstrapTimeout) * time.Second
	if timeout <= 0 {
		timeout = 300 * time.Second
	}
	bootstrapCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	control, reader, err := samDial(bootstrapCtx, s.samAddress)
	if err != nil {
		return err
	}
	id := fmt.Sprintf("site-%d", os.Getpid())
	for attempt := 0; attempt < 2; attempt++ {
		command := sessionCommand(id, priv, cfg)
		reply, cmdErr := samCommandContext(bootstrapCtx, control, reader, timeout, command)
		if cmdErr != nil {
			_ = control.Close()
			return cmdErr
		}
		if reply["RESULT"] == "DUPLICATED_ID" && attempt == 0 {
			id += "-1"
			continue
		}
		if reply["RESULT"] == "INVALID_KEY" {
			_ = control.Close()
			return errInvalidKey
		}
		if reply["RESULT"] == "DUPLICATED_DEST" {
			_ = control.Close()
			return errDuplicateDestination
		}
		if reply["RESULT"] != "OK" {
			_ = control.Close()
			return fmt.Errorf("SAM session create failed: %s", reply["RESULT"])
		}
		s.control, s.controlReader = control, reader
		break
	}
	if s.control == nil {
		_ = control.Close()
		return errors.New("SAM session ID remained duplicated after retry")
	}
	forward, forwardReader, err := samDial(bootstrapCtx, s.samAddress)
	if err != nil {
		return err
	}
	forwardReply, err := samCommandContext(bootstrapCtx, forward, forwardReader, 10*time.Second,
		fmt.Sprintf("STREAM FORWARD ID=%s PORT=%d HOST=127.0.0.1 SILENT=true", id, port))
	if err != nil {
		_ = forward.Close()
		return err
	}
	if forwardReply["RESULT"] != "OK" {
		_ = forward.Close()
		return fmt.Errorf("SAM stream forward failed: %s", forwardReply["RESULT"])
	}
	s.forward = forward
	go s.watchControl()
	go s.watchForward()
	return nil
}

func sessionCommand(id, priv string, cfg Config) string {
	return fmt.Sprintf("SESSION CREATE STYLE=STREAM ID=%s DESTINATION=%s i2cp.leaseSetEncType=4 inbound.length=%d outbound.length=%d inbound.quantity=%d outbound.quantity=%d",
		id, priv, cfg.InboundLength, cfg.OutboundLength, cfg.InboundQuantity, cfg.OutboundQuantity)
}

func (s *service) watchForward() {
	var one [1]byte
	_, _ = s.forward.Read(one[:])
	s.lostOnce.Do(func() { close(s.forwardLost) })
}

func (s *service) watchControl() {
	_, _ = s.controlReader.ReadByte()
	s.lostOnce.Do(func() { close(s.lost) })
}

func (s *service) close() error {
	var result error
	s.stopOnce.Do(func() {
		if s.forward != nil {
			if err := s.forward.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				result = err
			}
		}
		if s.control != nil {
			if err := s.control.Close(); err != nil && !errors.Is(err, net.ErrClosed) && result == nil {
				result = err
			}
		}
		if s.process != nil {
			stopProcess(s.process, s.exited)
		}
	})
	return result
}

func resolveBinary(configured string) (string, error) {
	if configured != "" {
		if path, err := exec.LookPath(configured); err == nil {
			return path, nil
		}
	}
	for _, path := range []string{"/usr/bin/i2pd", "/usr/sbin/i2pd", "/usr/local/bin/i2pd", "/opt/homebrew/bin/i2pd"} {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path, nil
		}
	}
	return exec.LookPath("i2pd")
}

func ensureDirectories(dirs Directories) error {
	if dirs.Config == "" || dirs.Data == "" || dirs.Log == "" {
		return errors.New("I2P config, data, and log directories are required")
	}
	for _, path := range []string{filepath.Join(dirs.Config, "i2p"), filepath.Join(dirs.Config, "i2p", "tunnels.d"), filepath.Join(dirs.Data, "i2p"), filepath.Join(dirs.Data, "i2p", "site")} {
		if err := os.MkdirAll(path, 0700); err != nil {
			return fmt.Errorf("create I2P directory: %w", err)
		}
		if err := os.Chmod(path, 0700); err != nil {
			return err
		}
	}
	if dirs.Log != "" {
		if err := os.MkdirAll(dirs.Log, 0700); err != nil {
			return err
		}
	}
	return nil
}
