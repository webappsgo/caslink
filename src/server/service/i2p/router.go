package i2p

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func startRouter(ctx context.Context, cfg Config, dirs Directories, binary string, svc *service) (string, error) {
	configDir := filepath.Join(dirs.Config, "i2p")
	dataDir := filepath.Join(dirs.Data, "i2p")
	logPath := filepath.Join(dirs.Log, "i2pd.log")
	port, err := unusedLoopbackPort()
	if err != nil {
		return "", err
	}
	confPath := filepath.Join(configDir, "i2pd.conf")
	pidPath := filepath.Join(dataDir, "i2pd.pid")
	if err := reapStaleI2PD(pidPath, binary, confPath); err != nil {
		return "", err
	}
	conf := fmt.Sprintf(`daemon = false
ipv4 = true
ipv6 = false
notransit = true
floodfill = false
log = file
logfile = %s
loglevel = warn

[http]
enabled = false
[httpproxy]
enabled = false
[socksproxy]
enabled = false
[sam]
enabled = true
address = 127.0.0.1
port = %d
[bob]
enabled = false
[i2cp]
enabled = false
[i2pcontrol]
enabled = false
[upnp]
enabled = false
`, logPath, port)
	if err := atomicPrivateWrite(confPath, []byte(conf)); err != nil {
		return "", fmt.Errorf("write i2pd config: %w", err)
	}
	tunnelDir := filepath.Join(configDir, "tunnels.d")
	if err := os.RemoveAll(tunnelDir); err != nil {
		return "", fmt.Errorf("clear i2pd tunnel directory: %w", err)
	}
	if err := os.MkdirAll(tunnelDir, 0700); err != nil {
		return "", fmt.Errorf("create empty i2pd tunnel directory: %w", err)
	}
	tunnelConfig := filepath.Join(configDir, "tunnels.conf")
	if err := atomicPrivateWrite(tunnelConfig, nil); err != nil {
		return "", fmt.Errorf("write empty tunnels config: %w", err)
	}
	cmd := exec.Command(binary, "--conf", confPath, "--tunconf", tunnelConfig,
		"--tunnelsdir", tunnelDir, "--datadir", dataDir,
		"--pidfile", pidPath)
	setParentDeathSignal(cmd)
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start dedicated i2pd: %w", err)
	}
	exited := make(chan struct{})
	go func() {
		svc.processErr = cmd.Wait()
		close(exited)
	}()
	svc.process, svc.exited = cmd, exited
	samAddress := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.NewTimer(60 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		conn, _, probeErr := samDial(probeCtx, samAddress)
		cancel()
		if probeErr == nil {
			_ = conn.Close()
			return samAddress, nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-exited:
			return "", fmt.Errorf("%w: %v", errI2PDExitedDuringStartup, svc.processErr)
		case <-deadline.C:
			return "", fmt.Errorf("%w: SAM was not ready within 60 seconds", errI2PDSAMNotReady)
		case <-ticker.C:
		}
	}
}

func unusedLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		return 0, err
	}
	return port, nil
}
