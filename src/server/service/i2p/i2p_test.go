package i2p

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testPrivate = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq-wsbKztLW2t7i5uru8vb6~wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t~g4eLj5OXm5-jp6uvs7e7v8PHy8~T19vf4-fr7~P3-~wABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj9AQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2BhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ent8fX5~AAAA"

type fakeSAM struct {
	listener         net.Listener
	mu               sync.Mutex
	commands         []string
	destinations     int
	duplicateFirst   bool
	keyPath          string
	keyBeforeSession bool
}

func newFakeSAM(t *testing.T, keyPath string, duplicate bool) *fakeSAM {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeSAM{listener: listener, duplicateFirst: duplicate, keyPath: keyPath}
	go fake.serve()
	t.Cleanup(func() { _ = listener.Close() })
	return fake
}

func (f *fakeSAM) address() string { return f.listener.Addr().String() }

func (f *fakeSAM) serve() {
	for {
		conn, err := f.listener.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

func (f *fakeSAM) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	scanner := bufio.NewScanner(conn)
	if !scanner.Scan() {
		return
	}
	f.record(scanner.Text())
	_, _ = fmt.Fprintln(conn, "HELLO REPLY RESULT=OK VERSION=3.3")
	for scanner.Scan() {
		command := scanner.Text()
		f.record(command)
		switch {
		case strings.HasPrefix(command, "DEST GENERATE"):
			f.mu.Lock()
			f.destinations++
			f.mu.Unlock()
			_, _ = fmt.Fprintf(conn, "DEST REPLY PUB=public PRIV=%s\n", testPrivate)
		case strings.HasPrefix(command, "SESSION CREATE"):
			if _, err := os.Stat(f.keyPath); err == nil {
				f.mu.Lock()
				f.keyBeforeSession = true
				f.mu.Unlock()
			}
			f.mu.Lock()
			duplicate := f.duplicateFirst
			if duplicate {
				f.duplicateFirst = false
			}
			f.mu.Unlock()
			if duplicate {
				_, _ = fmt.Fprintln(conn, "SESSION STATUS RESULT=DUPLICATED_ID")
			} else {
				_, _ = fmt.Fprintln(conn, "SESSION STATUS RESULT=OK")
			}
		case strings.HasPrefix(command, "STREAM FORWARD"):
			_, _ = fmt.Fprintln(conn, "STREAM STATUS RESULT=OK")
		case command == "QUIT":
			_, _ = fmt.Fprintln(conn, "QUIT REPLY RESULT=OK")
			return
		default:
			return
		}
	}

}

func (f *fakeSAM) record(command string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, command)
}

func (f *fakeSAM) snapshot() ([]string, int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.commands...), f.destinations, f.keyBeforeSession
}

func TestI2PBase64AndAddressDerivation(t *testing.T) {
	decoded, err := i2pEncoding.DecodeString(testPrivate)
	if err != nil {
		t.Fatal(err)
	}
	encoded := i2pEncoding.EncodeToString(decoded)
	if encoded != testPrivate {
		t.Fatalf("I2P base64 round trip differs")
	}
	address, err := addressFromPriv(testPrivate)
	if err != nil {
		t.Fatal(err)
	}
	const want = "7o2uwtdzizdfkr7qzgpevzkg2jairh7xvqlqqk5x2ruhvcofcobq.b32.i2p"
	if address != want {
		t.Fatalf("address = %q, want %q", address, want)
	}
}

func TestNewConfigUsesOnlyFixedI2PValues(t *testing.T) {
	cfg := NewConfig(true, "/usr/bin/i2pd", "127.0.0.1:7656")
	if !cfg.Enabled || cfg.Binary != "/usr/bin/i2pd" || cfg.SAMAddress != "127.0.0.1:7656" {
		t.Fatalf("operator settings were not retained: %+v", cfg)
	}
	if cfg.VirtualPort != 80 || cfg.InboundLength != 3 || cfg.OutboundLength != 3 ||
		cfg.InboundQuantity != 5 || cfg.OutboundQuantity != 5 || cfg.SignatureType != 7 || cfg.BootstrapTimeout != 300 {
		t.Fatalf("fixed I2P settings differ from PART 32.2: %+v", cfg)
	}
}

func TestStartPersistsKeyBeforeSessionAndUsesSecondSilentForwardSocket(t *testing.T) {
	root := t.TempDir()
	keyPath := filepath.Join(root, "data", "i2p", "site", "site-keys.dat")
	fake := newFakeSAM(t, keyPath, true)
	cfg := Config{Enabled: true, SAMAddress: fake.address(), VirtualPort: 80, InboundLength: 3, OutboundLength: 3, InboundQuantity: 5, OutboundQuantity: 5, SignatureType: 7, BootstrapTimeout: 30}
	for run := 0; run < 2; run++ {
		dirs := Directories{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), Log: filepath.Join(root, "log")}
		svc, listener, err := start(context.Background(), cfg, dirs, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if listener.Addr().(*net.TCPAddr).IP.String() != "127.0.0.1" {
			t.Fatalf("backend listener is not loopback: %s", listener.Addr())
		}
		if svc.address != "7o2uwtdzizdfkr7qzgpevzkg2jairh7xvqlqqk5x2ruhvcofcobq.b32.i2p" {
			t.Fatalf("unexpected address: %s", svc.address)
		}
		_ = svc.close()
		_ = listener.Close()
	}
	commands, generated, keyBeforeSession := fake.snapshot()
	if generated != 1 {
		t.Fatalf("DEST GENERATE calls = %d, want 1", generated)
	}
	if !keyBeforeSession {
		t.Fatal("destination key was not persisted before SESSION CREATE")
	}
	var session, forward string
	var sessions []string
	for _, command := range commands {
		if strings.HasPrefix(command, "SESSION CREATE") {
			session = command
			sessions = append(sessions, command)
		}
		if strings.HasPrefix(command, "STREAM FORWARD") {
			forward = command
		}
	}
	if session == "" || forward == "" {
		t.Fatalf("missing session or forward command: %#v", commands)
	}
	if len(sessions) < 3 || strings.Fields(sessions[0])[3] == strings.Fields(sessions[1])[3] {
		t.Fatalf("DUPLICATED_ID was not retried with a new ID: %#v", sessions)
	}
	if !strings.Contains(session, "DESTINATION=") {
		t.Fatal("SESSION CREATE omitted persisted destination")
	}
	if !strings.Contains(forward, "SILENT=true") || !strings.Contains(forward, "HOST=127.0.0.1") {
		t.Fatalf("forward command lacks required flags: %s", forward)
	}
	contents, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != testPrivate {
		t.Fatal("persisted key differs")
	}
	hostname, err := os.ReadFile(filepath.Join(root, "data", "i2p", "site", "hostname"))
	if err != nil || string(hostname) != "7o2uwtdzizdfkr7qzgpevzkg2jairh7xvqlqqk5x2ruhvcofcobq.b32.i2p" {
		t.Fatalf("persisted hostname=%q err=%v", hostname, err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("key mode = %o, want 600", info.Mode().Perm())
	}
}

func TestCorruptPersistedKeyIsNotRegenerated(t *testing.T) {
	root := t.TempDir()
	keyPath := filepath.Join(root, "data", "i2p", "site", "site-keys.dat")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("invalid-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fake := newFakeSAM(t, keyPath, false)
	cfg := Config{Enabled: true, SAMAddress: fake.address()}
	dirs := Directories{Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"), Log: filepath.Join(root, "log")}
	if _, _, err := start(context.Background(), cfg, dirs, nil, nil, nil); err == nil {
		t.Fatal("expected corrupt key error")
	}
	_, generated, _ := fake.snapshot()
	if generated != 0 {
		t.Fatalf("DEST GENERATE calls = %d, want 0", generated)
	}
}

func TestManagerDisabledLifecycleAndWaitReady(t *testing.T) {
	m := NewManager(context.Background(), Config{}, Directories{})
	readyCalled := false
	m.SetBackendListenerReady(func(net.Listener) error {
		readyCalled = true
		return nil
	})
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil {
		t.Fatalf("idempotent Start: %v", err)
	}
	if got := m.Status(); got.State != StateDisabled || got.Provider != ProviderNone {
		t.Fatalf("disabled status = %+v", got)
	}
	if _, err := m.WaitReady(context.Background()); !errors.Is(err, ErrDisabled) {
		t.Fatalf("WaitReady on disabled manager = %v", err)
	}
	if listener := m.BackendListener(); listener != nil {
		t.Fatalf("disabled backend listener = %v", listener)
	}
	if readyCalled {
		t.Fatal("disabled startup invoked the backend-ready callback")
	}
	if err := m.UpdateConfig(Config{}); err != nil {
		t.Fatalf("UpdateConfig to disabled: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("idempotent Close: %v", err)
	}
	if err := m.Start(); err == nil {
		t.Fatal("Start after Close succeeded")
	}
	if err := m.UpdateConfig(Config{}); err == nil {
		t.Fatal("UpdateConfig after Close succeeded")
	}
	if _, err := m.RegenerateAddress(context.Background()); err == nil {
		t.Fatal("RegenerateAddress after Close succeeded")
	}
}

func TestManagerNoProviderAndCanceledWait(t *testing.T) {
	m := NewManager(context.Background(), Config{Enabled: true}, Directories{})
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := m.WaitReady(ctx); !errors.Is(err, errNoProvider) {
		t.Fatalf("WaitReady without provider = %v", err)
	}
	if got := m.Status(); got.State != StateNoProvider || got.LastError == "" {
		t.Fatalf("no-provider status = %+v", got)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	waiting := NewManager(context.Background(), Config{Enabled: true}, Directories{})
	waiting.status.State = StateStarting
	waitCtx, stop := context.WithCancel(context.Background())
	stop()
	if _, err := waiting.WaitReady(waitCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitReady with canceled context = %v", err)
	}
}

func TestI2PDStartupBackoffMatchesConfiguredRestartPolicy(t *testing.T) {
	for retry, want := range []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second} {
		if got := i2pdStartupBackoff(retry); got != want {
			t.Errorf("retry %d backoff = %s, want %s", retry, got, want)
		}
	}
	if got := i2pdStartupBackoff(3); got != 0 {
		t.Errorf("backoff after three retries = %s, want 0", got)
	}
}

func TestI2PRetryDelayAndContextSleep(t *testing.T) {
	for _, test := range []struct {
		current time.Duration
		want    time.Duration
	}{
		{5 * time.Second, 10 * time.Second},
		{150 * time.Second, 300 * time.Second},
		{300 * time.Second, 300 * time.Second},
	} {
		if got := nextDelay(test.current); got != test.want {
			t.Errorf("nextDelay(%s) = %s, want %s", test.current, got, test.want)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if sleepContext(ctx, time.Hour) {
		t.Fatal("sleepContext returned true after cancellation")
	}
	if !sleepContext(context.Background(), time.Millisecond) {
		t.Fatal("sleepContext returned false after its timer fired")
	}
}
