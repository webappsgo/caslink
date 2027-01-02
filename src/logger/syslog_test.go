package logger

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

func TestSyslogTransportAddressDefaults(t *testing.T) {
	tests := []struct {
		address   string
		transport string
		want      string
	}{
		{address: "logs.example.test", transport: "udp", want: "logs.example.test:514"},
		{address: "logs.example.test", transport: "tcp", want: "logs.example.test:514"},
		{address: "logs.example.test", transport: "tls", want: "logs.example.test:6514"},
		{address: "logs.example.test:2514", transport: "tls", want: "logs.example.test:2514"},
		{address: "2001:db8::1", transport: "udp", want: "[2001:db8::1]:514"},
		{address: "[2001:db8::1]", transport: "tls", want: "[2001:db8::1]:6514"},
		{address: "unix:///run/syslog.sock", transport: "udp", want: "unixgram:///run/syslog.sock"},
	}
	for _, test := range tests {
		t.Run(test.address+"/"+test.transport, func(t *testing.T) {
			got, err := syslogTransportAddress(test.address, test.transport)
			if err != nil || got != test.want {
				t.Fatalf("syslogTransportAddress() = (%q, %v), want (%q, nil)", got, err, test.want)
			}
		})
	}
}

func TestConfiguredSecretValuesIncludesCredentialFieldsAndURLs(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Database.Password = "db-secret-value"
	cfg.Server.Database.URL = strings.Join([]string{"postgres", "://", "user", ":", "url-secret", "@db.example.test/app?sslmode=require"}, "")
	cfg.Server.Notifications.Email.SMTP.Password = "smtp-secret-value"
	values := ConfiguredSecretValues(cfg)
	for _, want := range []string{"db-secret-value", cfg.Server.Database.URL, "smtp-secret-value"} {
		found := false
		for _, value := range values {
			if value == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("ConfiguredSecretValues() omitted a configured credential")
		}
	}
}

func TestRenderRFC5424Message(t *testing.T) {
	settings := config.SyslogLogConfig{AppName: "caslink", Facility: "local3"}
	message := renderRFC5424(settings, syslogEvent{
		severity: "warning", msgID: "SECURITY", category: "auth]entication", message: "failed\npassword=private-value user@example.test",
	}, time.Date(2026, time.December, 16, 15, 4, 5, 123000000, time.UTC))
	for _, want := range []string{
		"<156>1 2026-12-16T15:04:05.123000Z",
		`caslink `,
		` SECURITY [caslink@32473 category="auth\]entication"] `,
		`failed\npassword=private-value user@example.test`,
	} {
		if !strings.Contains(message, want) {
			t.Errorf("RFC 5424 message %q does not contain %q", message, want)
		}
	}
}

func TestRemoteSyslogTCPUsesOctetCounting(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	if err := listener.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	received := make(chan string, 1)
	acceptErr := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		defer func() { _ = connection.Close() }()
		frame, err := io.ReadAll(connection)
		if err != nil {
			acceptErr <- err
			return
		}
		received <- string(frame)
	}()
	sink := &remoteSyslogSink{settings: config.SyslogLogConfig{Transport: "tcp", Facility: "user"}, address: listener.Addr().String()}
	if err := sink.send(syslogEvent{severity: "info", message: "test message", msgID: "APP"}); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-received:
		lengthText, message, found := strings.Cut(frame, " ")
		length, parseErr := strconv.Atoi(lengthText)
		if !found || parseErr != nil || length != len(message) || !strings.Contains(message, " test message") {
			t.Fatalf("TCP syslog frame = %q", frame)
		}
	case err := <-acceptErr:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out receiving TCP syslog frame")
	}
}

func TestRemoteSyslogQueueRedactsAndDropsNewest(t *testing.T) {
	sink := &remoteSyslogSink{queue: make(chan syslogEvent, 1)}
	sink.setRedactions([]string{"configured-private-value"})
	sink.enqueue(syslogEvent{severity: "info", message: "login token=adm_12345678901234567890123456789012 configured-private-value"})
	sink.enqueue(syslogEvent{severity: "info", message: "second event"})
	if got := sink.droppedEvents(); got != 1 {
		t.Fatalf("droppedEvents() = %d, want 1", got)
	}
	queued := <-sink.queue
	if strings.Contains(queued.message, "adm_") || strings.Contains(queued.message, "configured-private-value") || !strings.Contains(queued.message, "token=xxxxx") {
		t.Fatalf("queued message was not redacted: %q", queued.message)
	}
}

func TestSyslogDroppedEventsRemainMonotonicAcrossReload(t *testing.T) {
	sink, err := newRemoteSyslogSink(config.SyslogLogConfig{Enabled: true, Address: "127.0.0.1:9", Transport: "udp"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sink.dropped.Store(2)
	logger := &Logger{logDir: t.TempDir(), syslogSink: sink}
	if err := logger.ConfigureLogFormatsAt(config.LogsConfig{}, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if got := logger.SyslogDroppedEvents(); got != 2 {
		t.Fatalf("dropped count after disabling sink = %d, want 2", got)
	}
}

func TestSecurityPrintfForwardsToRemoteSyslog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "security.log")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	sink := &remoteSyslogSink{queue: make(chan syslogEvent, 1)}
	appLogger := &Logger{securityFile: file, syslogSink: sink}
	appLogger.Security = log.New(securityLogWriter{logger: appLogger}, "security ", 0)
	appLogger.Security.Printf("blocklist blocked ip=%s", "192.0.2.1")
	select {
	case event := <-sink.queue:
		if event.severity != "warning" || event.msgID != "SECURITY" || event.category != "security" || !strings.Contains(event.message, "blocklist blocked ip=192.0.2.1") {
			t.Fatalf("forwarded security event = %#v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("Security.Printf did not forward its event to syslog")
	}
}

func TestSyslogRetriesOnlyTransientNetworkFailures(t *testing.T) {
	transient := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	attempts, waits := 0, 0
	if !retrySyslogEvent(syslogEvent{}, func(syslogEvent) error {
		attempts++
		return transient
	}, func(time.Duration) bool {
		waits++
		return true
	}) {
		t.Fatal("transient network retries unexpectedly stopped")
	}
	if attempts != 4 || waits != 3 {
		t.Fatalf("transient retries: attempts=%d waits=%d, want 4 and 3", attempts, waits)
	}

	attempts, waits = 0, 0
	verification := &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}
	if !retrySyslogEvent(syslogEvent{}, func(syslogEvent) error {
		attempts++
		return verification
	}, func(time.Duration) bool {
		waits++
		return true
	}) {
		t.Fatal("permanent TLS verification failure unexpectedly stopped the worker")
	}
	if attempts != 1 || waits != 0 {
		t.Fatalf("TLS verification retries: attempts=%d waits=%d, want 1 and 0", attempts, waits)
	}
}
