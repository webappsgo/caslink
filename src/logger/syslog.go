package logger

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

const syslogQueueSize = 256

type syslogEvent struct {
	severity string
	message  string
	msgID    string
	category string
}

type remoteSyslogSink struct {
	settings   config.SyslogLogConfig
	address    string
	tls        *tls.Config
	queue      chan syslogEvent
	stop       chan struct{}
	done       chan struct{}
	dropped    atomic.Uint64
	lastWarn   atomic.Int64
	redactions atomic.Value
}

func newRemoteSyslogSink(settings config.SyslogLogConfig, sslDir string) (*remoteSyslogSink, error) {
	if !settings.Enabled {
		return nil, nil
	}
	if err := config.ValidateSyslogAddress(settings.Address); err != nil {
		return nil, err
	}
	transport := strings.ToLower(strings.TrimSpace(settings.Transport))
	if transport == "" {
		transport = "udp"
	}
	if transport != "udp" && transport != "tcp" && transport != "tls" {
		return nil, errors.New("syslog transport must be udp, tcp, or tls")
	}
	address, err := syslogTransportAddress(settings.Address, transport)
	if err != nil {
		return nil, err
	}
	sink := &remoteSyslogSink{
		settings: settings,
		address:  address,
		queue:    make(chan syslogEvent, syslogQueueSize),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	if transport == "tls" {
		tlsConfig, configErr := syslogTLSConfig(settings, sslDir, address)
		if configErr != nil {
			return nil, configErr
		}
		sink.tls = tlsConfig
	}
	go sink.run()
	return sink, nil
}

func syslogTransportAddress(address, transport string) (string, error) {
	address = strings.TrimSpace(strings.TrimPrefix(address, "unix://"))
	if filepath.IsAbs(address) {
		if transport == "tls" {
			return "", errors.New("syslog Unix sockets do not support TLS")
		}
		if transport == "tcp" {
			return "unix://" + address, nil
		}
		return "unixgram://" + address, nil
	}
	if _, _, err := net.SplitHostPort(address); err == nil {
		return address, nil
	}
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		host := strings.Trim(address, "[]")
		if net.ParseIP(host) != nil {
			return net.JoinHostPort(host, defaultSyslogPort(transport)), nil
		}
		return "", errors.New("invalid syslog host and port")
	}
	if strings.Contains(address, ":") {
		if net.ParseIP(address) == nil {
			return "", errors.New("invalid syslog host and port")
		}
		return net.JoinHostPort(address, defaultSyslogPort(transport)), nil
	}
	return net.JoinHostPort(address, defaultSyslogPort(transport)), nil
}

func defaultSyslogPort(transport string) string {
	if transport == "tls" {
		return "6514"
	}
	return "514"
}

func syslogTLSConfig(settings config.SyslogLogConfig, sslDir, address string) (*tls.Config, error) {
	serverName, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(serverName, "[") && strings.HasSuffix(serverName, "]") {
		serverName = strings.Trim(serverName, "[]")
	}
	verify := settings.TLSVerifyPeer
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName, InsecureSkipVerify: !verify}
	if settings.TLSCAFile != "" {
		path, err := syslogTLSPath(sslDir, settings.TLSCAFile)
		if err != nil {
			return nil, err
		}
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read syslog TLS CA file: %w", err)
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("syslog TLS CA file contains no certificates")
		}
		tlsConfig.RootCAs = roots
	}
	if settings.TLSClientCertFile != "" || settings.TLSClientKeyFile != "" {
		if settings.TLSClientCertFile == "" || settings.TLSClientKeyFile == "" {
			return nil, errors.New("syslog TLS client certificate and key must be configured together")
		}
		certPath, err := syslogTLSPath(sslDir, settings.TLSClientCertFile)
		if err != nil {
			return nil, err
		}
		keyPath, err := syslogTLSPath(sslDir, settings.TLSClientKeyFile)
		if err != nil {
			return nil, err
		}
		keyInfo, err := os.Stat(keyPath)
		if err != nil {
			return nil, fmt.Errorf("stat syslog TLS client key: %w", err)
		}
		if keyInfo.Mode().Perm() != 0600 {
			return nil, errors.New("syslog TLS client key must have mode 0600")
		}
		certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load syslog TLS client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
	}
	return tlsConfig, nil
}

func syslogTLSPath(sslDir, name string) (string, error) {
	if name == "" || filepath.IsAbs(name) || filepath.Clean(name) != name || name == "." || strings.Contains(name, "..") {
		return "", errors.New("syslog TLS files must be names inside config_dir/ssl")
	}
	base, err := filepath.Abs(sslDir)
	if err != nil {
		return "", err
	}
	base, err = filepath.EvalSymlinks(base)
	if err != nil {
		return "", err
	}
	path, err := filepath.Abs(filepath.Join(base, name))
	if err != nil || !strings.HasPrefix(path, base+string(os.PathSeparator)) {
		return "", errors.New("syslog TLS file path escapes config_dir/ssl")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !strings.HasPrefix(resolved, base+string(os.PathSeparator)) {
		return "", errors.New("syslog TLS file path escapes config_dir/ssl")
	}
	return resolved, nil
}

func (s *remoteSyslogSink) enqueue(event syslogEvent) {
	if s == nil {
		return
	}
	event.message = SanitizeAuditText(event.message)
	if values, ok := s.redactions.Load().([]string); ok {
		for _, secret := range values {
			if secret != "" {
				event.message = strings.ReplaceAll(event.message, secret, "xxxxx")
			}
		}
	}
	select {
	case s.queue <- event:
	default:
		s.dropped.Add(1)
		now := time.Now().UnixNano()
		last := s.lastWarn.Load()
		if now-last >= int64(time.Minute) && s.lastWarn.CompareAndSwap(last, now) {
			fmt.Fprintln(os.Stderr, "warning: remote syslog queue is full; dropping new events")
		}
	}
}

func (s *remoteSyslogSink) setRedactions(values []string) {
	if s == nil {
		return
	}
	copyValues := append([]string(nil), values...)
	s.redactions.Store(copyValues)
}

func (s *remoteSyslogSink) droppedEvents() uint64 {
	if s == nil {
		return 0
	}
	return s.dropped.Load()
}

func (s *remoteSyslogSink) close() {
	if s == nil {
		return
	}
	close(s.stop)
	<-s.done
}

func (s *remoteSyslogSink) run() {
	defer close(s.done)
	for {
		select {
		case <-s.stop:
			return
		case event := <-s.queue:
			if !retrySyslogEvent(event, s.send, s.waitRetry) {
				return
			}
		}
	}
}

func (s *remoteSyslogSink) waitRetry(delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-s.stop:
		return false
	case <-timer.C:
		return true
	}
}

func retrySyslogEvent(event syslogEvent, send func(syslogEvent) error, wait func(time.Duration) bool) bool {
	for attempt := 0; attempt < 4; attempt++ {
		err := send(event)
		if err == nil || !transientSyslogError(err) || attempt == 3 {
			return true
		}
		if !wait(time.Duration(1<<attempt) * 250 * time.Millisecond) {
			return false
		}
	}
	return true
}

func transientSyslogError(err error) bool {
	var verificationError *tls.CertificateVerificationError
	if errors.As(err, &verificationError) {
		return false
	}
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) {
		return false
	}
	var invalidCertificate x509.CertificateInvalidError
	if errors.As(err, &invalidCertificate) {
		return false
	}
	var hostnameError x509.HostnameError
	if errors.As(err, &hostnameError) {
		return false
	}
	var networkError net.Error
	return errors.As(err, &networkError)
}

func (s *remoteSyslogSink) send(event syslogEvent) error {
	transport := strings.ToLower(strings.TrimSpace(s.settings.Transport))
	if transport == "" {
		transport = "udp"
	}
	message := renderRFC5424(s.settings, event, time.Now().UTC())
	network, address := transport, s.address
	if transport == "tls" {
		network = "tcp"
	}
	if strings.HasPrefix(address, "unixgram://") {
		network, address = "unixgram", strings.TrimPrefix(address, "unixgram://")
	} else if strings.HasPrefix(address, "unix://") {
		network, address = "unix", strings.TrimPrefix(address, "unix://")
	}
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).Dial(network, address)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if transport == "tls" {
		tlsConn := tls.Client(conn, s.tls)
		if err := tlsConn.Handshake(); err != nil {
			return err
		}
		conn = tlsConn
	}
	if transport == "tcp" || transport == "tls" {
		frame := strconv.Itoa(len(message)) + " " + message
		_, err = io.WriteString(conn, frame)
	} else {
		_, err = io.WriteString(conn, message)
	}
	return err
}

func renderRFC5424(settings config.SyslogLogConfig, event syslogEvent, at time.Time) string {
	facility := syslogFacility(strings.ToLower(strings.TrimSpace(settings.Facility)))
	severity := syslogSeverity(event.severity)
	app := syslogToken(firstConfigured(settings.AppName, "caslink"), 48)
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "-"
	}
	hostname = syslogToken(hostname, 255)
	msgID := syslogToken(firstConfigured(event.msgID, "APP"), 32)
	pid := strconv.Itoa(os.Getpid())
	structured := "-"
	if event.category != "" {
		structured = "[caslink@32473 category=\"" + escapeSyslogSD(event.category) + "\"]"
	}
	return fmt.Sprintf("<%d>1 %s %s %s %s %s %s %s", facility*8+severity, at.UTC().Format("2006-01-02T15:04:05.000000Z"), hostname, app, pid, msgID, structured, escapeSyslogMessage(event.message))
}

func escapeSyslogSD(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	value = strings.ReplaceAll(value, "]", `\]`)
	return strings.ReplaceAll(value, "\r", " ")
}

func syslogFacility(value string) int {
	facilities := map[string]int{"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11, "ntp": 12, "audit": 13, "alert": 14, "clock": 15, "local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23}
	if facility, ok := facilities[value]; ok {
		return facility
	}
	return facilities["user"]
}

func syslogSeverity(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "emergency":
		return 0
	case "alert":
		return 1
	case "critical":
		return 2
	case "error", "err":
		return 3
	case "warning", "warn":
		return 4
	case "notice":
		return 5
	case "info", "informational":
		return 6
	default:
		return 7
	}
}

func syslogToken(value string, max int) string {
	var b strings.Builder
	for _, r := range value {
		if r > 32 && r < 127 && !strings.ContainsRune("=[]\"", r) {
			b.WriteRune(r)
		}
	}
	value = b.String()
	if len(value) > max {
		value = value[:max]
	}
	if value == "" || value == "-" {
		return "-"
	}
	return value
}

func escapeSyslogMessage(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "\r", "\\r")
	value = strings.ReplaceAll(value, "\n", "\\n")
	return strings.TrimSpace(value)
}

// ConfiguredSecretValues returns only configured credential values for the
// remote log redactor. Values stay in memory and are never included in errors.
func ConfiguredSecretValues(cfg *config.ServerConfig) []string {
	if cfg == nil {
		return nil
	}
	values := make(map[string]struct{})
	var visit func(reflect.Value, string)
	visit = func(value reflect.Value, name string) {
		if !value.IsValid() {
			return
		}
		for value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer {
			if value.IsNil() {
				return
			}
			value = value.Elem()
		}
		switch value.Kind() {
		case reflect.String:
			text := strings.TrimSpace(value.String())
			if text == "" || text == "********" || strings.HasPrefix(text, "enc:v1:") {
				return
			}
			if sensitiveSyslogField(name) || urlContainsCredentials(text) || strings.Contains(strings.ToLower(name), "webhook") && strings.Contains(text, "://") {
				values[text] = struct{}{}
			}
		case reflect.Struct:
			typeOf := value.Type()
			for index := 0; index < value.NumField(); index++ {
				field := typeOf.Field(index)
				if field.PkgPath != "" {
					continue
				}
				fieldName := strings.Split(field.Tag.Get("yaml"), ",")[0]
				if fieldName == "" || fieldName == "-" {
					fieldName = field.Name
				}
				visit(value.Field(index), name+"."+fieldName)
			}
		case reflect.Map:
			iter := value.MapRange()
			for iter.Next() {
				visit(iter.Value(), name+"."+fmt.Sprint(iter.Key().Interface()))
			}
		case reflect.Slice, reflect.Array:
			for index := 0; index < value.Len(); index++ {
				visit(value.Index(index), name)
			}
		}
	}
	visit(reflect.ValueOf(cfg), "")
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	return result
}

func sensitiveSyslogField(name string) bool {
	name = strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "").Replace(name))
	for _, marker := range []string{"password", "token", "secret", "credential", "privatekey", "signingkey", "encryptionkey", "apikey"} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

func urlContainsCredentials(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil {
		return false
	}
	if parsed.User != nil {
		return true
	}
	for key := range parsed.Query() {
		if sensitiveSyslogField(key) {
			return true
		}
	}
	return false
}
