package metrics

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	lokiBatchSize = 1000
	lokiQueueSize = 10000
	lokiFlushTime = time.Second
)

type lokiValue [2]string

type lokiStream struct {
	Stream map[string]string `json:"stream"`
	Values []lokiValue       `json:"values"`
}

// LokiSinkConfig contains operator supplied settings for the remote Loki sink.
type LokiSinkConfig struct {
	Enabled      bool
	URL          string
	Service      string
	Environment  string
	Tenant       string
	BearerToken  string
	Username     string
	Password     string
	ForwardDebug bool
}

// LokiLogEvent contains one already formatted local log line for delivery.
type LokiLogEvent struct {
	Time  time.Time
	Level string
	Line  string
	Debug bool
}

// LokiSink asynchronously pushes bounded batches of application logs to Loki.
type LokiSink struct {
	config      LokiSinkConfig
	endpoint    *url.URL
	client      *http.Client
	queue       chan LokiLogEvent
	stop        chan struct{}
	done        chan struct{}
	dropped     atomic.Uint64
	lastWarn    atomic.Int64
	lastSuccess atomic.Int64
	lastFailure atomic.Value
	sending     atomic.Bool
	queueMu     sync.Mutex
	closed      bool
	redactions  atomic.Value
}

// NewLokiSink validates the push configuration and starts an asynchronous sink.
func NewLokiSink(config LokiSinkConfig) (*LokiSink, error) {
	if !config.Enabled {
		return nil, nil
	}
	endpoint, err := validateLokiPushURL(config.URL)
	if err != nil {
		return nil, err
	}
	if config.BearerToken != "" && (config.Username != "" || config.Password != "") {
		return nil, errors.New("configure either Loki bearer authentication or Basic authentication")
	}
	if (config.Username == "") != (config.Password == "") {
		return nil, errors.New("requires both username and password for basic authentication")
	}
	if config.Service == "" {
		config.Service = "caslink"
	}
	config.Service = lokiLabelValue(config.Service, "caslink")
	config.Environment = lokiLabelValue(config.Environment, "")
	if strings.TrimSpace(config.Tenant) != config.Tenant || strings.ContainsAny(config.Tenant, "\r\n") {
		return nil, errors.New("invalid Loki tenant")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	dialContext := dialer.DialContext
	if endpoint.Scheme == "http" {
		dialContext = lokiTrustedHTTPDialContext(dialer)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          8,
			MaxIdleConnsPerHost:   2,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 5 * time.Second,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	sink := &LokiSink{
		config:   config,
		endpoint: endpoint,
		client:   client,
		queue:    make(chan LokiLogEvent, lokiQueueSize),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	sink.redactions.Store([]string(nil))
	sink.lastFailure.Store("")
	go sink.run()
	return sink, nil
}

func validateLokiPushURL(raw string) (*url.URL, error) {
	endpoint, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || endpoint == nil || !endpoint.IsAbs() || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, errors.New("push URL must be an absolute URL without credentials, query, or fragment")
	}
	if endpoint.Opaque != "" || endpoint.RawPath != "" || !strings.HasSuffix(endpoint.Path, "/loki/api/v1/push") {
		return nil, errors.New("push URL must end in /loki/api/v1/push")
	}
	switch strings.ToLower(endpoint.Scheme) {
	case "https":
	case "http":
	default:
		return nil, errors.New("push URL must use HTTPS or trusted-network HTTP")
	}
	if endpoint.Port() != "" {
		port, err := strconv.Atoi(endpoint.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New("push URL has an invalid port")
		}
	}
	endpoint.Scheme = strings.ToLower(endpoint.Scheme)
	return endpoint, nil
}

// ValidateLokiPushURL checks the operator-configured push URL without dialing it.
func ValidateLokiPushURL(raw string) error {
	_, err := validateLokiPushURL(raw)
	return err
}

func lokiTrustedHTTPDialContext(dialer *net.Dialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve remote log destination: %w", err)
		}
		if len(ips) == 0 {
			return nil, errors.New("remote log destination resolved to no addresses")
		}
		for _, result := range ips {
			ip, valid := netip.AddrFromSlice(result.IP)
			if !valid {
				return nil, errors.New("remote log destination resolved to an invalid address")
			}
			ip = ip.Unmap()
			if !ip.IsPrivate() && !ip.IsLoopback() {
				return nil, errors.New("HTTP destination is not on a trusted private network")
			}
		}
		var lastErr error
		for _, result := range ips {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(result.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// SetRedactions replaces the configured secret values masked before enqueue.
func (s *LokiSink) SetRedactions(values []string) {
	if s == nil {
		return
	}
	copyValues := append([]string(nil), values...)
	s.redactions.Store(copyValues)
}

// Enqueue adds one event without waiting for remote delivery.
func (s *LokiSink) Enqueue(event LokiLogEvent) {
	if s == nil || (event.Debug && !s.config.ForwardDebug) {
		return
	}
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	if s.closed {
		return
	}
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	}
	event.Level = normalizeLokiLevel(event.Level)
	event.Line = scrubLogCredentials(event.Line)
	if values, ok := s.redactions.Load().([]string); ok {
		for _, secret := range values {
			if secret != "" {
				event.Line = strings.ReplaceAll(event.Line, secret, "xxxxx")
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
			fmt.Fprintln(os.Stderr, "warning: Loki queue is full; dropping new log events")
		}
	}
}

// DroppedEvents returns the number of events dropped because the queue was full.
func (s *LokiSink) DroppedEvents() uint64 {
	if s == nil {
		return 0
	}
	return s.dropped.Load()
}

// Status returns the local delivery snapshot without performing network I/O.
func (s *LokiSink) Status() map[string]any {
	if s == nil {
		return map[string]any{"enabled": false, "state": "disabled", "queue_depth": 0, "last_success_at": nil, "last_failure_code": nil}
	}
	state := "idle"
	if len(s.queue) > 0 || s.sending.Load() {
		state = "sending"
	}
	var success any
	if timestamp := s.lastSuccess.Load(); timestamp > 0 {
		success = time.Unix(0, timestamp).UTC().Format(time.RFC3339)
	}
	var failure any
	if code, ok := s.lastFailure.Load().(string); ok && code != "" {
		failure = code
		if state != "sending" {
			state = "error"
		}
	}
	return map[string]any{"enabled": true, "state": state, "queue_depth": len(s.queue), "last_success_at": success, "last_failure_code": failure}
}

// Close stops delivery after attempting the currently queued batches.
func (s *LokiSink) Close() {
	if s == nil {
		return
	}
	s.queueMu.Lock()
	if s.closed {
		s.queueMu.Unlock()
		return
	}
	s.closed = true
	close(s.stop)
	s.queueMu.Unlock()
	<-s.done
	s.client.CloseIdleConnections()
}

func (s *LokiSink) run() {
	defer close(s.done)
	timer := time.NewTimer(lokiFlushTime)
	defer timer.Stop()
	batch := make([]LokiLogEvent, 0, lokiBatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		s.sending.Store(true)
		_ = s.sendBatch(batch)
		s.sending.Store(false)
		batch = batch[:0]
	}
	for {
		select {
		case <-s.stop:
			for {
				select {
				case event := <-s.queue:
					batch = append(batch, event)
					if len(batch) == lokiBatchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		case event := <-s.queue:
			batch = append(batch, event)
			if len(batch) == lokiBatchSize {
				flush()
			}
		case <-timer.C:
			flush()
			timer.Reset(lokiFlushTime)
		}
	}
}

func (s *LokiSink) sendBatch(events []LokiLogEvent) error {
	byLevel := make(map[string][]lokiValue)
	levels := make([]string, 0)
	for _, event := range events {
		if _, exists := byLevel[event.Level]; !exists {
			levels = append(levels, event.Level)
		}
		byLevel[event.Level] = append(byLevel[event.Level], lokiValue{strconv.FormatInt(event.Time.UTC().UnixNano(), 10), event.Line})
	}
	streams := make([]lokiStream, 0, len(levels))
	for _, level := range levels {
		labels := map[string]string{"service": s.config.Service, "level": level}
		if s.config.Environment != "" {
			labels["environment"] = s.config.Environment
		}
		streams = append(streams, lokiStream{Stream: labels, Values: byLevel[level]})
	}
	payload, err := json.Marshal(map[string]any{"streams": streams})
	if err != nil {
		return errors.New("encode Loki batch")
	}
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		request, requestErr := http.NewRequest(http.MethodPost, s.endpoint.String(), bytes.NewReader(payload))
		if requestErr != nil {
			return errors.New("create Loki request")
		}
		request.Header.Set("Content-Type", "application/json")
		if s.config.Tenant != "" {
			request.Header.Set("X-Scope-OrgID", s.config.Tenant)
		}
		if s.config.BearerToken != "" {
			request.Header.Set("Authorization", "Bearer "+s.config.BearerToken)
		} else if s.config.Username != "" {
			request.SetBasicAuth(s.config.Username, s.config.Password)
		}
		response, requestErr := s.client.Do(request)
		if requestErr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
			_ = response.Body.Close()
			if response.StatusCode >= 200 && response.StatusCode < 300 {
				s.lastSuccess.Store(time.Now().UTC().UnixNano())
				s.lastFailure.Store("")
				return nil
			}
			requestErr = fmt.Errorf("remote sink returned HTTP %d", response.StatusCode)
			if response.StatusCode < 500 && response.StatusCode != http.StatusRequestTimeout && response.StatusCode != http.StatusTooManyRequests && response.StatusCode != http.StatusTooEarly {
				s.lastFailure.Store(fmt.Sprintf("http_%d", response.StatusCode))
				return requestErr
			}
		}
		lastErr = requestErr
		if attempt == 3 {
			break
		}
		timer := time.NewTimer(time.Duration(1<<attempt) * 250 * time.Millisecond)
		select {
		case <-s.stop:
			timer.Stop()
			return errors.New("remote delivery stopped")
		case <-timer.C:
		}
	}
	s.lastFailure.Store("delivery_failed")
	return lastErr
}

func normalizeLokiLevel(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "trace", "debug":
		return "debug"
	case "info", "informational":
		return "info"
	case "warn", "warning":
		return "warn"
	case "error", "err":
		return "error"
	case "critical", "fatal", "panic":
		return "critical"
	default:
		return "info"
	}
}

func lokiLabelValue(value, fallback string) string {
	var safe strings.Builder
	for _, char := range value {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || strings.ContainsRune("_.-", char) {
			safe.WriteRune(char)
		}
		if safe.Len() >= 128 {
			break
		}
	}
	if safe.Len() == 0 {
		return fallback
	}
	return safe.String()
}
