package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	"github.com/webappsgo/caslink/src/mode"
	"github.com/webappsgo/caslink/src/server/handler"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type databaseStartupError struct {
	operation string
	err       error
}

type maintenanceRecoveryState struct {
	Reason string    `json:"reason"`
	Since  time.Time `json:"since"`
}

func maintenanceRecoveryPath(dataDir string) string {
	return filepath.Join(dataDir, "maintenance", "recovery.json")
}

func readMaintenanceRecoveryState(dataDir string) (*maintenanceRecoveryState, error) {
	if dataDir == "" {
		return nil, errors.New("maintenance recovery state requires a data directory")
	}
	data, err := os.ReadFile(maintenanceRecoveryPath(dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var state maintenanceRecoveryState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("decode maintenance recovery state: %w", err)
	}
	if state.Reason != "database_connection" || state.Since.IsZero() {
		return nil, errors.New("maintenance recovery state is invalid")
	}
	return &state, nil
}

func writeMaintenanceRecoveryState(dataDir string, state maintenanceRecoveryState) (retErr error) {
	if dataDir == "" || state.Reason != "database_connection" || state.Since.IsZero() {
		return errors.New("maintenance recovery state is invalid")
	}
	dir := filepath.Dir(maintenanceRecoveryPath(dataDir))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create maintenance recovery directory: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return fmt.Errorf("secure maintenance recovery directory: %w", err)
	}
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode maintenance recovery state: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".recovery-*")
	if err != nil {
		return fmt.Errorf("create maintenance recovery state: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		if err := os.Remove(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary maintenance recovery state: %w", err))
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return errors.Join(fmt.Errorf("secure maintenance recovery state: %w", err), tmp.Close())
	}
	if _, err := tmp.Write(data); err != nil {
		return errors.Join(fmt.Errorf("write maintenance recovery state: %w", err), tmp.Close())
	}
	if err := tmp.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync maintenance recovery state: %w", err), tmp.Close())
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close maintenance recovery state: %w", err)
	}
	if err := os.Rename(tmpPath, maintenanceRecoveryPath(dataDir)); err != nil {
		return fmt.Errorf("publish maintenance recovery state: %w", err)
	}
	dirFile, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open maintenance recovery directory: %w", err)
	}
	syncErr := dirFile.Sync()
	closeErr := dirFile.Close()
	if syncErr != nil || closeErr != nil {
		return errors.Join(wrapOptional("sync maintenance recovery directory", syncErr), wrapOptional("close maintenance recovery directory", closeErr))
	}
	return nil
}

func wrapOptional(operation string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func removeMaintenanceRecoveryState(dataDir string) error {
	err := os.Remove(maintenanceRecoveryPath(dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Server) sendMaintenanceRecoveryEmail(cause string, since time.Time, status string) {
	recoveredAt := time.Now().UTC()
	log.Printf("Issue resolved, exiting maintenance mode")
	duration := recoveredAt.Sub(since)
	if duration < 0 {
		duration = 0
	}
	details := map[string]any{
		"duration_seconds": int64(duration / time.Second),
		"disabled_by":      cause,
	}
	if s.log != nil {
		s.log.Audit(logger.AuditEvent{
			Event:    "server.maintenance_exited",
			Category: "server",
			Severity: "info",
			Actor:    logger.AuditActor{Type: "system"},
			Details:  details,
			Result:   "success",
		})
	} else {
		log.Printf("AUDIT event=server.maintenance_exited duration_seconds=%d disabled_by=%q", details["duration_seconds"], cause)
	}
	retry := false
	if s.emailService != nil {
		var err error
		retry, err = s.emailService.SendMaintenanceRecovered(cause, since, recoveredAt, status)
		if err != nil {
			log.Printf("maintenance recovery email delivery failed: %v", err)
		}
	}
	if retry {
		return
	}
	if err := removeMaintenanceRecoveryState(s.dataDir); err != nil {
		log.Printf("maintenance recovery state could not be cleared: %v", err)
	}
}

func (s *Server) currentHealthStatus() string {
	if s == nil || s.healthAPI == nil {
		return "unhealthy"
	}
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	response := httptest.NewRecorder()
	s.healthAPI.ServeHTTP(response, request)
	var health struct {
		Status string `json:"status"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &health) != nil {
		return "unhealthy"
	}
	switch health.Status {
	case "healthy", "degraded", "unhealthy":
		return health.Status
	default:
		return "unhealthy"
	}
}

func (e *databaseStartupError) Error() string { return e.err.Error() }
func (e *databaseStartupError) Unwrap() error { return e.err }

func databaseStartupFailure(operation string, err error) error {
	return &databaseStartupError{operation: operation, err: fmt.Errorf("%s: %w", operation, err)}
}

type maintenanceRuntime struct {
	mu            sync.RWMutex
	reason        string
	since         time.Time
	attempts      int
	lastAttempt   time.Time
	nextAttempt   time.Time
	exhausted     bool
	retryInterval time.Duration
	maxAttempts   int
	build         func() (*Server, error)
	onExhausted   func(string, int, time.Time)
	notified      bool
}

func newMaintenanceServer(cfg *config.ServerConfig, appMode mode.Mode, dataDir, logDir, pidFile string, appLogger *logger.Logger, version, commitID, buildDate, officialSite, configDir string, build func() (*Server, error)) *Server {
	retryInterval, err := time.ParseDuration(cfg.Server.Maintenance.SelfHealing.RetryInterval)
	if err != nil || retryInterval <= 0 {
		retryInterval = 30 * time.Second
	}
	maxAttempts := cfg.Server.Maintenance.SelfHealing.MaxAttempts
	if maxAttempts < 0 {
		maxAttempts = 0
	}
	now := time.Now().UTC()
	state, stateErr := readMaintenanceRecoveryState(dataDir)
	if stateErr != nil {
		log.Printf("maintenance recovery state could not be read: %v", stateErr)
	}
	if state != nil {
		now = state.Since
	} else if err := writeMaintenanceRecoveryState(dataDir, maintenanceRecoveryState{Reason: "database_connection", Since: now}); err != nil {
		log.Printf("maintenance recovery state could not be saved: %v", err)
	}
	maintenance := &maintenanceRuntime{
		reason:        "database_connection",
		since:         now,
		attempts:      1,
		lastAttempt:   now,
		retryInterval: retryInterval,
		maxAttempts:   maxAttempts,
		build:         build,
	}
	if maxAttempts > 0 && maintenance.attempts >= maxAttempts {
		maintenance.exhausted = true
	} else {
		maintenance.nextAttempt = now.Add(time.Second)
	}
	adminPath := cfg.Server.AdminPath
	if adminPath == "" {
		adminPath = "administration"
	}
	s := &Server{
		router:           chi.NewRouter(),
		restartRequested: make(chan struct{}),
		config:           cfg,
		mode:             appMode,
		adminPath:        adminPath,
		log:              appLogger,
		pidFile:          pidFile,
		configDir:        configDir,
		dataDir:          dataDir,
		logDir:           logDir,
		Version:          version,
		CommitID:         commitID,
		BuildDate:        buildDate,
		OfficialSite:     officialSite,
		emailService:     service.NewEmailService(cfg),
		maintenance:      maintenance,
	}
	if renderer, err := tmpl.New(); err == nil {
		s.renderer = renderer
		s.maintenancePages = handler.NewPagesHandler(cfg, renderer, version, buildDate, officialSite, nil)
	}
	if s.configDir == "" {
		s.configDir = cfg.Paths.Config
	}
	maintenance.onExhausted = s.notifySelfHealingExhausted
	s.router.Use(baseURLPathMiddleware(cfg.Server.BaseURL))
	s.router.HandleFunc("/*", s.maintenanceRequest)
	return s
}

func (m *maintenanceRuntime) healthInfo() handler.MaintenanceInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	info := handler.MaintenanceInfo{
		Reason:  m.reason,
		Message: "Database connection failed",
		Since:   m.since,
		SelfHealing: handler.MaintenanceSelfHealingInfo{
			Enabled:   !m.exhausted,
			Exhausted: m.exhausted,
			Attempts:  m.attempts,
		},
	}
	if !m.lastAttempt.IsZero() {
		last := m.lastAttempt
		info.SelfHealing.LastAttempt = &last
	}
	if !m.nextAttempt.IsZero() && !m.exhausted {
		next := m.nextAttempt
		info.SelfHealing.NextAttempt = &next
	}
	return info
}

func (s *Server) maintenanceRequest(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	apiBase := s.config.Server.APIBasePath()
	healthPaths := map[string]bool{
		"/server/healthz":           true,
		"/healthz":                  s.config.Healthz.RootAlias,
		"/api/healthz":              true,
		apiBase + "/server/healthz": true,
	}
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && healthPaths[path] {
		health := handler.MaintenanceHealthHandler(s.Version, s.CommitID, s.BuildDate, s.mode.String(), s.maintenance.healthInfo, s.maintenancePages)
		if strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, apiBase+"/") {
			health(w, r)
		} else if s.maintenancePages != nil {
			handler.HealthFrontendHandler(s.maintenancePages, health, health).ServeHTTP(w, r)
		} else {
			health(w, r)
		}
		return
	}
	adminRoot := "/server/" + s.adminPath
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && (path == adminRoot || path == adminRoot+"/dashboard") {
		if s.maintenancePages != nil {
			info := s.maintenance.healthInfo()
			missingAdminEmail := info.SelfHealing.Exhausted &&
				strings.TrimSpace(s.config.Server.Contact.Admin.Email) == ""
			s.maintenancePages.MaintenanceDashboardWithInfo(w, r, info, missingAdminEmail)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Maintenance - Caslink</title></head><body><main><h1>Maintenance mode</h1><p>Caslink is running in read-only maintenance mode because its database could not be opened.</p><p>Self-healing is attempting to reconnect in the background. This page contains no database credentials or connection details.</p><h2>Suggested checks</h2><ol><li>Confirm the database service is running and reachable.</li><li>Check the database driver and credentials in the local server configuration.</li><li>Review the service log for the database initialization error.</li></ol><p><a href="/server/healthz">View health status</a></p></main></body></html>`)
		return
	}
	s.writeMaintenanceUnavailable(w, r)
}

func (s *Server) writeMaintenanceUnavailable(w http.ResponseWriter, r *http.Request) {
	info := s.maintenance.healthInfo()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Maintenance-Mode", "true")
	w.Header().Set("X-Maintenance-Reason", info.Reason)
	if info.SelfHealing.NextAttempt != nil {
		delay := time.Until(*info.SelfHealing.NextAttempt)
		seconds := int(delay.Round(time.Second).Seconds())
		if seconds < 1 {
			seconds = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = jsonutil.Write(w, map[string]any{
		"ok":      false,
		"error":   "MAINTENANCE",
		"message": "Server is in maintenance mode due to: Database connection failed",
		"details": map[string]any{
			"reason":       info.Reason,
			"self_healing": info.SelfHealing.Enabled,
			"exhausted":    info.SelfHealing.Exhausted,
			"attempts":     info.SelfHealing.Attempts,
		},
	})
}

func (s *Server) startMaintenance(ctx context.Context, address string, port int, listeners ServerListeners, ready chan<- struct{}) error {
	if listeners.HTTP == nil {
		listener, err := net.Listen("tcp", net.JoinHostPort(strings.Trim(address, "[]"), strconv.Itoa(port)))
		if err != nil {
			return fmt.Errorf("failed to bind maintenance HTTP listener: %w", err)
		}
		listeners.HTTP = listener
	}
	if s.config.Server.HTTPSPort > 0 && listeners.HTTPS == nil {
		listener, err := net.Listen("tcp", net.JoinHostPort(strings.Trim(address, "[]"), strconv.Itoa(s.config.Server.HTTPSPort)))
		if err != nil {
			closeServerListeners(listeners)
			return fmt.Errorf("failed to bind maintenance HTTPS listener: %w", err)
		}
		listeners.HTTPS = listener
	}
	if host, boundPort, err := listenerAddress(listeners.HTTP); err == nil {
		if address == "" {
			address = host
		}
		if port == 0 {
			port = boundPort
		}
	}
	httpMux := newListenerHandoff(listeners.HTTP)
	defer httpMux.Close()
	httpGeneration := httpMux.Next()
	s.server = &http.Server{Addr: net.JoinHostPort(strings.Trim(address, "[]"), strconv.Itoa(port)), Handler: s.router, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second}
	httpServeListener := httpGeneration
	if s.config.Server.HTTPSPort == 0 && (s.config.Server.SSL.Enabled || port == 443) {
		httpServeListener = tls.NewListener(httpGeneration, s.serverTLSConfig())
	}
	maintenanceReady := make(chan struct{})
	httpErrors := serveOnListener(s.server, httpServeListener, maintenanceReady)
	readyCtx, cancelReady := context.WithCancel(ctx)
	defer cancelReady()
	go func() {
		select {
		case <-maintenanceReady:
			if ready != nil {
				close(ready)
			}
			if s.emailService != nil {
				if err := s.emailService.SendMaintenanceEntered(s.maintenance.reason, s.maintenance.since, time.Now().UTC()); err != nil {
					log.Printf("maintenance entry email delivery failed: %v", err)
				}
			}
			s.maintenance.notifyExhausted()
		case <-readyCtx.Done():
		}
	}()
	var httpsMux *listenerHandoff
	var httpsServer *http.Server
	if listeners.HTTPS != nil {
		httpsMux = newListenerHandoff(listeners.HTTPS)
		defer httpsMux.Close()
		httpsServer = &http.Server{Handler: s.router, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second}
		go func() {
			if err := httpsServer.Serve(tls.NewListener(httpsMux.Next(), s.serverTLSConfig())); err != nil && err != http.ErrServerClosed && !errors.Is(err, net.ErrClosed) {
				log.Printf("maintenance HTTPS listener error: %v", err)
			}
		}()
	}
	recoveryCtx, cancelRecovery := context.WithCancel(ctx)
	defer cancelRecovery()
	recovered := make(chan *Server)
	go s.maintenance.recover(recoveryCtx, recovered)
	shutdownFallback := func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.server.Shutdown(shutdownCtx)
		if httpsServer != nil {
			_ = httpsServer.Shutdown(shutdownCtx)
		}
	}
	select {
	case full := <-recovered:
		if err := ctx.Err(); err != nil {
			shutdownFallback()
			return nil
		}
		shutdownFallback()
		fullListeners := ServerListeners{HTTP: httpMux.Next()}
		if httpsMux != nil {
			fullListeners.HTTPS = httpsMux.Next()
		}
		ready := make(chan struct{})
		go func() {
			select {
			case <-ready:
				full.sendMaintenanceRecoveryEmail("self_healing", s.maintenance.since, full.currentHealthStatus())
			case <-ctx.Done():
			}
		}()
		return full.StartWithListeners(ctx, address, port, fullListeners, nil, ready)
	case <-ctx.Done():
		shutdownFallback()
		return nil
	case err := <-httpErrors:
		cancelRecovery()
		shutdownFallback()
		if err == nil {
			return nil
		}
		return fmt.Errorf("maintenance HTTP server failed: %w", err)
	}
}

func (m *maintenanceRuntime) recover(ctx context.Context, recovered chan<- *Server) {
	quickRetry := 0
	for {
		delay := m.retryInterval
		if quickRetry < 3 {
			delay = time.Second << quickRetry
		}
		if !m.schedule(delay) {
			return
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if !m.beginAttempt() {
			return
		}
		candidate, err := m.build()
		if err == nil {
			select {
			case recovered <- candidate:
			case <-ctx.Done():
				_ = candidate.Stop()
			}
			return
		}
		quickRetry++
		m.failedAttempt(err, m.retryDelay(quickRetry))
	}
}

func (m *maintenanceRuntime) retryDelay(quickRetry int) time.Duration {
	if quickRetry < 3 {
		return time.Second << quickRetry
	}
	return m.retryInterval
}

func (m *maintenanceRuntime) schedule(delay time.Duration) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.exhausted || (m.maxAttempts > 0 && m.attempts >= m.maxAttempts) {
		m.exhausted = true
		m.nextAttempt = time.Time{}
		return false
	}
	m.nextAttempt = time.Now().UTC().Add(delay)
	return true
}

func (m *maintenanceRuntime) beginAttempt() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.exhausted || (m.maxAttempts > 0 && m.attempts >= m.maxAttempts) {
		m.exhausted = true
		m.nextAttempt = time.Time{}
		return false
	}
	m.attempts++
	m.lastAttempt = time.Now().UTC()
	m.nextAttempt = time.Time{}
	return true
}

func (m *maintenanceRuntime) failedAttempt(_ error, next time.Duration) {
	m.mu.Lock()
	if m.maxAttempts > 0 && m.attempts >= m.maxAttempts {
		newlyExhausted := !m.exhausted
		m.exhausted = true
		m.nextAttempt = time.Time{}
		m.mu.Unlock()
		if newlyExhausted {
			m.notifyExhausted()
		}
		return
	}
	m.nextAttempt = time.Now().UTC().Add(next)
	m.mu.Unlock()
}

func (m *maintenanceRuntime) notifyExhausted() {
	m.mu.Lock()
	if !m.exhausted || m.notified {
		m.mu.Unlock()
		return
	}
	m.notified = true
	reason, attempts, since, notify := m.reason, m.attempts, m.since, m.onExhausted
	m.mu.Unlock()
	if notify != nil {
		notify(reason, attempts, since)
	}
}

func (s *Server) notifySelfHealingExhausted(reason string, attempts int, since time.Time) {
	if s.log != nil {
		s.log.Audit(logger.AuditEvent{
			Event:    "server.self_healing_exhausted",
			Category: "server",
			Severity: "error",
			Details:  map[string]any{"reason": reason, "attempts": attempts},
			Result:   "failure",
		})
	} else {
		log.Printf("AUDIT event=server.self_healing_exhausted reason=%q attempts=%d", reason, attempts)
	}
	if s.emailService == nil {
		return
	}
	if s.config == nil || strings.TrimSpace(s.config.Server.Contact.Admin.Email) == "" {
		log.Printf("ERROR self-healing exhaustion notice not sent: contact.admin.email is empty")
		return
	}
	if err := s.emailService.SendSelfHealingExhausted(reason, attempts, since); err != nil {
		log.Printf("ERROR self-healing exhaustion notice failed: %v", err)
	}
}

type listenerHandoff struct {
	listener net.Listener
	conns    chan net.Conn
	done     chan struct{}
	once     sync.Once
	mu       sync.RWMutex
	err      error
}

func newListenerHandoff(listener net.Listener) *listenerHandoff {
	h := &listenerHandoff{listener: listener, conns: make(chan net.Conn), done: make(chan struct{})}
	go h.accept()
	return h
}

func (h *listenerHandoff) accept() {
	for {
		conn, err := h.listener.Accept()
		if err != nil {
			h.mu.Lock()
			h.err = err
			h.mu.Unlock()
			h.Close()
			return
		}
		select {
		case h.conns <- conn:
		case <-h.done:
			_ = conn.Close()
			return
		}
	}
}

func (h *listenerHandoff) Next() net.Listener {
	return &listenerGeneration{parent: h, done: make(chan struct{})}
}

func (h *listenerHandoff) Close() {
	h.once.Do(func() {
		close(h.done)
		_ = h.listener.Close()
	})
}

type listenerGeneration struct {
	parent *listenerHandoff
	done   chan struct{}
	once   sync.Once
}

func (l *listenerGeneration) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case <-l.parent.done:
		l.parent.mu.RLock()
		err := l.parent.err
		l.parent.mu.RUnlock()
		if err == nil {
			return nil, net.ErrClosed
		}
		return nil, err
	case conn := <-l.parent.conns:
		return conn, nil
	}
}

func (l *listenerGeneration) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *listenerGeneration) Addr() net.Addr { return l.parent.listener.Addr() }
