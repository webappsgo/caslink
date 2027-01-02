package server

import (
	"bufio"
	"bytes"
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	stdLog "log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/webappsgo/caslink/src/common/httputil"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	appmetrics "github.com/webappsgo/caslink/src/metrics"
	"github.com/webappsgo/caslink/src/server/handler"
	"github.com/webappsgo/caslink/src/server/requestprivacy"
	"github.com/webappsgo/caslink/src/server/routecontract"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	servertracking "github.com/webappsgo/caslink/src/server/tracking"
)

// PrivacySignalMiddleware records and exposes browser privacy opt-outs on
// every route, so downstream handlers can consistently suppress nonessential
// processing and cookies.
func PrivacySignalMiddleware(audit *service.AuditService, log *logger.Logger, configured ...config.WebHeadersConfig) func(http.Handler) http.Handler {
	honorGPC, honorDNT := true, false
	if len(configured) > 0 {
		honorGPC, honorDNT = configured[0].HonorGPC, configured[0].HonorDNT
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			signals := requestprivacy.Signals{
				GPCOptOut: honorGPC && r.Header.Get("Sec-GPC") == "1",
				DNTOptOut: honorDNT && r.Header.Get("DNT") == "1",
			}
			r = r.WithContext(requestprivacy.WithSignals(r.Context(), signals))
			if signals.OptOut() && audit != nil {
				ctx := service.WithAuditSource(r.Context(), "web")
				events := make([][2]string, 0, 2)
				if signals.GPCOptOut {
					events = append(events, [2]string{"compliance.gpc_honored", "signal: sec-gpc"})
				}
				if signals.DNTOptOut {
					events = append(events, [2]string{"compliance.dnt_honored", "signal: dnt"})
				}
				for _, event := range events {
					client := realIP(r)
					if torIdentity, ok := handler.TorClientIdentity(r); ok {
						client = torIdentity
					}
					if err := audit.RecordEvent(ctx, nil, "visitor", event[0], "privacy", event[1], client, r.UserAgent()); err != nil && log != nil {
						log.SecurityEvent("ERROR", "compliance.privacy_signal_audit_failed")
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// IPBlockMiddleware enforces persistent automated and manual IP blocks across
// every HTTP route, while AuthService preserves allowlisted-source bypasses.
func IPBlockMiddleware(auth *service.AuthService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, isTor := handler.TorClientIdentity(r); isTor {
				next.ServeHTTP(w, r)
				return
			}
			blocked, err := auth.IPBlocked(r.Context(), realIP(r))
			if err != nil {
				http.Error(w, i18n.Tr(r, "errors.maintenance_mode"), http.StatusServiceUnavailable)
				return
			}
			if blocked {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_ = jsonutil.Write(w, map[string]string{"error": "request blocked"})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// Context keys are sourced from the handler package so that middleware
// and handlers refer to the same typed key (Go requires identical key
// types — not just identical string values — for context.Value lookups).
const (
	userContextKey                  = handler.UserContextKey
	credentialFingerprintContextKey = handler.CredentialFingerprintContextKey
	adminContextKey                 = handler.AdminContextKey
	orgContextKey                   = handler.ContextKey("org")
	orgRoleContextKey               = handler.ContextKey("org_role")
	customDomainContextKey          = handler.CustomDomainContextKey
)

type rateLimitContextKey struct{}
type activeRequestContextKey struct{}
type allowlistContextKey struct{}

func isAllowlistedRequest(r *http.Request) bool {
	return r.Context().Value(allowlistContextKey{}) == true
}

// CustomDomainMiddleware accepts only the configured primary origin or a
// registered active custom domain and records the accepted host for URL
// generation. Unknown hosts receive 404; inactive domains receive a status
// page unless web serving was disabled, which also receives 404.
func CustomDomainMiddleware(domainService *service.DomainService, cfg *config.ServerConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := config.RequestHostCandidate(r)
			if host == "" {
				http.NotFound(w, r)
				return
			}
			if domainService != nil {
				cd, err := domainService.Resolve(r.Context(), host)
				if err == nil && cd != nil {
					r = r.WithContext(config.WithResolvedHost(r.Context(), host))
					r = r.WithContext(context.WithValue(r.Context(), customDomainContextKey, cd))
					next.ServeHTTP(w, r)
					return
				}
				if errors.Is(err, service.ErrDomainInactive) && cd != nil {
					if !cd.WebEnabled {
						http.NotFound(w, r)
						return
					}
					writeCustomDomainStatus(w, r, cd)
					return
				}
				if err != nil && !errors.Is(err, service.ErrDomainNotFound) {
					http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
					return
				}
			}
			scheme := config.RequestProto(r)
			primaryHost := cfg != nil && strings.EqualFold(config.RequestFQDNConfigured(r, cfg), host)
			ownOrigin := cfg != nil && config.IsOwnOrigin(r, cfg, scheme+"://"+host)
			loopbackSelfCheck := isLoopbackSelfCheckHost(host) && isLoopbackPeer(config.OriginalPeer(r))
			if cfg == nil || !primaryHost && !ownOrigin && !loopbackSelfCheck {
				http.NotFound(w, r)
				return
			}
			if !loopbackSelfCheck {
				r = r.WithContext(config.WithResolvedHost(r.Context(), host))
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isLoopbackPeer(peer string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(peer))
	if err != nil {
		host = strings.Trim(strings.TrimSpace(peer), "[]")
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

func isLoopbackSelfCheckHost(host string) bool {
	hostname := host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		hostname = parsedHost
	}
	if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(hostname), "."), "localhost") {
		return true
	}
	address := net.ParseIP(strings.Trim(hostname, "[]"))
	return address != nil && address.IsLoopback()
}

func writeCustomDomainStatus(w http.ResponseWriter, r *http.Request, domain *service.CustomDomain) {
	statusLabel := i18n.Tr(r, "users.domains.status")
	stateLabel := i18n.Tr(r, "users.domains.state_"+domain.Status)
	verificationLabel := i18n.Tr(r, "users.domains.verification")
	verificationState := i18n.Tr(r, "users.domains.verification_"+domain.VerificationStatus)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = fmt.Fprintf(w, "<!doctype html><html lang=%q><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>%s</title></head><body><main><h1>%s</h1><p>%s</p><p>%s: %s</p><p>%s: %s</p></main></body></html>",
		i18n.LangFromContext(r.Context()), template.HTMLEscapeString(statusLabel), template.HTMLEscapeString(statusLabel), template.HTMLEscapeString(domain.Domain), template.HTMLEscapeString(statusLabel), template.HTMLEscapeString(stateLabel), template.HTMLEscapeString(verificationLabel), template.HTMLEscapeString(verificationState))
}

// writeJSONError writes a canonical error envelope to w:
//
//	{"ok":false,"error":"CODE","message":"..."}
//
// It mirrors handler.respondError but is accessible within package server
// (handler.respondError is unexported).
func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSONErrorCode(w, status, jsonErrCode(status), message)
}

func writeJSONErrorCode(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = jsonutil.Write(w, map[string]any{"ok": false, "error": code, "message": message})
}

// jsonErrCode maps an HTTP status to the canonical error-code string used in
// the API envelope (mirrors handler.errCodeFromStatus).
func jsonErrCode(status int) string {
	switch status {
	case 400:
		return "BAD_REQUEST"
	case 401:
		return "UNAUTHORIZED"
	case 403:
		return "FORBIDDEN"
	case 404:
		return "NOT_FOUND"
	case 409:
		return "CONFLICT"
	case 422:
		return "VALIDATION_FAILED"
	case 429:
		return "RATE_LIMITED"
	case 503:
		return "MAINTENANCE"
	default:
		if status >= 500 {
			return "SERVER_ERROR"
		}
		return "ERROR"
	}
}

// jsonEscape replaces the handful of characters that would break a bare JSON
// string literal. For middleware error messages (controlled strings) this is
// sufficient; use encoding/json for arbitrary data.
func jsonEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	return s
}

// ---- Security headers middleware ----------------------------------------

// defaultCSP is the spec-canonical Content-Security-Policy (AI.md PART 11/16).
// script-src is 'self' with no 'unsafe-inline': app and API-doc JavaScript uses
// external files, with no inline scripts or event handlers. style-src keeps
// 'unsafe-inline' because templates still use style attributes.
// frame-ancestors / base-uri / form-action are defence-in-depth directives
// that don't vary per request.
const defaultCSP = "default-src 'self'; " +
	"script-src 'self'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: blob: https:; " +
	"font-src 'self' https:; " +
	"connect-src 'self'; " +
	"media-src 'self' blob:; " +
	"worker-src 'self' blob:; " +
	"manifest-src 'self'; " +
	"frame-src 'self'; " +
	"frame-ancestors 'self'; " +
	"base-uri 'self'; " +
	"form-action 'self'; " +
	"object-src 'none'"

// cspReportPath is the CSP report-uri path suffix, appended to the config-driven
// API base path (PART 14) so the report endpoint always matches its mount.
const cspReportPath = "/server/reports/csp"

// defaultPermissionsPolicy is the spec-canonical Permissions-Policy header
// (AI.md PART 11 "Permissions-Policy Configuration").
const defaultPermissionsPolicy = "" +
	"autoplay=(self), " +
	"encrypted-media=(self), " +
	"fullscreen=(self), " +
	"payment=(self), " +
	"picture-in-picture=(self), " +
	"publickey-credentials-get=(self), " +
	"storage-access=(self), " +
	"accelerometer=(), " +
	"camera=(), " +
	"display-capture=(), " +
	"geolocation=(), " +
	"gyroscope=(), " +
	"hid=(), " +
	"idle-detection=(), " +
	"magnetometer=(), " +
	"microphone=(), " +
	"midi=(), " +
	"screen-wake-lock=(), " +
	"serial=(), " +
	"usb=(), " +
	"xr-spatial-tracking=()"

// SecurityHeadersMiddleware adds standard security headers to every response
// per AI.md PART 11 "Security Headers". When tlsEnabled is true an HSTS
// header and the CSP upgrade-insecure-requests directive are also emitted.
// In dev mode CSP is sent as Content-Security-Policy-Report-Only so that
// violations are logged without blocking the app.
func SecurityHeadersMiddleware(tlsEnabled, devMode bool, apiBasePath string, trackingConfigs ...config.TrackingConfig) func(http.Handler) http.Handler {
	defaultConfig := config.DefaultConfig()
	tracking := config.TrackingConfig{}
	if len(trackingConfigs) > 0 {
		tracking = trackingConfigs[0]
	}
	return SecurityHeadersMiddlewareForConfig(tlsEnabled, devMode, apiBasePath, tracking, defaultConfig.Web, defaultConfig, nil)
}

func SecurityHeadersMiddlewareForConfig(tlsEnabled, devMode bool, apiBasePath string, tracking config.TrackingConfig, web config.WebConfig, serverConfig *config.ServerConfig, headerPolicies ...*atomic.Pointer[config.WebHeadersConfig]) func(http.Handler) http.Handler {
	if serverConfig == nil {
		serverConfig = config.DefaultConfig()
	}
	csp := defaultCSP
	if web.CSP.ReportsEnabled {
		csp += "; report-uri " + apiBasePath + cspReportPath
	}
	if tracking != (config.TrackingConfig{}) {
		script, connect, image := servertracking.Sources(tracking)
		csp = extendCSP(csp, map[string][]string{"script-src": script, "connect-src": connect, "img-src": image})
	}
	clearnetCSP := csp
	if tlsEnabled {
		clearnetCSP += "; upgrade-insecure-requests"
	}
	cspHeader := "Content-Security-Policy"
	if devMode || web.CSP.Mode == "report-only" {
		cspHeader = "Content-Security-Policy-Report-Only"
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			headers := web.Headers
			if len(headerPolicies) > 0 && headerPolicies[0] != nil {
				if current := headerPolicies[0].Load(); current != nil {
					headers = *current
				}
			}
			overlay := config.RequestOverlayHost(r) != ""
			responseCSP := clearnetCSP
			if overlay {
				responseCSP = csp
			}
			h := w.Header()
			h.Set("X-Content-Type-Options", "nosniff")
			// SAMEORIGIN per AI.md PART 11 → "Security Headers"
			h.Set("X-Frame-Options", "SAMEORIGIN")
			h.Set("X-XSS-Protection", "1; mode=block")
			h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
			if headers.CrossDomainPolicies != "" {
				h.Set("X-Permitted-Cross-Domain-Policies", headers.CrossDomainPolicies)
			} else {
				h.Del("X-Permitted-Cross-Domain-Policies")
			}
			if headers.OriginAgentCluster {
				h.Set("Origin-Agent-Cluster", "?1")
			} else {
				h.Del("Origin-Agent-Cluster")
			}
			// Cross-origin isolation headers — PART 11 defaults
			h.Set("Cross-Origin-Opener-Policy", headers.COOP)
			h.Set("Cross-Origin-Embedder-Policy", headers.COEP)
			h.Set("Cross-Origin-Resource-Policy", headers.CORP)
			if headers.DNSPrefetchControl == "" {
				h.Del("X-DNS-Prefetch-Control")
			} else {
				h.Set("X-DNS-Prefetch-Control", headers.DNSPrefetchControl)
			}
			if web.CSP.Enabled {
				h.Set(cspHeader, responseCSP)
			} else {
				h.Del("Content-Security-Policy")
				h.Del("Content-Security-Policy-Report-Only")
			}
			h.Set("Permissions-Policy", defaultPermissionsPolicy)
			defaultURL, nelURL := reportingEndpointURLs(r, apiBasePath, serverConfig)
			if defaultURL != "" && nelURL != "" {
				h.Set("Reporting-Endpoints", `default="`+defaultURL+`", nel="`+nelURL+`"`)
				defaultReport, _ := json.Marshal(reportToGroup{Group: "default", MaxAge: 10886400, Endpoints: []reportToEndpoint{{URL: defaultURL}}})
				nelReport, _ := json.Marshal(reportToGroup{Group: "nel", MaxAge: 10886400, Endpoints: []reportToEndpoint{{URL: nelURL}}})
				h.Set("Report-To", string(defaultReport)+", "+string(nelReport))
				h.Set("NEL", `{"report_to":"nel","max_age":2592000,"include_subdomains":true,"failure_fraction":1.0}`)
			} else {
				h.Del("Reporting-Endpoints")
				h.Del("Report-To")
				h.Del("NEL")
			}
			if tlsEnabled && !overlay && web.HSTS.Enabled && web.HSTS.MaxAgeSeconds > 0 {
				value := "max-age=" + strconv.Itoa(web.HSTS.MaxAgeSeconds)
				if web.HSTS.IncludeSubdomains {
					value += "; includeSubDomains"
				}
				if web.HSTS.Preload && web.HSTS.MaxAgeSeconds >= 31536000 && web.HSTS.IncludeSubdomains {
					value += "; preload"
				}
				h.Set("Strict-Transport-Security", value)
			} else {
				h.Del("Strict-Transport-Security")
			}
			reqID := uuid.NewString()
			r.Header.Set("X-Request-Id", reqID)
			h.Set("X-Request-Id", reqID)
			next.ServeHTTP(w, r)
		})
	}
}

type reportToEndpoint struct {
	URL string `json:"url"`
}

type reportToGroup struct {
	Group     string             `json:"group"`
	MaxAge    int                `json:"max_age"`
	Endpoints []reportToEndpoint `json:"endpoints"`
}

func reportingEndpointURLs(r *http.Request, apiBasePath string, cfg *config.ServerConfig) (string, string) {
	if cfg == nil {
		return "", ""
	}
	fqdn := config.RequestFQDNConfigured(r, cfg)
	if fqdn == "" {
		fqdn = config.StartupFQDN(cfg.Server.Domains, cfg.Server.Mode)
	}
	if fqdn == "" {
		return "", ""
	}
	if net.ParseIP(fqdn) != nil && strings.Contains(fqdn, ":") {
		fqdn = "[" + fqdn + "]"
	}
	basePath := strings.TrimRight(config.NormalizeBaseURL(cfg.Server.BaseURL), "/")
	if basePath == "/" {
		basePath = ""
	}
	path := basePath + strings.TrimRight(apiBasePath, "/") + "/server/reports/"
	base := "https://" + fqdn + path
	return base + "default", base + "nel"
}

func extendCSP(csp string, sources map[string][]string) string {
	directives := strings.Split(csp, ";")
	for i, directive := range directives {
		parts := strings.Fields(directive)
		if len(parts) < 1 {
			continue
		}
		for _, source := range sources[parts[0]] {
			if source == "" || strings.Contains(" "+strings.Join(parts, " ")+" ", " "+source+" ") {
				continue
			}
			parts = append(parts, source)
		}
		directives[i] = strings.Join(parts, " ")
	}
	return strings.Join(directives, ";")
}

// ---- Rate limiting middleware -------------------------------------------

// rateBucket tracks request counts within a sliding window.
type rateBucket struct {
	mu            sync.Mutex
	lruElement    *list.Element
	lastRequest   time.Time
	lastAccess    time.Time
	windowStart   time.Time
	currentCount  int
	previousCount int
}

// allow returns true if the request is within the allowed rate.
func (b *rateBucket) allow(limit int, window time.Duration) bool {
	allowed, _ := b.allowWithRetryAfter(limit, window)
	return allowed
}

func (b *rateBucket) allowWithRetryAfter(limit int, window time.Duration) (bool, time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	b.advance(now, window)

	elapsed := now.Sub(b.windowStart)
	weighted := b.weightedCount(elapsed, window)
	if weighted >= float64(limit) {
		return false, window - elapsed
	}
	b.lastRequest = now
	b.currentCount++
	return true, 0
}

// RateLimiter holds per-IP buckets for different endpoint groups.
type RateLimiter struct {
	mu                  sync.Mutex
	buckets             map[string]*rateBucket
	lru                 *list.List
	maxBuckets          int
	maxActiveRequests   int
	activeRequests      int
	metrics             *appmetrics.Metrics // optional; nil disables ratelimit metric recording
	policy              config.RateLimitConfig
	tokens              *service.TokenService
	operatorHash        []byte
	setupTokenValidator func(string) bool
	sessionIdentity     func(context.Context, *http.Request) (string, bool)
	store               *store.Store
	cacheWarned         bool
	cancel              context.CancelFunc
	done                chan struct{}
}

// NewRateLimiter creates an always-on rate limiter with the documented defaults.
func NewRateLimiter() *RateLimiter {
	policy := config.DefaultConfig().RateLimit
	return &RateLimiter{
		buckets: make(map[string]*rateBucket), lru: list.New(), maxBuckets: 100_000,
		maxActiveRequests: policy.MaxActiveRequests, policy: policy,
	}
}

// StartPersistence reloads the last durable snapshot and flushes hot counters
// every 30 seconds and once more when the server shuts down.
func (rl *RateLimiter) StartPersistence(parent context.Context, st *store.Store) error {
	if st == nil {
		return nil
	}
	counters, err := st.LoadRateLimitCounters(parent)
	if err != nil {
		return fmt.Errorf("load persisted rate-limit counters: %w", err)
	}
	rl.mu.Lock()
	rl.store = st
	rl.ensureLRULocked()
	retention := 2 * time.Duration(config.MaxRateLimitWindow) * time.Second
	now := time.Now().UTC()
	sort.SliceStable(counters, func(i, j int) bool {
		return counters[i].UpdatedAt.Before(counters[j].UpdatedAt)
	})
	for _, counter := range counters {
		if counter.Key == "" || counter.WindowStart.IsZero() {
			continue
		}
		if !counter.WindowStart.Add(retention).After(now) {
			continue
		}
		if existing, ok := rl.buckets[counter.Key]; ok && existing.lruElement != nil {
			rl.lru.Remove(existing.lruElement)
		}
		if len(rl.buckets) >= rl.bucketLimit() {
			rl.evictOldestBucketLocked()
		}
		bucket := &rateBucket{
			windowStart: counter.WindowStart, currentCount: counter.Count, previousCount: counter.Previous,
			lastRequest: counter.UpdatedAt, lastAccess: counter.UpdatedAt,
		}
		bucket.lruElement = rl.lru.PushFront(counter.Key)
		rl.buckets[counter.Key] = bucket
	}
	ctx, cancel := context.WithCancel(parent)
	rl.cancel = cancel
	rl.done = make(chan struct{})
	rl.mu.Unlock()
	rl.gc()
	rl.probeCache(context.Background())
	go rl.flushLoop(ctx)
	return nil
}

func (rl *RateLimiter) flushLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	defer close(rl.done)
	for {
		select {
		case <-ticker.C:
			rl.gc()
			rl.probeCache(ctx)
			if err := rl.flush(context.Background()); err != nil {
				stdLog.Printf("WARN rate-limit counter flush failed")
			}
		case <-ctx.Done():
			flushCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := rl.flush(flushCtx); err != nil {
				stdLog.Printf("WARN rate-limit counter shutdown flush failed")
			}
			cancel()
			return
		}
	}
}

func (rl *RateLimiter) probeCache(parent context.Context) {
	rl.mu.Lock()
	st := rl.store
	rl.mu.Unlock()
	if st == nil || st.Cache == nil || (st.CacheType() != "redis" && st.CacheType() != "valkey") {
		return
	}
	ctx, cancel := context.WithTimeout(parent, time.Second)
	err := st.Cache.Ping(ctx).Err()
	cancel()
	if err == nil {
		st.SetCacheFallback(false)
		return
	}
	rl.markCacheFallback(st)
}

func (rl *RateLimiter) markCacheFallback(st *store.Store) {
	st.SetCacheFallback(true)
	rl.mu.Lock()
	warn := !rl.cacheWarned
	rl.cacheWarned = true
	rl.mu.Unlock()
	if warn {
		stdLog.Printf("WARN configured cache unavailable; using local rate-limit counters")
	}
}

func (rl *RateLimiter) flush(ctx context.Context) error {
	rl.mu.Lock()
	st := rl.store
	keys := make([]string, 0, len(rl.buckets))
	for key := range rl.buckets {
		keys = append(keys, key)
	}
	buckets := make([]*rateBucket, 0, len(keys))
	for _, key := range keys {
		buckets = append(buckets, rl.buckets[key])
	}
	rl.mu.Unlock()
	if st == nil {
		return nil
	}
	counters := make([]store.RateLimitCounter, 0, len(keys))
	for i, bucket := range buckets {
		bucket.mu.Lock()
		if bucket.currentCount == 0 && bucket.previousCount == 0 {
			bucket.mu.Unlock()
			continue
		}
		counters = append(counters, store.RateLimitCounter{
			Key: keys[i], Count: bucket.currentCount, Previous: bucket.previousCount,
			WindowStart: bucket.windowStart, UpdatedAt: bucket.lastRequest,
		})
		bucket.mu.Unlock()
	}
	return st.SaveRateLimitCounters(ctx, counters)
}

// Stop cancels the periodic flush and waits for the final durable snapshot.
func (rl *RateLimiter) Stop(ctx context.Context) error {
	rl.mu.Lock()
	cancel, done := rl.cancel, rl.done
	rl.mu.Unlock()
	if cancel == nil || done == nil {
		return nil
	}
	cancel()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (rl *RateLimiter) SetPolicy(policy config.RateLimitConfig) {
	rl.mu.Lock()
	if policy.MaxActiveRequests <= 0 || policy.MaxActiveRequests > config.MaxActiveRequests {
		policy.MaxActiveRequests = config.DefaultConfig().RateLimit.MaxActiveRequests
	}
	rl.policy = policy
	rl.maxActiveRequests = policy.MaxActiveRequests
	rl.mu.Unlock()
}

// SetMaxActiveRequests updates the no-queue cap for executing HTTP handlers.
func (rl *RateLimiter) SetMaxActiveRequests(limit int) {
	rl.mu.Lock()
	if limit <= 0 || limit > config.MaxActiveRequests {
		limit = config.DefaultConfig().RateLimit.MaxActiveRequests
	}
	rl.maxActiveRequests = limit
	rl.policy.MaxActiveRequests = limit
	rl.mu.Unlock()
}

func (rl *RateLimiter) tryAcquireActiveRequest() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.maxActiveRequests <= 0 {
		rl.maxActiveRequests = config.DefaultConfig().RateLimit.MaxActiveRequests
	}
	if rl.activeRequests >= rl.maxActiveRequests {
		return false
	}
	rl.activeRequests++
	return true
}

func (rl *RateLimiter) releaseActiveRequest() {
	rl.mu.Lock()
	if rl.activeRequests > 0 {
		rl.activeRequests--
	}
	rl.mu.Unlock()
}

func (rl *RateLimiter) SetTokenService(tokens *service.TokenService, operatorHash []byte) {
	rl.mu.Lock()
	rl.tokens = tokens
	rl.operatorHash = append([]byte(nil), operatorHash...)
	rl.mu.Unlock()
}

// SetSessionIdentityResolver attaches the read-only browser-session account
// lookup used to share rate-limit buckets across one account's sessions.
func (rl *RateLimiter) SetSessionIdentityResolver(resolve func(context.Context, *http.Request) (string, bool)) {
	rl.mu.Lock()
	rl.sessionIdentity = resolve
	rl.mu.Unlock()
}

func sessionRateLimitIdentityResolver(authService *service.AuthService) func(context.Context, *http.Request) (string, bool) {
	return func(ctx context.Context, r *http.Request) (string, bool) {
		if authService == nil || r == nil {
			return "", false
		}
		for _, accountType := range []string{"admin", "user"} {
			cookie, err := r.Cookie(authService.SessionCookieName(accountType))
			if err != nil || cookie.Value == "" {
				continue
			}
			if identity, ok := authService.RateLimitSessionIdentity(ctx, accountType, cookie.Value); ok {
				return identity, true
			}
		}
		return "", false
	}
}

// SetOperatorHash refreshes the operator credential used by rate-limit token
// classification without replacing the token service.
func (rl *RateLimiter) SetOperatorHash(operatorHash []byte) {
	rl.mu.Lock()
	rl.operatorHash = append([]byte(nil), operatorHash...)
	rl.mu.Unlock()
}

// SetSetupTokenValidator lets the setup API use its one-time bearer credential
// without counting valid setup requests as failed admin-token attempts.
func (rl *RateLimiter) SetSetupTokenValidator(validate func(string) bool) {
	rl.mu.Lock()
	rl.setupTokenValidator = validate
	rl.mu.Unlock()
}

// SetMetrics attaches a Metrics instance so ratelimit_requests_total and
// ratelimit_blocked_total are recorded. Optional — safe to leave nil.
// The "limit" label is always a rule name (e.g. "login"), never a raw IP,
// per AI.md PART 21's cardinality warning.
func (rl *RateLimiter) SetMetrics(m *appmetrics.Metrics) {
	rl.mu.Lock()
	rl.metrics = m
	rl.mu.Unlock()
}

// gc removes empty buckets and counters older than the shared maximum window.
func (rl *RateLimiter) gc() {
	now := time.Now().UTC()
	retention := 2 * time.Duration(config.MaxRateLimitWindow) * time.Second
	rl.mu.Lock()
	defer rl.mu.Unlock()
	for key, b := range rl.buckets {
		b.mu.Lock()
		empty := b.currentCount == 0 && b.previousCount == 0
		expired := !b.windowStart.IsZero() && !b.windowStart.Add(retention).After(now)
		b.mu.Unlock()
		if empty || expired {
			delete(rl.buckets, key)
			if b.lruElement != nil {
				rl.lru.Remove(b.lruElement)
				b.lruElement = nil
			}
		}
	}
}

func (rl *RateLimiter) bucket(key string) *rateBucket {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.ensureLRULocked()
	b, ok := rl.buckets[key]
	now := time.Now().UTC()
	if ok {
		b.mu.Lock()
		b.lastAccess = now
		b.mu.Unlock()
		if b.lruElement != nil {
			rl.lru.MoveToFront(b.lruElement)
		}
		return b
	}
	if len(rl.buckets) >= rl.bucketLimit() {
		rl.evictOldestBucketLocked()
	}
	b = &rateBucket{lastAccess: now}
	b.lruElement = rl.lru.PushFront(key)
	rl.buckets[key] = b
	return b
}

func (rl *RateLimiter) ensureLRULocked() {
	if rl.lru != nil {
		return
	}
	rl.lru = list.New()
	keys := make([]string, 0, len(rl.buckets))
	for key := range rl.buckets {
		keys = append(keys, key)
	}
	sort.SliceStable(keys, func(i, j int) bool {
		return rl.buckets[keys[i]].lastAccess.Before(rl.buckets[keys[j]].lastAccess)
	})
	for _, key := range keys {
		bucket := rl.buckets[key]
		bucket.lruElement = rl.lru.PushFront(key)
	}
}

func (rl *RateLimiter) bucketLimit() int {
	if rl.maxBuckets > 0 {
		return rl.maxBuckets
	}
	return 100_000
}

func (rl *RateLimiter) evictOldestBucketLocked() {
	if rl.lru == nil || rl.lru.Back() == nil {
		return
	}
	oldest := rl.lru.Back()
	key, ok := oldest.Value.(string)
	if ok {
		delete(rl.buckets, key)
	}
	rl.lru.Remove(oldest)
}

// Allow returns true if the given IP is within the rate limit.
// limit = max requests, window = time window.
func (rl *RateLimiter) Allow(ip string, limit int, window time.Duration) bool {
	allowed, _ := rl.AllowWithRetryAfter(ip, limit, window)
	return allowed
}

// AllowWithRetryAfter returns the remaining sliding-window delay when denied.
func (rl *RateLimiter) AllowWithRetryAfter(key string, limit int, window time.Duration) (bool, time.Duration) {
	return rl.bucket(key).allowWithRetryAfter(limit, window)
}

const redisRateLimitScript = `
local time = redis.call('TIME')
local now = tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
local window = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local start = math.floor(now / window) * window
local old_start = tonumber(redis.call('HGET', KEYS[1], 'start') or '0')
local current = tonumber(redis.call('HGET', KEYS[1], 'current') or '0')
local previous = tonumber(redis.call('HGET', KEYS[1], 'previous') or '0')
if old_start ~= start then
  if old_start == 0 or start - old_start >= window * 2 then previous = 0 else previous = current end
  current = 0
  old_start = start
end
local elapsed = now - start
local estimate = previous * (1 - elapsed / window) + current
if estimate >= limit then return {0, window - elapsed} end
redis.call('HSET', KEYS[1], 'start', old_start, 'previous', previous, 'current', current)
current = redis.call('HINCRBY', KEYS[1], 'current', 1)
redis.call('PEXPIRE', KEYS[1], window * 2)
return {1, 0}
`

func (rl *RateLimiter) allowWithBackend(ctx context.Context, key string, limit int, window time.Duration) (bool, time.Duration) {
	rl.mu.Lock()
	st := rl.store
	rl.mu.Unlock()
	if st == nil || st.Cache == nil || (st.CacheType() != "redis" && st.CacheType() != "valkey") {
		return rl.AllowWithRetryAfter(key, limit, window)
	}
	digest := sha256.Sum256([]byte(key))
	redisKey := "caslink:ratelimit:" + hex.EncodeToString(digest[:])
	result, err := st.Cache.Eval(ctx, redisRateLimitScript, []string{redisKey}, window.Milliseconds(), limit).Result()
	if err != nil {
		rl.markCacheFallback(st)
		return rl.AllowWithRetryAfter(key, limit, window)
	}
	st.SetCacheFallback(false)
	values, ok := result.([]interface{})
	if !ok || len(values) != 2 {
		rl.markCacheFallback(st)
		return rl.AllowWithRetryAfter(key, limit, window)
	}
	allowed := values[0] == int64(1)
	remaining, ok := values[1].(int64)
	if !ok {
		remaining = window.Milliseconds()
	}
	if !allowed {
		return false, time.Duration(remaining) * time.Millisecond
	}
	return true, 0
}

// RateLimitMiddleware applies the active-request cap and endpoint-class,
// authentication, strict-action, upload, and per-client burst budgets.
func RateLimitMiddleware(rl *RateLimiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Context().Value(activeRequestContextKey{}) == true {
				next.ServeHTTP(w, r)
				return
			}
			if rl != nil && !rl.tryAcquireActiveRequest() {
				w.Header().Set("Retry-After", "1")
				http.Error(w, i18n.Tr(r, "errors.rate_limited"), http.StatusServiceUnavailable)
				return
			}
			if rl != nil {
				defer rl.releaseActiveRequest()
			}
			r = r.WithContext(context.WithValue(r.Context(), activeRequestContextKey{}, true))
			if isAllowlistedRequest(r) {
				next.ServeHTTP(w, r)
				return
			}
			if r.Context().Value(rateLimitContextKey{}) == true {
				next.ServeHTTP(w, r)
				return
			}
			policy, tokens, operatorHash, setupTokenValidator := rl.getPolicyAndAuth()
			ip := config.NormalizeClientIP(realIP(r))
			identity, ownerIdentity, validToken, tokenPrefix := rl.rateIdentity(r, ip, tokens, operatorHash, setupTokenValidator)
			authenticatedSession := false
			if !validToken && strings.TrimSpace(r.Header.Get("Authorization")) == "" {
				rl.mu.Lock()
				resolveSessionIdentity := rl.sessionIdentity
				rl.mu.Unlock()
				if resolveSessionIdentity != nil {
					if sessionIdentity, ok := resolveSessionIdentity(r.Context(), r); ok {
						identity, ownerIdentity, authenticatedSession = sessionIdentity, sessionIdentity, true
					}
				}
			}
			if rl.authFailureLocked(ip, policy.AuthFailures) {
				rl.recordRateMetric("auth_failures", false)
				rejectRateLimit(w, time.Second, "auth_failures")
				return
			}
			if tokenPrefix != "" {
				if limited, retry := rl.countFailedAuthentication(ip, tokenPrefix, policy.AuthFailures); limited {
					rl.recordRateMetric("auth_failures", false)
					rejectRateLimit(w, retry, "auth_failures")
					return
				}
			}
			className, class := rateLimitClass(r, policy)
			checks := []struct {
				name   string
				key    string
				limit  int
				window time.Duration
			}{
				{"global_burst", "global_burst:" + identity, policy.GlobalBurst, time.Minute},
				{className, className + ":" + identity, class.Requests, time.Duration(class.Window) * time.Second},
			}
			if authName, authClass, ok := authRateLimitClass(r); ok {
				for _, key := range authRateLimitKeys(r, authName, ip) {
					checks = append(checks, struct {
						name, key string
						limit     int
						window    time.Duration
					}{authName, key, authClass.Requests, time.Duration(authClass.Window) * time.Second})
				}
			}
			if className == "file_upload" {
				checks[1].key = "file_upload:" + identity + ":ip:" + ip
			}
			if strictRateLimitAction(r.Method, r.URL.Path) {
				strictID := identity
				if validToken || authenticatedSession {
					strictID = ownerIdentity
				}
				checks = append(checks, struct {
					name, key string
					limit     int
					window    time.Duration
				}{"strict", "strict:" + strictID, policy.Strict.Requests, time.Duration(policy.Strict.Window) * time.Second})
			}
			var denied time.Duration
			var deniedRule string
			for _, check := range checks {
				allowed, retry := rl.allowWithBackend(r.Context(), check.key, check.limit, check.window)
				if !allowed && denied == 0 {
					denied, deniedRule = retry, check.name
				}
			}
			if denied > 0 {
				rl.recordRateMetric(deniedRule, false)
				rejectRateLimit(w, denied, deniedRule)
				return
			}
			rl.recordRateMetric(className, true)
			r = r.WithContext(context.WithValue(r.Context(), rateLimitContextKey{}, true))
			next.ServeHTTP(w, r)
		})
	}
}

func (rl *RateLimiter) recordRateMetric(rule string, allowed bool) {
	rl.mu.Lock()
	metrics := rl.metrics
	rl.mu.Unlock()
	if metrics == nil {
		return
	}
	status := "blocked"
	if allowed {
		status = "allowed"
	}
	metrics.RatelimitRequestsTotal.WithLabelValues(rule, status).Inc()
	if !allowed {
		metrics.RatelimitBlockedTotal.WithLabelValues(rule).Inc()
	}
}

func (rl *RateLimiter) getPolicyAndAuth() (config.RateLimitConfig, *service.TokenService, []byte, func(string) bool) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.policy.GlobalBurst <= 0 {
		rl.policy = config.DefaultConfig().RateLimit
	}
	return rl.policy, rl.tokens, append([]byte(nil), rl.operatorHash...), rl.setupTokenValidator
}

func (rl *RateLimiter) rateIdentity(r *http.Request, ip string, tokens *service.TokenService, operatorHash []byte, validateSetupToken func(string) bool) (string, string, bool, string) {
	identity := "ip:" + ip
	ownerIdentity := identity
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return identity, ownerIdentity, false, ""
	}
	if !strings.HasPrefix(auth, "Bearer ") {
		return identity, ownerIdentity, false, "invalid"
	}
	plaintext := strings.TrimPrefix(auth, "Bearer ")
	if len(operatorHash) == sha256.Size {
		supplied := sha256.Sum256([]byte(plaintext))
		if subtle.ConstantTimeCompare(supplied[:], operatorHash) == 1 {
			return "token:operator", "owner:operator", true, ""
		}
	}
	if validateSetupToken != nil && (strings.HasSuffix(r.URL.Path, "/setup") || strings.Contains(r.URL.Path, "/setup/")) && validateSetupToken(plaintext) {
		return "token:setup", "owner:setup", true, ""
	}
	if tokens == nil {
		return identity, ownerIdentity, false, "invalid"
	}
	var record *service.TokenRecord
	var err error
	if r.Method == http.MethodHead || routecontract.IsHeadRequest(r.Context()) {
		record, err = tokens.ValidateTokenReadOnly(r.Context(), plaintext)
	} else {
		record, err = tokens.ValidateToken(r.Context(), plaintext)
	}
	if err != nil {
		prefix := "invalid"
		var validationErr *service.TokenValidationError
		if errors.As(err, &validationErr) && validationErr.TokenPrefix != "" {
			prefix = validationErr.TokenPrefix
		}
		return identity, ownerIdentity, false, prefix
	}
	return fmt.Sprintf("token:%s:%d", record.OwnerType, record.ID), fmt.Sprintf("owner:%s:%d", record.OwnerType, record.OwnerID), true, ""
}

func (rl *RateLimiter) authFailureLocked(ip string, policy config.RateLimitAuthFailureConfig) bool {
	key := "auth_ip:" + ip
	bucket := rl.bucket(key)
	bucket.mu.Lock()
	defer bucket.mu.Unlock()
	count := bucket.count(time.Now(), time.Duration(policy.Window)*time.Second)
	return count >= policy.Requests
}

func (rl *RateLimiter) countFailedAuthentication(ip, prefix string, policy config.RateLimitAuthFailureConfig) (bool, time.Duration) {
	window := time.Duration(policy.Window) * time.Second
	allowed, retry := rl.AllowWithRetryAfter("auth_ip:"+ip, policy.Requests, window)
	if !allowed {
		return true, retry
	}
	if prefix != "invalid" {
		digest := sha256.Sum256([]byte(prefix))
		allowed, retry = rl.AllowWithRetryAfter("auth_prefix:"+hex.EncodeToString(digest[:]), policy.PrefixRequests, window)
		if !allowed {
			return true, retry
		}
	}
	allowed, retry = rl.AllowWithRetryAfter("auth_global", policy.GlobalRequests, window)
	return !allowed, retry
}

func (b *rateBucket) count(now time.Time, window time.Duration) int {
	b.advance(now, window)
	return int(b.weightedCount(now.Sub(b.windowStart), window))
}

func (b *rateBucket) advance(now time.Time, window time.Duration) {
	windowStart := now.Truncate(window)
	if b.windowStart.IsZero() {
		b.windowStart = windowStart
	} else if !windowStart.Equal(b.windowStart) {
		if windowStart.Sub(b.windowStart) >= 2*window {
			b.previousCount = 0
		} else {
			b.previousCount = b.currentCount
		}
		b.currentCount = 0
		b.windowStart = windowStart
	}
}

func (b *rateBucket) weightedCount(elapsed, window time.Duration) float64 {
	if window <= 0 {
		return float64(b.currentCount)
	}
	weight := 1 - float64(elapsed)/float64(window)
	if weight < 0 {
		weight = 0
	}
	return float64(b.previousCount)*weight + float64(b.currentCount)
}

func rateLimitClass(r *http.Request, policy config.RateLimitConfig) (string, config.RateLimitClass) {
	path := r.URL.Path
	if path == "/healthz" || strings.HasSuffix(path, "/server/healthz") {
		return "health", policy.Health
	}
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/") || strings.Contains(path, "/upload") || strings.Contains(path, "/import") {
		return "file_upload", policy.FileUpload
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return "read", policy.Read
	}
	return "write", policy.Write
}

func authRateLimitKeys(r *http.Request, class, ip string) []string {
	if class != "auth_login" {
		return []string{class + ":ip:" + ip}
	}
	keys := []string{class + ":ip:" + ip}
	identifier := authRequestIdentifier(r)
	if identifier != "" {
		digest := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(identifier))))
		keys = append(keys, class+":identifier:"+hex.EncodeToString(digest[:]))
	}
	return keys
}

func authRequestIdentifier(r *http.Request) string {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength < 0 || r.ContentLength > 8192 {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8192))
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil {
		return ""
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		var fields map[string]json.RawMessage
		if json.Unmarshal(body, &fields) != nil {
			return ""
		}
		for _, key := range []string{"identifier", "username", "email"} {
			var value string
			if json.Unmarshal(fields[key], &value) == nil && strings.TrimSpace(value) != "" {
				return value
			}
		}
		return ""
	}
	fields, err := url.ParseQuery(string(body))
	if err != nil {
		return ""
	}
	for _, key := range []string{"identifier", "username", "email"} {
		if value := strings.TrimSpace(fields.Get(key)); value != "" {
			return value
		}
	}
	return ""
}

func authRateLimitClass(r *http.Request) (string, config.RateLimitClass, bool) {
	if r.Method != http.MethodPost {
		return "", config.RateLimitClass{}, false
	}
	path := strings.ToLower(r.URL.Path)
	switch {
	case strings.HasSuffix(path, "/auth/login"):
		return "auth_login", config.RateLimitClass{Requests: 5, Window: 900}, true
	case strings.HasSuffix(path, "/nodes/join"):
		return "auth_login", config.RateLimitClass{Requests: 5, Window: 900}, true
	case strings.HasSuffix(path, "/auth/password/forgot") || strings.HasSuffix(path, "/auth/password/reset") || strings.HasSuffix(path, "/auth/username/forgot"):
		return "auth_password_reset", config.RateLimitClass{Requests: 3, Window: 3600}, true
	case strings.HasSuffix(path, "/auth/register"):
		return "auth_registration", config.RateLimitClass{Requests: 5, Window: 3600}, true
	default:
		return "", config.RateLimitClass{}, false
	}
}

func strictRateLimitAction(method, path string) bool {
	path = strings.ToLower(path)
	if strings.Contains(path, "/token/restore") {
		return true
	}
	if strings.HasSuffix(path, "/tokens") {
		return method == http.MethodPost
	}
	if strings.Contains(path, "/tokens/") {
		return method == http.MethodDelete || strings.HasSuffix(path, "/rotate") || strings.HasSuffix(path, "/reveal") || strings.HasSuffix(path, "/revoke")
	}
	return false
}

func rejectRateLimit(w http.ResponseWriter, retry time.Duration, rule string) {
	if retry <= 0 {
		retry = time.Second
	}
	seconds := int64((retry + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
	writeJSONErrorCode(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many requests")
	_ = rule
}

// realIPMiddleware rewrites r.RemoteAddr to the normalized client IP, but only
// honors configured proxy headers when the connecting TCP peer is a
// trusted reverse proxy (default private/loopback ranges plus the
// operator-configured proxy.trusted list), per AI.md PART 12.
// For an untrusted direct peer the forwarded headers are attacker-controlled,
// so they are stripped here — the single chokepoint — before any downstream
// consumer (rate limiter, access log, blocklist, GeoIP, account lockout,
// audit trail) can be spoofed by a forged header. The resolver evaluates the
// proxy.trusted gate, then walks the selected header from right to left.
func realIPMiddleware(resolver *config.TrustedProxyResolver, clientIPHeader string) func(http.Handler) http.Handler {
	resolver.UpdateClientIPHeader(clientIPHeader)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if identity, isTor := handler.TorClientIdentity(r); isTor {
				r = r.WithContext(config.WithOriginalPeer(r.Context(), "tor", false))
				r.RemoteAddr = identity
				for name := range r.Header {
					if strings.HasPrefix(strings.ToLower(name), "x-tor-") {
						r.Header.Del(name)
					}
				}
				next.ServeHTTP(w, r)
				return
			}
			originalPeer := r.RemoteAddr
			peerIP := config.NormalizeClientIP(config.PeerIP(originalPeer))
			trusted := resolver.IsTrusted(peerIP)
			r = r.WithContext(config.WithOriginalPeer(r.Context(), originalPeer, trusted))
			if trusted {
				r.RemoteAddr = config.ResolveClientIP(r, resolver, resolver.ClientIPHeader())
			} else {
				r.RemoteAddr = peerIP
				for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Real-IP", "X-Real-Host", "X-Original-Host", "X-Forwarded-Proto", "X-Forwarded-Ssl", "X-Url-Scheme", "X-Forwarded-Port", "X-Forwarded-Host", "X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name", "CF-Connecting-IP", "True-Client-IP", "X-Client-IP"} {
					r.Header.Del(name)
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func baseURLPathMiddleware(configured string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			prefix := config.RequestBaseURL(r, configured)
			r = r.WithContext(config.WithResolvedBaseURL(r.Context(), prefix))
			if prefix != "/" && (r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/")) {
				r.URL.Path = strings.TrimPrefix(r.URL.Path, prefix)
				if r.URL.Path == "" {
					r.URL.Path = "/"
				}
			}
			next.ServeHTTP(&baseURLResponseWriter{ResponseWriter: w, prefix: prefix}, r)
		})
	}
}

type baseURLResponseWriter struct {
	http.ResponseWriter
	prefix string
}

func (w *baseURLResponseWriter) WriteHeader(status int) {
	location := w.Header().Get("Location")
	if w.prefix != "/" && strings.HasPrefix(location, "/") && !strings.HasPrefix(location, "//") && location != w.prefix && !strings.HasPrefix(location, w.prefix+"/") {
		w.Header().Set("Location", w.prefix+location)
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *baseURLResponseWriter) Write(data []byte) (int, error) {
	return w.ResponseWriter.Write(data)
}

func (w *baseURLResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *baseURLResponseWriter) Flush() {
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *baseURLResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func (w *baseURLResponseWriter) Push(target string, options *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, options)
}

// realIP extracts the real client IP, respecting X-Forwarded-For / X-Real-IP.
func realIP(r *http.Request) string {
	if identity, ok := handler.TorClientIdentity(r); ok {
		return identity
	}
	return config.NormalizeClientIP(config.PeerIP(r.RemoteAddr))
}

// ---- CSRF middleware ----------------------------------------------------

const csrfCookieName = "csrf_token"
const csrfHeaderName = "X-CSRF-Token"
const csrfFormField = "csrf_token"

type csrfSecretSource interface {
	CSRFTokenSecrets(context.Context) ([]byte, []byte, error)
}

var csrfFallbackSecret = make([]byte, 32)

func init() {
	if _, err := rand.Read(csrfFallbackSecret); err != nil {
		panic("initialize CSRF middleware fallback key")
	}
}

func DatabaseMirrorSyncMaintenanceMiddleware(syncing func() bool, apiBasePath string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if syncing == nil || !syncing() || r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions || r.Method == http.MethodTrace {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Retry-After", "5")
			w.Header().Set("X-Maintenance-Mode", "true")
			apiPath := strings.TrimRight(apiBasePath, "/")
			isAPI := apiPath != "" && (r.URL.Path == apiPath || strings.HasPrefix(r.URL.Path, apiPath+"/"))
			isJSON := isAPI || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")
			if isJSON {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = jsonutil.Write(w, map[string]any{
					"ok": false, "error": "MAINTENANCE", "message": "Database synchronization is in progress",
					"details": map[string]string{"reason": "database_sync"},
				})
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Database synchronization</title></head><body><main><h1>Database synchronization is in progress</h1><p>Writes are temporarily paused while the local mirror is reconciled. Try again shortly.</p></main></body></html>`)
		})
	}
}

// CSRFMiddleware implements the double-submit cookie pattern.
// Safe methods (GET, HEAD, OPTIONS, TRACE) are always allowed.
// Requests with Authorization: Bearer are exempt (API token auth).
// /.well-known/* and the versioned/unversioned healthz endpoints are exempt.
// apiBasePath is the config-driven API mount prefix (e.g. "/api/v1", PART 14).
func CSRFMiddleware(apiBasePath string, securityLoggers ...*logger.Logger) func(http.Handler) http.Handler {
	return CSRFMiddlewareWithConfig(apiBasePath, nil, securityLoggers...)
}

// CSRFMiddlewareWithConfig applies the configured CSRF policy to frontend routes.
func CSRFMiddlewareWithConfig(apiBasePath string, cfg *config.ServerConfig, securityLoggers ...*logger.Logger) func(http.Handler) http.Handler {
	return csrfMiddleware(apiBasePath, cfg, nil, securityLoggers...)
}

// CSRFMiddlewareWithSecrets applies the frontend CSRF policy using the
// persisted current and grace-period secrets.
func CSRFMiddlewareWithSecrets(apiBasePath string, cfg *config.ServerConfig, secrets csrfSecretSource, securityLogger *logger.Logger) func(http.Handler) http.Handler {
	return csrfMiddleware(apiBasePath, cfg, secrets, securityLogger)
}

func csrfMiddleware(apiBasePath string, cfg *config.ServerConfig, secrets csrfSecretSource, securityLoggers ...*logger.Logger) func(http.Handler) http.Handler {
	healthzPrefix := apiBasePath + "/server/healthz"
	csrfConfig := config.CSRFConfig{Enabled: true, Secure: "auto"}
	sessionSameSite := "strict"
	if cfg != nil {
		csrfConfig = cfg.Server.CSRF
		sessionSameSite = strings.ToLower(cfg.Server.Session.SameSite)
	}
	var securityLogger *logger.Logger
	if len(securityLoggers) > 0 {
		securityLogger = securityLoggers[0]
	}
	logFailure := func(r *http.Request, reason string) {
		if securityLogger != nil {
			securityLogger.SecurityEvent("WARN", fmt.Sprintf("security.csrf_failure ip=%q endpoint=%q reason=%q", realIP(r), r.URL.Path, reason))
		}
	}
	return func(next http.Handler) http.Handler {
		next = formSubmitReplayMiddleware(secrets, apiBasePath)(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path
			if r.Method == http.MethodPost && strings.HasPrefix(path, "/server/auth/oidc/") && strings.HasSuffix(path, "/backchannel-logout") {
				next.ServeHTTP(w, r)
				return
			}
			parts := strings.Split(strings.Trim(path, "/"), "/")
			if r.Method == http.MethodPost && len(parts) == 3 && parts[0] == "server" && parts[2] == "setup" {
				next.ServeHTTP(w, r)
				return
			}
			if !csrfConfig.Enabled || strings.HasPrefix(path, "/api/") || path == "/api" || csrfPathExempt(path, csrfConfig.ExemptPaths) || strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				next.ServeHTTP(w, r)
				return
			}

			// Exempt paths
			if strings.HasPrefix(path, "/.well-known/") ||
				path == "/server/healthz" ||
				strings.HasPrefix(path, healthzPrefix) {
				next.ServeHTTP(w, r)
				return
			}

			// Safe methods pass through; GET refreshes only the non-authenticating token.
			switch r.Method {
			case http.MethodGet:
				current, previous, err := readCSRFSecrets(r.Context(), secrets)
				if err != nil {
					logFailure(r, "secret_unavailable")
					http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
					return
				}
				cookie, err := r.Cookie(csrfCookieName)
				if err != nil || !validCSRFToken(cookie.Value, current, previous) {
					token, tokenErr := newCSRFToken(current)
					if tokenErr != nil {
						logFailure(r, "token_generation_failed")
						http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
						return
					}
					setCSRFCookie(w, r, token, csrfConfig.Secure)
					setRequestCookie(r, &http.Cookie{Name: csrfCookieName, Value: token})
				}
				next.ServeHTTP(w, r)
				return
			case http.MethodHead, http.MethodOptions:
				next.ServeHTTP(w, r)
				return
			}
			if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch && r.Method != http.MethodDelete {
				next.ServeHTTP(w, r)
				return
			}

			// Bearer-token auth routes are exempt from cookie CSRF
			if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				next.ServeHTTP(w, r)
				return
			}

			sameOrigin := csrfSameOrigin(r, cfg)
			hasSessionCookie := hasFrontendSessionCookie(r, cfg)
			if !hasSessionCookie && r.Header.Get("Authorization") == "" && !sameOrigin {
				logFailure(r, "public_form_origin_mismatch")
				writeJSONErrorCode(w, http.StatusForbidden, "CSRF_FAILED", "CSRF token validation failed")
				return
			}
			if sameOrigin && sessionSameSite == "strict" && hasSessionCookie {
				if err := rotateCSRFTokenForAuthChange(w, r, secrets, csrfConfig.Secure); err != nil {
					logFailure(r, "token_rotation_failed")
					http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			// Validate CSRF token
			cookie, err := r.Cookie(csrfCookieName)
			if err != nil || cookie.Value == "" {
				logFailure(r, "missing_cookie")
				writeJSONErrorCode(w, http.StatusForbidden, "CSRF_FAILED", "CSRF token validation failed")
				return
			}

			submitted := r.Header.Get(csrfHeaderName)
			if submitted == "" {
				// ParseForm alone never reads a multipart/form-data body (only
				// application/x-www-form-urlencoded), so a plain <form
				// enctype="multipart/form-data"> (e.g. file-upload forms)
				// would never have its "csrf_token" field seen here. Use
				// ParseMultipartForm instead — it parses the URL query and
				// urlencoded bodies exactly like ParseForm, and additionally
				// parses multipart bodies; for non-multipart requests it
				// just returns http.ErrNotMultipart, which is ignored the
				// same way a ParseForm error already was.
				_ = r.ParseMultipartForm(32 << 20)
				submitted = r.PostFormValue(csrfFormField)
			}

			current, previous, secretErr := readCSRFSecrets(r.Context(), secrets)
			if secretErr != nil {
				logFailure(r, "secret_unavailable")
				http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
				return
			}
			if submitted == "" || subtle.ConstantTimeCompare([]byte(submitted), []byte(cookie.Value)) != 1 || !validCSRFToken(cookie.Value, current, previous) {
				reason := "missing_submitted_token"
				if submitted != "" {
					reason = "token_mismatch"
				}
				logFailure(r, reason)
				writeJSONErrorCode(w, http.StatusForbidden, "CSRF_FAILED", "CSRF token validation failed")
				return
			}
			if err := rotateCSRFTokenForAuthChange(w, r, secrets, csrfConfig.Secure); err != nil {
				logFailure(r, "token_rotation_failed")
				http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

type formSubmitResponse struct {
	status int
	header http.Header
	body   []byte
}

type formSubmitFlight struct {
	done      chan struct{}
	completed *formSubmitResponse
}

type formSubmitGuard struct {
	mu      sync.Mutex
	entries map[string]*formSubmitFlight
}

func formSubmitReplayMiddleware(_ csrfSecretSource, apiBasePaths ...string) func(http.Handler) http.Handler {
	guard := &formSubmitGuard{entries: make(map[string]*formSubmitFlight)}
	apiPrefixes := []string{"/api"}
	for _, prefix := range apiBasePaths {
		if prefix = strings.TrimSuffix(strings.TrimSpace(prefix), "/"); prefix != "" && prefix != "/" {
			apiPrefixes = append(apiPrefixes, prefix)
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || isAPIRoute(r.URL.Path, apiPrefixes) || strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				next.ServeHTTP(w, r)
				return
			}
			if strings.Contains(strings.ToLower(r.URL.Path), "/saml/acs") || strings.Contains(strings.ToLower(r.URL.Path), "/saml/slo") {
				next.ServeHTTP(w, r)
				return
			}
			mediaType := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
			if mediaType != "application/x-www-form-urlencoded" && mediaType != "multipart/form-data" {
				next.ServeHTTP(w, r)
				return
			}
			fingerprint, err := formSubmitFingerprint(r)
			if err != nil {
				http.Error(w, i18n.Tr(r, "errors.bad_request"), http.StatusBadRequest)
				return
			}
			key := formSubmitKey(r, fingerprint)
			flight, owner := guard.acquire(key)
			if !owner {
				select {
				case <-flight.done:
					writeFormSubmitResponse(w, flight.completed)
				case <-r.Context().Done():
				}
				return
			}
			completed := false
			defer func() {
				if !completed {
					guard.complete(key, flight, &formSubmitResponse{
						status: http.StatusInternalServerError,
						header: make(http.Header),
						body:   []byte("Internal Server Error"),
					})
				}
			}()
			recorder := httptest.NewRecorder()
			next.ServeHTTP(recorder, r)
			response := &formSubmitResponse{status: recorder.Code, header: recorder.Header().Clone(), body: append([]byte(nil), recorder.Body.Bytes()...)}
			guard.complete(key, flight, response)
			completed = true
			writeFormSubmitResponse(w, response)
		})
	}
}

func (g *formSubmitGuard) acquire(key string) (*formSubmitFlight, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if flight := g.entries[key]; flight != nil {
		return flight, false
	}
	flight := &formSubmitFlight{done: make(chan struct{})}
	g.entries[key] = flight
	return flight, true
}

func (g *formSubmitGuard) complete(key string, flight *formSubmitFlight, response *formSubmitResponse) {
	g.mu.Lock()
	flight.completed = response
	close(flight.done)
	g.mu.Unlock()
	time.AfterFunc(5*time.Second, func() {
		g.mu.Lock()
		if g.entries[key] == flight {
			delete(g.entries, key)
		}
		g.mu.Unlock()
	})
}

func writeFormSubmitResponse(w http.ResponseWriter, response *formSubmitResponse) {
	if response == nil {
		return
	}
	for key, values := range response.header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.status)
	_, _ = w.Write(response.body)
}

func formSubmitKey(r *http.Request, bodyHash string) string {
	identity := realIP(r)
	for _, name := range []string{"admin_session", "user_session", "owner_token"} {
		if cookie, err := r.Cookie(name); err == nil && cookie.Value != "" {
			identity = name + ":" + cookie.Value
			break
		}
	}
	sum := sha256.Sum256([]byte(identity + "\x00" + r.Method + "\x00" + r.URL.Path + "\x00" + bodyHash))
	return hex.EncodeToString(sum[:])
}

func formSubmitFingerprint(r *http.Request) (string, error) {
	if err := r.ParseMultipartForm(32 << 20); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		return "", err
	}
	if r.PostForm == nil {
		if err := r.ParseForm(); err != nil {
			return "", err
		}
	}
	hash := sha256.New()
	_, _ = io.WriteString(hash, r.PostForm.Encode())
	if r.MultipartForm != nil {
		keys := make([]string, 0, len(r.MultipartForm.File))
		for key := range r.MultipartForm.File {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			for _, file := range r.MultipartForm.File[key] {
				opened, err := file.Open()
				if err != nil {
					return "", err
				}
				_, _ = io.WriteString(hash, key+"\x00"+file.Filename+"\x00")
				_, copyErr := io.Copy(hash, opened)
				closeErr := opened.Close()
				if copyErr != nil {
					return "", copyErr
				}
				if closeErr != nil {
					return "", closeErr
				}
			}
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func isAPIRoute(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

// ensureCSRFCookie sets the csrf_token cookie if not already present.
func ensureCSRFCookie(w http.ResponseWriter, r *http.Request, secureSetting ...string) {
	if c, err := r.Cookie(csrfCookieName); err == nil && validCSRFToken(c.Value, csrfFallbackSecret, nil) {
		return
	}
	token, err := newCSRFToken(csrfFallbackSecret)
	if err != nil {
		return
	}
	secure := "auto"
	if len(secureSetting) > 0 {
		secure = secureSetting[0]
	}
	setCSRFCookie(w, r, token, secure)
}

func setCSRFCookie(w http.ResponseWriter, r *http.Request, token, secureSetting string) {
	secure := config.RequestProto(r) == "https"
	switch strings.ToLower(strings.TrimSpace(secureSetting)) {
	case "true":
		secure = true
	case "false":
		secure = false
	}
	cookie := &http.Cookie{
		Name:     csrfCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: false, // JS must be able to read it
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}

func setRequestCookie(r *http.Request, replacement *http.Cookie) {
	var retained []*http.Cookie
	for _, cookie := range r.Cookies() {
		if cookie.Name != replacement.Name {
			retained = append(retained, cookie)
		}
	}
	r.Header.Del("Cookie")
	for _, cookie := range retained {
		r.AddCookie(cookie)
	}
	r.AddCookie(replacement)
}

func readCSRFSecrets(ctx context.Context, source csrfSecretSource) ([]byte, []byte, error) {
	if source == nil {
		return csrfFallbackSecret, nil, nil
	}
	return source.CSRFTokenSecrets(ctx)
}

func rotateCSRFTokenForAuthChange(w http.ResponseWriter, r *http.Request, source csrfSecretSource, secureSetting string) error {
	if r.Method != http.MethodPost || (r.URL.Path != "/server/auth/login" && r.URL.Path != "/server/auth/logout" && r.URL.Path != "/server/auth/password/change-required") {
		return nil
	}
	current, _, err := readCSRFSecrets(r.Context(), source)
	if err != nil {
		return err
	}
	token, err := newCSRFToken(current)
	if err != nil {
		return err
	}
	setCSRFCookie(w, r, token, secureSetting)
	setRequestCookie(r, &http.Cookie{Name: csrfCookieName, Value: token})
	return nil
}

func newCSRFToken(secret []byte) (string, error) {
	nonceBytes := make([]byte, 32)
	if _, err := rand.Read(nonceBytes); err != nil {
		return "", err
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("csrf-v1|" + nonce))
	return nonce + "." + hex.EncodeToString(mac.Sum(nil)), nil
}

func validCSRFToken(token string, current, previous []byte) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return false
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(nonce) != 32 || base64.RawURLEncoding.EncodeToString(nonce) != parts[0] {
		return false
	}
	providedMAC, err := hex.DecodeString(parts[1])
	if err != nil || len(providedMAC) != sha256.Size {
		return false
	}
	for _, secret := range [][]byte{current, previous} {
		if len(secret) != 32 {
			continue
		}
		mac := hmac.New(sha256.New, secret)
		_, _ = mac.Write([]byte("csrf-v1|" + parts[0]))
		if hmac.Equal(providedMAC, mac.Sum(nil)) {
			return true
		}
	}
	return false
}

func csrfPathExempt(requestPath string, patterns []string) bool {
	for _, pattern := range patterns {
		matched, err := path.Match(pattern, requestPath)
		if err == nil && matched {
			return true
		}
	}
	return false
}

func hasFrontendSessionCookie(r *http.Request, cfg *config.ServerConfig) bool {
	names := []string{"admin_session", "user_session"}
	if cfg != nil {
		if cfg.Server.Session.Admin.CookieName != "" {
			names[0] = cfg.Server.Session.Admin.CookieName
		}
		if cfg.Server.Session.User.CookieName != "" {
			names[1] = cfg.Server.Session.User.CookieName
		}
	}
	for _, name := range names {
		if cookie, err := r.Cookie(name); err == nil && cookie.Value != "" {
			return true
		}
	}
	return false
}

func csrfSameOrigin(r *http.Request, cfg *config.ServerConfig) bool {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return false
	}
	raw := ""
	allowPath := false
	if len(origins) == 1 {
		raw = origins[0]
	} else {
		referers := r.Header.Values("Referer")
		if len(referers) != 1 {
			return false
		}
		raw = referers[0]
		allowPath = true
	}
	provided, ok := normalizedRequestOrigin(raw, allowPath)
	if !ok {
		return false
	}
	proto := config.RequestProto(r)
	authority := r.Host
	if cfg != nil {
		resolvedProto, resolvedHost, port := config.GetURLVars(r, cfg)
		if resolvedProto == "" || resolvedHost == "" {
			return false
		}
		proto = resolvedProto
		authority = resolvedHost
		if port != "" {
			authority = net.JoinHostPort(strings.Trim(resolvedHost, "[]"), port)
		}
	}
	if authority == "" {
		return false
	}
	own, ok := normalizedRequestOrigin(proto+"://"+authority, false)
	return ok && provided == own
}

func normalizedRequestOrigin(raw string, allowPath bool) (string, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", false
	}
	if !allowPath && (parsed.Path != "" && parsed.Path != "/" || parsed.RawQuery != "" || parsed.Fragment != "") {
		return "", false
	}
	if parsed.Port() != "" {
		if _, err := strconv.Atoi(parsed.Port()); err != nil {
			return "", false
		}
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if port == "" || scheme == "https" && port == "443" || scheme == "http" && port == "80" {
		return scheme + "://" + host, true
	}
	return scheme + "://" + net.JoinHostPort(host, port), true
}

// ---- Auth middleware ----------------------------------------------------

// SessionCookieMiddleware verifies browser session cookies before they reach
// handlers, then exposes only the opaque database session ID downstream.
func SessionCookieMiddleware(authService *service.AuthService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if authService == nil {
				next.ServeHTTP(w, r)
				return
			}
			cookies := r.Cookies()
			changed := false
			for _, cookie := range cookies {
				accountType := ""
				switch cookie.Name {
				case authService.SessionCookieName("admin"):
					accountType = "admin"
				case authService.SessionCookieName("user"):
					accountType = "user"
				}
				if accountType == "" || cookie.Value == "" {
					continue
				}
				sessionID, err := authService.VerifySessionCookie(r.Context(), accountType, cookie.Value)
				if err != nil {
					cookie.Value = ""
				} else {
					cookie.Value = sessionID
				}
				changed = true
			}
			if changed {
				r = r.Clone(r.Context())
				r.Header.Del("Cookie")
				for _, cookie := range cookies {
					r.AddCookie(cookie)
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// PasswordChangeRestrictionMiddleware applies an account-level forced-change
// restriction to every valid browser session, including public routes.
func PasswordChangeRestrictionMiddleware(authService *service.AuthService, apiPrefixes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if authService == nil || forcedPasswordChangeRouteAllowed(r) {
				next.ServeHTTP(w, r)
				return
			}
			for _, accountType := range []string{"admin", "user"} {
				cookie, err := r.Cookie(authService.SessionCookieName(accountType))
				if err != nil || cookie.Value == "" {
					continue
				}
				required, err := authService.SessionMustChangePassword(r.Context(), accountType, cookie.Value)
				if errors.Is(err, service.ErrInvalidWebSession) || errors.Is(err, sql.ErrNoRows) {
					continue
				}
				if err != nil {
					writeJSONError(w, http.StatusInternalServerError, "Unable to verify password restriction")
					return
				}
				if !required {
					continue
				}
				if isAPIRoute(r.URL.Path, apiPrefixes) {
					writeJSONErrorCode(w, http.StatusForbidden, "PASSWORD_CHANGE_REQUIRED", "Password change is required")
					return
				}
				http.Redirect(w, r, "/server/auth/password/change-required", http.StatusSeeOther)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func forcedPasswordChangeRouteAllowed(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	path := strings.TrimRight(r.URL.Path, "/")
	if r.Method == http.MethodGet && (strings.HasPrefix(path, "/static/") || path == "/manifest.json" || path == "/sw.js") {
		return true
	}
	if (r.Method == http.MethodGet || r.Method == http.MethodPost) && path == "/server/auth/password/change-required" {
		return true
	}
	if r.Method == http.MethodPost && (path == "/server/auth/logout" || strings.HasSuffix(path, "/server/auth/logout") || strings.HasSuffix(path, "/server/auth/password/change-required")) {
		return true
	}
	return false
}

// UserAuthMiddleware requires valid user session
func UserAuthMiddleware(authService *service.AuthService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cookieName := "user_session"
			if authService != nil {
				cookieName = authService.SessionCookieName("user")
			}
			cookie, err := r.Cookie(cookieName)
			if err != nil || cookie.Value == "" {
				http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
				return
			}

			var user *service.User
			if r.Method == http.MethodHead || routecontract.IsHeadRequest(r.Context()) {
				user, err = authService.ValidateUserSessionReadOnly(r.Context(), cookie.Value)
			} else {
				user, err = authService.ValidateUserSession(r.Context(), cookie.Value)
			}
			if err != nil {
				sessionExpired(w, r)
				return
			}
			if required, checkErr := authService.SessionMustChangePassword(r.Context(), "user", cookie.Value); checkErr != nil {
				http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
				return
			} else if required {
				http.Redirect(w, r, "/server/auth/login?password_change_required=1", http.StatusSeeOther)
				return
			}

			ctx := context.WithValue(r.Context(), userContextKey, user)
			fingerprint := sha256.Sum256([]byte(cookie.Value))
			ctx = context.WithValue(ctx, credentialFingerprintContextKey, hex.EncodeToString(fingerprint[:]))
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// OptionalUserAuthMiddleware attaches a valid user session without requiring
// one, for public routes that support both signed-in and guest actions.
func OptionalUserAuthMiddleware(authService *service.AuthService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if authService == nil {
				next.ServeHTTP(w, r)
				return
			}
			cookie, err := r.Cookie(authService.SessionCookieName("user"))
			if err != nil || cookie.Value == "" {
				next.ServeHTTP(w, r)
				return
			}
			var user *service.User
			if r.Method == http.MethodHead {
				user, err = authService.ValidateUserSessionReadOnly(r.Context(), cookie.Value)
			} else {
				user, err = authService.ValidateUserSession(r.Context(), cookie.Value)
			}
			if err != nil {
				next.ServeHTTP(w, r)
				return
			}
			required, err := authService.SessionMustChangePassword(r.Context(), "user", cookie.Value)
			if err != nil {
				http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
				return
			}
			if required {
				http.Redirect(w, r, "/server/auth/login?password_change_required=1", http.StatusSeeOther)
				return
			}
			ctx := context.WithValue(r.Context(), userContextKey, user)
			fingerprint := sha256.Sum256([]byte(cookie.Value))
			ctx = context.WithValue(ctx, credentialFingerprintContextKey, hex.EncodeToString(fingerprint[:]))
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// AdminAuthMiddleware requires a valid admin session and sends unauthenticated
// requests to the shared login page (or first-run setup when no admin exists).
func AdminAuthMiddleware(authService *service.AuthService, adminPath string, configDirs ...string) func(http.Handler) http.Handler {
	configDir := ""
	if len(configDirs) > 0 {
		configDir = configDirs[0]
	}
	return adminAuthMiddleware(authService, adminPath, configDir, nil)
}

// AdminAuthMiddlewareWithCluster reads recovery state from shared cluster storage when enabled.
func AdminAuthMiddlewareWithCluster(authService *service.AuthService, adminPath, configDir string, cluster *service.ClusterService) func(http.Handler) http.Handler {
	return adminAuthMiddleware(authService, adminPath, configDir, cluster)
}

func adminAuthMiddleware(authService *service.AuthService, adminPath, configDir string, cluster *service.ClusterService) func(http.Handler) http.Handler {
	if adminPath == "" {
		adminPath = "administration"
	}
	setupURL := "/server/" + adminPath + "/setup"
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			recoveryPending := false
			if cluster != nil || strings.TrimSpace(configDir) != "" {
				var pending bool
				var err error
				if cluster != nil {
					_, pending, err = cluster.SetupRecoveryMarker(r.Context())
				} else {
					_, pending, err = config.ReadSetupRecoveryMarker(configDir)
				}
				if err != nil {
					http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusServiceUnavailable)
					return
				}
				recoveryPending = pending
			}
			cookieName := "admin_session"
			if authService != nil {
				cookieName = authService.SessionCookieName("admin")
			}
			cookie, err := r.Cookie(cookieName)
			if err != nil || cookie.Value == "" {
				if recoveryPending {
					w.Header().Set("Cache-Control", "no-store")
					http.Redirect(w, r, setupURL, http.StatusSeeOther)
					return
				}
				if authService != nil {
					if needsSetup, setupErr := authService.NeedsSetup(r.Context()); setupErr == nil && needsSetup {
						http.Redirect(w, r, setupURL, http.StatusSeeOther)
						return
					}
				}
				http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
				return
			}

			var admin *service.Admin
			if r.Method == http.MethodHead {
				admin, err = authService.ValidateSessionReadOnly(r.Context(), cookie.Value)
			} else {
				admin, err = authService.ValidateSession(r.Context(), cookie.Value)
			}
			if err != nil {
				sessionExpired(w, r)
				return
			}
			if recoveryPending && admin.IsPrimary {
				w.Header().Set("Cache-Control", "no-store")
				http.Redirect(w, r, setupURL, http.StatusSeeOther)
				return
			}
			if required, checkErr := authService.SessionMustChangePassword(r.Context(), "admin", cookie.Value); checkErr != nil {
				http.Error(w, i18n.Tr(r, "errors.server_error"), http.StatusInternalServerError)
				return
			} else if required {
				http.Redirect(w, r, "/server/auth/login?password_change_required=1", http.StatusSeeOther)
				return
			}

			ctx := context.WithValue(r.Context(), adminContextKey, admin)
			fingerprint := sha256.Sum256([]byte(cookie.Value))
			ctx = context.WithValue(ctx, credentialFingerprintContextKey, hex.EncodeToString(fingerprint[:]))
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// PrimaryAdminRecoveryMiddleware rejects an existing primary profile token while its recovery marker is pending.
func PrimaryAdminRecoveryMiddleware(configDir string, tokens *service.TokenService, clusters ...*service.ClusterService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.TrimSpace(configDir) == "" {
				next.ServeHTTP(w, r)
				return
			}
			var marker config.SetupRecoveryMarker
			var pending bool
			var err error
			if len(clusters) > 0 && clusters[0] != nil {
				marker, pending, err = clusters[0].SetupRecoveryMarker(r.Context())
			} else {
				marker, pending, err = config.ReadSetupRecoveryMarker(configDir)
			}
			if err != nil {
				writeJSONError(w, http.StatusServiceUnavailable, "Authentication is temporarily unavailable")
				return
			}
			record, _ := r.Context().Value(bearerContextKey).(*service.TokenRecord)
			if pending && marker.Scope != "" && record != nil && !record.Operator && record.OwnerType == "admin" && record.Name == "profile" {
				primary, checkErr := tokens.IsPrimaryAdmin(r.Context(), record.OwnerID)
				if checkErr != nil {
					writeJSONError(w, http.StatusServiceUnavailable, "Authentication is temporarily unavailable")
					return
				}
				if primary {
					writeJSONError(w, http.StatusUnauthorized, "Invalid or expired token")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// MFARequirementMiddleware blocks authenticated accounts that are required to
// enroll a second factor while allowing only the documented setup routes.
func MFARequirementMiddleware(authService *service.AuthService, adminPath, apiBasePath string, adminRequired, userRequired func() bool, methodPolicy ...func() []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if mfaEnrollmentRouteAllowed(r.Method, r.URL.Path, adminPath, apiBasePath) {
				next.ServeHTTP(w, r)
				return
			}
			admin, adminOK := GetAdminFromContext(r.Context())
			user, userOK := GetUserFromContext(r.Context())
			var methods []string
			if len(methodPolicy) > 0 && methodPolicy[0] != nil {
				methods = methodPolicy[0]()
			}
			token, tokenOK := r.Context().Value(bearerContextKey).(*service.TokenRecord)
			if tokenOK && token != nil {
				if token.Operator {
					next.ServeHTTP(w, r)
					return
				}
				if strings.EqualFold(token.OwnerType, "admin") && !adminOK && authService != nil {
					admin, _ = authService.GetAdminByID(r.Context(), token.OwnerID)
					adminOK = admin != nil
				}
				if strings.EqualFold(token.OwnerType, "user") && !userOK && authService != nil {
					user, _ = authService.GetUserByID(r.Context(), token.OwnerID)
					userOK = user != nil
				}
			}
			if adminOK && admin != nil && adminRequired != nil && adminRequired() && !accountHasMFAFactor(r, authService, "admin", admin.ID, admin.TOTPEnabled, methods) {
				writeMFAEnrollmentRequired(w, r, adminPath+"/"+url.PathEscape(admin.Username)+"/profile/security")
				return
			}
			if userOK && user != nil && userRequired != nil && userRequired() && !accountHasMFAFactor(r, authService, "user", user.ID, user.TOTPEnabled, methods) {
				writeMFAEnrollmentRequired(w, r, "/users/security")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func accountHasMFAFactor(r *http.Request, authService *service.AuthService, accountType string, id int64, totpEnabled bool, methods []string) bool {
	allowTOTP, allowPasskey := len(methods) == 0, len(methods) == 0
	for _, method := range methods {
		allowTOTP = allowTOTP || method == "totp"
		allowPasskey = allowPasskey || method == "passkey"
	}
	if allowTOTP && totpEnabled {
		return true
	}
	if !allowPasskey || authService == nil {
		return false
	}
	passkey, err := authService.HasPasskeyCredentials(r.Context(), accountType, id)
	return err == nil && passkey
}

func mfaEnrollmentRouteAllowed(method, pathname, adminPath, apiBasePath string) bool {
	clean := strings.TrimSuffix(pathname, "/")
	if adminPath == "" {
		adminPath = "administration"
	}
	if method == http.MethodPost && (clean == "/server/auth/logout" || clean == apiBasePath+"/server/auth/logout") {
		return true
	}
	if apiBasePath != "" && strings.HasPrefix(clean, strings.TrimSuffix(apiBasePath, "/")+"/") {
		clean = strings.TrimPrefix(clean, strings.TrimSuffix(apiBasePath, "/"))
	}
	adminPrefix := "/server/" + strings.Trim(adminPath, "/") + "/"
	if strings.HasPrefix(clean, adminPrefix) {
		relative := strings.TrimPrefix(clean, adminPrefix)
		parts := strings.Split(relative, "/")
		if len(parts) >= 3 && parts[1] == "profile" && parts[2] == "security" {
			if len(parts) == 3 {
				return method == http.MethodGet
			}
			suffix := strings.Join(parts[3:], "/")
			switch suffix {
			case "totp/setup", "passkey/setup":
				return method == http.MethodGet || method == http.MethodPost
			case "totp/verify", "totp/disable", "totp/recovery-keys",
				"passkey/register", "recovery-keys/ack", "reauthenticate/passkey/challenge":
				return method == http.MethodPost
			default:
				return false
			}
		}
	}
	if method == http.MethodGet && (clean == "/users/security" || clean == "/users/security/2fa" || clean == "/users/security/passkeys" || clean == "/users/security/recovery") {
		return true
	}
	if method != http.MethodPost {
		return false
	}
	for _, route := range []string{
		"/users/security/2fa/start", "/users/security/2fa/verify", "/users/security/2fa/disable",
		"/users/security/passkeys/registration/start", "/users/security/passkeys/registration/complete",
		"/users/security/recovery-keys/ack",
		"/users/reauthenticate", "/users/reauthenticate/passkey/challenge",
	} {
		if clean == route {
			return true
		}
	}
	if strings.HasPrefix(clean, "/users/security/sessions/") && strings.HasSuffix(clean, "/revoke") {
		return true
	}
	return false
}

func writeMFAEnrollmentRequired(w http.ResponseWriter, r *http.Request, securityPath string) {
	link := securityPath
	if !strings.HasPrefix(link, "/") {
		link = "/server/" + link
	}
	message := i18n.Tr(r, "admin.security.mfa_enrollment_instructions")
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = jsonutil.Write(w, map[string]any{"ok": false, "error": "MFA_ENROLLMENT_REQUIRED", "message": message, "details": map[string]string{"security_url": link}})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="%s"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title><main><h1>%s</h1><p>%s</p><p><a href="%s">%s</a></p></main></html>`, template.HTMLEscapeString(i18n.LangFromContext(r.Context())), template.HTMLEscapeString(i18n.Tr(r, "admin.security.mfa_enrollment_required")), template.HTMLEscapeString(i18n.Tr(r, "admin.security.mfa_enrollment_required")), template.HTMLEscapeString(message), template.HTMLEscapeString(link), template.HTMLEscapeString(i18n.Tr(r, "admin.security.title")))
}

func sessionExpired(w http.ResponseWriter, r *http.Request) {
	acceptsJSON := httputil.AcceptsMediaType(r.Header.Get("Accept"), "application/json")
	xhrRequest := strings.EqualFold(r.Header.Get("X-Requested-With"), "XMLHttpRequest")
	if acceptsJSON || xhrRequest || r.Header.Get("Sec-Fetch-Dest") == "empty" || strings.EqualFold(r.Header.Get("Sec-Fetch-Mode"), "cors") {
		w.Header().Set("X-Caslink-Session-Expired", "true")
		writeJSONErrorCode(w, http.StatusUnauthorized, "TOKEN_EXPIRED", i18n.T(i18n.LangFromContext(r.Context()), "errors.token_expired"))
		return
	}
	http.Redirect(w, r, "/server/auth/login?session_expired=1", http.StatusSeeOther)
}

// OrgMemberMiddleware requires user to be a member of the organization
func OrgMemberMiddleware(orgService *service.OrgService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, ok := r.Context().Value(userContextKey).(*service.User)
			if !ok || user == nil {
				writeJSONError(w, http.StatusUnauthorized, "Authentication required")
				return
			}

			slug := chi.URLParam(r, "slug")
			if slug == "" {
				writeJSONError(w, http.StatusBadRequest, "Organization slug required")
				return
			}

			org, err := orgService.GetOrganizationBySlug(r.Context(), slug)
			if err != nil {
				writeJSONError(w, http.StatusNotFound, "Organization not found")
				return
			}

			isMember, role, err := orgService.IsMember(r.Context(), org.ID, user.ID)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "Error checking membership")
				return
			}

			if !isMember {
				writeJSONError(w, http.StatusForbidden, "Not an organization member")
				return
			}

			ctx := r.Context()
			ctx = context.WithValue(ctx, orgContextKey, org)
			ctx = context.WithValue(ctx, orgRoleContextKey, role)

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ---- Bearer token middleware -------------------------------------------

const bearerContextKey = handler.BearerContextKey

// BearerAuthMiddleware validates Authorization: Bearer <token> headers.
// On failure it returns 401; on success the TokenRecord is stored in context.
func BearerAuthMiddleware(tokenService *service.TokenService) func(http.Handler) http.Handler {
	return BearerAuthMiddlewareWithOperator(tokenService, nil)
}

// BearerAuthMiddlewareWithOperator accepts either a stored API token or the
// installation's server.operator_token. The operator token is compared by SHA-256 hash.
func BearerAuthMiddlewareWithOperator(tokenService *service.TokenService, operatorHash []byte, clusterServices ...*service.ClusterService) func(http.Handler) http.Handler {
	return BearerAuthMiddlewareWithOperatorSource(tokenService, func() []byte {
		return append([]byte(nil), operatorHash...)
	}, clusterServices...)
}

// BearerAuthMiddlewareWithOperatorSource resolves the operator hash for each
// request so an atomically replaced credential takes effect without rebuilding
// the route tree.
func BearerAuthMiddlewareWithOperatorSource(tokenService *service.TokenService, operatorHash func() []byte, clusterServices ...*service.ClusterService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "Bearer ") {
				w.Header().Set("WWW-Authenticate", `Bearer realm="caslink"`)
				writeJSONError(w, http.StatusUnauthorized, "Bearer token required")
				return
			}
			plaintext := strings.TrimPrefix(auth, "Bearer ")
			currentOperatorHash := []byte(nil)
			if operatorHash != nil {
				currentOperatorHash = operatorHash()
			}
			if len(currentOperatorHash) == sha256.Size {
				supplied := sha256.Sum256([]byte(plaintext))
				if subtle.ConstantTimeCompare(supplied[:], currentOperatorHash) == 1 {
					rec := &service.TokenRecord{OwnerType: "admin", Name: "server.operator_token", Operator: true}
					if !tokenScopeAllowsREST(rec, r) {
						writeJSONError(w, http.StatusForbidden, "Token scope does not allow this route")
						return
					}
					ctx := context.WithValue(r.Context(), bearerContextKey, rec)
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
			}
			for _, clusterService := range clusterServices {
				if clusterService != nil && clusterService.ValidateClusterAPIKey(r.Context(), plaintext) {
					rec := &service.TokenRecord{OwnerType: "admin", Name: "cluster_api_key", Operator: true}
					ctx := context.WithValue(r.Context(), bearerContextKey, rec)
					fingerprint := sha256.Sum256([]byte(plaintext))
					ctx = context.WithValue(ctx, credentialFingerprintContextKey, hex.EncodeToString(fingerprint[:]))
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
			}
			if tokenService == nil {
				w.Header().Set("WWW-Authenticate", `Bearer realm="caslink", error="invalid_token"`)
				writeJSONError(w, http.StatusUnauthorized, "Invalid or expired token")
				return
			}
			var rec *service.TokenRecord
			var err error
			if r.Method == http.MethodHead || routecontract.IsHeadRequest(r.Context()) {
				rec, err = tokenService.ValidateTokenReadOnly(r.Context(), plaintext)
			} else {
				rec, err = tokenService.ValidateToken(r.Context(), plaintext)
			}
			if err != nil {
				w.Header().Set("WWW-Authenticate", `Bearer realm="caslink", error="invalid_token"`)
				var tokenErr *service.TokenValidationError
				if errors.As(err, &tokenErr) && strings.HasPrefix(r.UserAgent(), "caslink-cli/") {
					if errors.Is(err, service.ErrTokenRevoked) {
						stdLog.Printf("cli.token_revoked_detected token_prefix=%s", tokenErr.TokenPrefix)
					} else if errors.Is(err, service.ErrTokenExpired) {
						stdLog.Printf("token.expired token_prefix=%s", tokenErr.TokenPrefix)
					}
				}
				if errors.Is(err, service.ErrTokenRevoked) {
					writeJSONErrorCode(w, http.StatusUnauthorized, "TOKEN_REVOKED", "API token has been revoked")
					return
				}
				if errors.Is(err, service.ErrTokenExpired) {
					writeJSONErrorCode(w, http.StatusUnauthorized, "TOKEN_EXPIRED", "API token has expired")
					return
				}
				writeJSONError(w, http.StatusUnauthorized, "Invalid or expired token")
				return
			}
			if !rec.Operator && (rec.OwnerType == "admin" || rec.OwnerType == "user") {
				if required, err := tokenService.PasswordChangeRequired(r.Context(), rec.OwnerType, rec.OwnerID); err != nil {
					writeJSONError(w, http.StatusInternalServerError, "Unable to verify password restriction")
					return
				} else if required && !restrictedPasswordRouteAllowed(r) {
					writeJSONErrorCode(w, http.StatusForbidden, "PASSWORD_CHANGE_REQUIRED", "Password change is required")
					return
				}
			}
			if !tokenScopeAllowsREST(rec, r) {
				writeJSONError(w, http.StatusForbidden, "Token scope does not allow this route")
				return
			}
			if !rec.Operator && strings.EqualFold(rec.OwnerType, "user") && r.Method != http.MethodHead && !routecontract.IsHeadRequest(r.Context()) {
				if err := tokenService.RecordUserAPIRequest(r.Context(), rec.OwnerID, time.Now().UTC()); err != nil {
					writeJSONError(w, http.StatusInternalServerError, "Unable to record authenticated request")
					return
				}
			}
			ctx := context.WithValue(r.Context(), bearerContextKey, rec)
			fingerprint := sha256.Sum256([]byte(plaintext))
			ctx = context.WithValue(ctx, credentialFingerprintContextKey, hex.EncodeToString(fingerprint[:]))
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func restrictedPasswordRouteAllowed(r *http.Request) bool {
	if r == nil || r.URL == nil || r.Method != http.MethodPost {
		return false
	}
	path := strings.TrimRight(r.URL.Path, "/")
	return strings.HasSuffix(path, "/server/auth/password/change-required") ||
		strings.HasSuffix(path, "/server/auth/logout")
}

func tokenScopeAllowsREST(record *service.TokenRecord, r *http.Request) bool {
	if record == nil || r == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(record.Scope)) {
	case "", "global":
		return true
	case "read":
		return r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
	case "read-write":
		if isReadWriteScopeDeleteAction(r) {
			return false
		}
		return r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions ||
			r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch
	case "agent":
		return agentScopeRouteAllowed(record.OwnerType, r)
	default:
		return false
	}
}

func isReadWriteScopeDeleteAction(r *http.Request) bool {
	if r == nil || r.URL == nil || r.Method != http.MethodPost {
		return false
	}
	segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	return len(segments) == 5 && strings.EqualFold(segments[0], "api") &&
		strings.TrimSpace(segments[1]) != "" && strings.EqualFold(segments[2], "users") &&
		strings.EqualFold(segments[3], "data") && strings.EqualFold(segments[4], "delete")
}

func agentScopeRouteAllowed(ownerType string, r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(segments) < 3 || !strings.EqualFold(segments[0], "api") || strings.TrimSpace(segments[1]) == "" {
		return false
	}
	if r.Method == http.MethodGet && len(segments) == 5 &&
		strings.EqualFold(segments[2], "server") &&
		strings.EqualFold(segments[3], "auth") &&
		strings.EqualFold(segments[4], "check") {
		return true
	}
	if r.Method != http.MethodPost || len(segments) < 5 {
		return false
	}
	var agentIndex int
	switch strings.ToLower(strings.TrimSpace(ownerType)) {
	case "admin":
		if len(segments) != 6 || !strings.EqualFold(segments[2], "server") {
			return false
		}
		agentIndex = 4
	case "user":
		if len(segments) != 5 || !strings.EqualFold(segments[2], "users") {
			return false
		}
		agentIndex = 3
	case "org":
		if len(segments) != 6 || !strings.EqualFold(segments[2], "orgs") {
			return false
		}
		agentIndex = 4
	default:
		return false
	}
	if !strings.EqualFold(segments[agentIndex], "agents") {
		return false
	}
	switch strings.ToLower(segments[agentIndex+1]) {
	case "register", "heartbeat", "report":
		return true
	default:
		return false
	}
}

// RequireAdminTokenScope prevents read-write tokens from invoking server-admin
// APIs while preserving the read-only server-admin scope for safe methods.
func RequireAdminTokenScope(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record, ok := r.Context().Value(bearerContextKey).(*service.TokenRecord)
		if !ok || record == nil {
			writeJSONError(w, http.StatusForbidden, "Admin token required")
			return
		}
		if !record.Operator && !strings.EqualFold(record.Scope, "global") {
			if strings.EqualFold(record.Scope, "agent") && agentScopeRouteAllowed(record.OwnerType, r) {
				next.ServeHTTP(w, r)
				return
			}
			if strings.EqualFold(record.Scope, "read") && (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) {
				next.ServeHTTP(w, r)
				return
			}
			writeJSONError(w, http.StatusForbidden, "Global token scope required for admin actions")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireBearerAdmin rejects any request whose Bearer token is not admin-scoped
// (an adm_ token or the built-in server.operator_token). It MUST run AFTER BearerAuthMiddleware,
// which attaches the *service.TokenRecord to the context. This enforces the
// PART 24 rule that admin API endpoints accept ONLY admin tokens and never a
// usr_/org_ token — without it, any valid token could reach admin operations
// (list/suspend users, change server config), a privilege-escalation hole.
func RequireBearerAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec, ok := r.Context().Value(bearerContextKey).(*service.TokenRecord)
		if !ok || rec == nil || !strings.EqualFold(rec.OwnerType, "admin") {
			writeJSONError(w, http.StatusForbidden, "Admin token required")
			return
		}
		next.ServeHTTP(w, r.WithContext(r.Context()))
	})
}

// BearerUserContextMiddleware attaches the user represented by a user-owned API token.
func BearerUserContextMiddleware(auth *service.AuthService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec, ok := r.Context().Value(bearerContextKey).(*service.TokenRecord)
			if ok && rec != nil && strings.EqualFold(rec.OwnerType, "user") {
				user, err := auth.GetUserByID(r.Context(), rec.OwnerID)
				if err != nil {
					writeJSONError(w, http.StatusUnauthorized, "Token owner is unavailable")
					return
				}
				r = r.WithContext(context.WithValue(r.Context(), userContextKey, user))
			}
			next.ServeHTTP(w, r)
		})
	}
}

// ---- Context helpers ---------------------------------------------------

// GetUserFromContext retrieves user from request context
func GetUserFromContext(ctx context.Context) (*service.User, bool) {
	user, ok := ctx.Value(userContextKey).(*service.User)
	return user, ok
}

// GetAdminFromContext retrieves admin from request context
func GetAdminFromContext(ctx context.Context) (*service.Admin, bool) {
	admin, ok := ctx.Value(adminContextKey).(*service.Admin)
	return admin, ok
}

// ---- Access log middleware ---------------------------------------------

// statusRecorder is a minimal http.ResponseWriter wrapper that captures
// the response status code and the number of bytes written so the access
// log can include both fields.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter { return sr.ResponseWriter }

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(b []byte) (int, error) {
	if sr.status == 0 {
		sr.status = http.StatusOK
	}
	n, err := sr.ResponseWriter.Write(b)
	sr.bytes += n
	return n, err
}

// AccessLogger is the subset of the logger package's Logger used by the
// access log middleware. Defined here to avoid a circular import.
type AccessLogger interface {
	Access(ip, method, path, proto string, status, bytes int, duration time.Duration)
}

type detailedAccessLogger interface {
	AccessRequest(logger.AccessRequest)
}

type healthCheckFailureLogger interface {
	HealthCheckFailure(int, string)
}

// accessLogMiddleware writes requests in the configured format and suppresses
// successful health checks in every runtime mode.
func accessLogMiddleware(appLog AccessLogger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &statusRecorder{ResponseWriter: w}
			next.ServeHTTP(rec, r)
			if rec.status == 0 {
				rec.status = http.StatusOK
			}
			path := strings.TrimSuffix(r.URL.Path, "/")
			healthCheck := r.Method == http.MethodGet && (path == "/server/healthz" || path == "/api/healthz" || path == "/healthz" || (strings.HasPrefix(path, "/api/") && strings.HasSuffix(path, "/server/healthz")))
			if healthCheck && rec.status >= http.StatusOK && rec.status < http.StatusMultipleChoices {
				return
			}
			dur := time.Since(start)
			ip := realIP(r)
			// Write to the structured log file using the configured access format.
			if appLog != nil {
				requestURI := r.URL.RequestURI()
				path, query, hasQuery := strings.Cut(redactOneShotRequestURI(requestURI), "?")
				if !hasQuery {
					query = ""
				}
				entry := logger.AccessRequest{
					RemoteIP: ip, Method: r.Method, Path: path, Query: query, Protocol: r.Proto,
					Status: rec.status, Bytes: rec.bytes, Latency: dur, RequestID: r.Header.Get("X-Request-Id"),
					UserAgent: r.UserAgent(), Referer: r.Referer(), FQDN: r.Host,
				}
				if r.TLS != nil {
					entry.TLSVersion = tls.VersionName(r.TLS.Version)
				}
				if detailed, ok := appLog.(detailedAccessLogger); ok {
					detailed.AccessRequest(entry)
				} else {
					appLog.Access(ip, r.Method, path, r.Proto, rec.status, rec.bytes, dur)
				}
				if healthCheck && (rec.status < http.StatusOK || rec.status >= http.StatusMultipleChoices) {
					if failureLogger, ok := appLog.(healthCheckFailureLogger); ok {
						failureLogger.HealthCheckFailure(rec.status, path)
					}
				}
			}
		})
	}
}

func redactOneShotRequestURI(requestURI string) string {
	pathPart, queryPart, hasQuery := strings.Cut(requestURI, "?")
	segments := strings.Split(pathPart, "/")
	for i := 0; i < len(segments); i++ {
		switch {
		case segments[i] == "invite" && i+2 < len(segments) && (segments[i+1] == "server" || segments[i+1] == "user"):
			segments[i+2] = "[redacted]"
		case segments[i] == "accept" && i > 0 && segments[i-1] == "invite" && i+1 < len(segments):
			segments[i+1] = "[redacted]"
		case segments[i] == "reset" && i > 0 && segments[i-1] == "password" && i+1 < len(segments):
			segments[i+1] = "[redacted]"
		case segments[i] == "activate" && i > 0 && segments[i-1] == "auth" && i+1 < len(segments):
			segments[i+1] = "[redacted]"
		case segments[i] == "verify" && i+1 < len(segments):
			segments[i+1] = "[redacted]"
		}
	}
	pathPart = strings.Join(segments, "/")
	if !hasQuery {
		return pathPart
	}
	query, err := url.ParseQuery(queryPart)
	if err != nil {
		return pathPart
	}
	for key := range query {
		switch strings.ToLower(key) {
		case "token", "access_token", "refresh_token", "invite_token", "verification_token", "reset_token", "code", "state", "request_id":
			query.Set(key, "[redacted]")
		}
	}
	return pathPart + "?" + query.Encode()
}

// ---- Path security middleware -------------------------------------------

// PathSecurityMiddleware blocks path-traversal attacks and normalizes paths
// per AI.md PART 5. It must run after URLNormalizeMiddleware so the path is
// already in canonical form before traversal checks run.
func PathSecurityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		original := r.URL.Path

		// r.URL.Path is already percent-decoded by net/http; check RawPath too.
		rawPath := r.URL.RawPath
		if rawPath == "" {
			rawPath = r.URL.Path
		}

		// Block path traversal — both decoded ("..") and percent-encoded (%2e).
		if strings.Contains(original, "..") ||
			strings.Contains(rawPath, "..") ||
			strings.Contains(strings.ToLower(rawPath), "%2e") {
			writeJSONError(w, http.StatusBadRequest, "path traversal not permitted")
			return
		}

		// Normalize the path (collapses double slashes, etc.).
		cleaned := path.Clean(original)

		// Ensure leading slash.
		if !strings.HasPrefix(cleaned, "/") {
			cleaned = "/" + cleaned
		}

		// Preserve trailing slash when the original had one (router may need it).
		if original != "/" && strings.HasSuffix(original, "/") && !strings.HasSuffix(cleaned, "/") {
			cleaned += "/"
		}

		r.URL.Path = cleaned
		next.ServeHTTP(w, r)
	})
}

// ---- URL normalize middleware -------------------------------------------

// URLNormalizeMiddleware removes trailing slashes and issues a 301 redirect
// to the canonical URL per AI.md PART 5 / PART 16. Root "/" is exempt.
// Requests for paths that end with a file extension are exempt (e.g. /robots.txt).
// Must run before PathSecurityMiddleware in the global middleware stack.
func URLNormalizeMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path

		if p != "/" && strings.HasSuffix(p, "/") {
			// Keep the slash if the last path segment looks like a file.
			// Trim the trailing slash first so LastIndex finds the slash
			// before the final segment, not the trailing slash itself.
			trimmed := strings.TrimSuffix(p, "/")
			last := trimmed[strings.LastIndex(trimmed, "/"):]
			if !strings.Contains(last, ".") {
				canonical := trimmed
				if r.URL.RawQuery != "" {
					canonical += "?" + r.URL.RawQuery
				}
				http.Redirect(w, r, canonical, http.StatusMovedPermanently)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}
