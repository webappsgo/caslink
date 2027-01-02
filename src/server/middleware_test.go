package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	chimiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	"github.com/webappsgo/caslink/src/server/requestprivacy"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
)

// newSchemaTestStore opens a fresh in-memory SQLite DB per test and runs the
// full InitSchema against it, mirroring src/server/handler's
// handler_testutil_test.go so these tests exercise the real schema instead
// of a hand-duplicated subset.
func newSchemaTestStore(t *testing.T) *store.Store {
	t.Helper()

	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared&_fk=1", t.Name())
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("failed to open in-memory DB: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	st := store.NewTestStore(db)
	if err := st.InitSchema(); err != nil {
		t.Fatalf("InitSchema failed: %v", err)
	}
	return st
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
}

func TestFormSubmitGuardReplaysConcurrentAndRecentDuplicateResponse(t *testing.T) {
	calls := 0
	started := make(chan struct{})
	continueAction := make(chan struct{})
	handler := formSubmitReplayMiddleware(nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		close(started)
		<-continueAction
		w.Header().Set("Location", "/settings")
		w.WriteHeader(http.StatusSeeOther)
		_, _ = w.Write([]byte("saved"))
	}))
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader("value=same"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: "user_session", Value: "session"})
		return r
	}
	first := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() { handler.ServeHTTP(first, request()); close(firstDone) }()
	<-started
	second := httptest.NewRecorder()
	secondDone := make(chan struct{})
	go func() { handler.ServeHTTP(second, request()); close(secondDone) }()
	close(continueAction)
	<-firstDone
	<-secondDone
	if calls != 1 {
		t.Fatalf("action calls = %d, want 1", calls)
	}
	if first.Code != http.StatusSeeOther || second.Code != first.Code || second.Header().Get("Location") != "/settings" || second.Body.String() != "saved" {
		t.Fatalf("first response = %d %q; duplicate response = %d %q %q", first.Code, first.Header().Get("Location"), second.Code, second.Header().Get("Location"), second.Body.String())
	}
	third := httptest.NewRecorder()
	handler.ServeHTTP(third, request())
	if calls != 1 || third.Code != http.StatusSeeOther || third.Body.String() != "saved" {
		t.Fatalf("recent duplicate calls = %d, response = %d %q", calls, third.Code, third.Body.String())
	}
}

func TestFormSubmitGuardScopesByIdentityAndBodyAndSkipsAPI(t *testing.T) {
	calls := 0
	handler := formSubmitReplayMiddleware(nil, "/api/v1")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}))
	post := func(path, body, cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: "user_session", Value: cookie})
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	post("/settings", "choice=save", "session-a")
	post("/settings", "choice=save", "session-b")
	post("/settings", "choice=different", "session-a")
	apiResponse := post("/api/v1/server/admin/action", "choice=save", "session-a")
	if apiResponse.Code != http.StatusNoContent || calls != 4 {
		t.Fatalf("API response = %d, action calls = %d; want 204 and four independent actions", apiResponse.Code, calls)
	}
}

func TestFormSubmitGuardExpiresFiveSecondsAfterCompletion(t *testing.T) {
	guard := &formSubmitGuard{entries: make(map[string]*formSubmitFlight)}
	first, owner := guard.acquire("submission")
	if !owner {
		t.Fatal("initial submission did not acquire guard")
	}
	guard.complete("submission", first, &formSubmitResponse{status: http.StatusOK, header: make(http.Header)})
	if _, owner := guard.acquire("submission"); owner {
		t.Fatal("recent completed submission was not retained")
	}
	time.Sleep(5100 * time.Millisecond)
	if _, owner := guard.acquire("submission"); !owner {
		t.Fatal("submission guard did not expire after five seconds")
	}
}

func TestPrivacySignalMiddlewareExposesGPCOnEveryRoute(t *testing.T) {
	var got bool
	handler := PrivacySignalMiddleware(nil, nil)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = requestprivacy.GPCOptOut(r)
	}))
	r := httptest.NewRequest(http.MethodGet, "/unrelated", nil)
	r.Header.Set("Sec-GPC", "1")
	handler.ServeHTTP(httptest.NewRecorder(), r)
	if !got {
		t.Fatal("middleware did not expose GPC opt-out to downstream handler")
	}
}

func TestPrivacySignalMiddlewareCanDisableGPCHandling(t *testing.T) {
	var got bool
	handler := PrivacySignalMiddleware(nil, nil, config.WebHeadersConfig{HonorGPC: false})(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = requestprivacy.GPCOptOut(r)
	}))
	r := httptest.NewRequest(http.MethodGet, "/unrelated", nil)
	r.Header.Set("Sec-GPC", "1")
	handler.ServeHTTP(httptest.NewRecorder(), r)
	if got {
		t.Fatal("GPC signal should be ignored when honor_gpc is disabled")
	}
}

func TestBearerAuthMiddlewareAcceptsGlobalClusterAPIKey(t *testing.T) {
	st := newSchemaTestStore(t)
	if _, err := st.ServerDB.ExecContext(context.Background(), `CREATE TABLE srv_cluster_state (
		key TEXT NOT NULL,
		node_id TEXT NOT NULL DEFAULT '',
		value TEXT NOT NULL,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (key, node_id)
	)`); err != nil {
		t.Fatalf("create remote-only cluster-state fixture: %v", err)
	}
	clusterService := service.NewClusterService(st)
	key := strings.Repeat("k", 64)
	if err := clusterService.SetClusterAPIKey(context.Background(), key); err != nil {
		t.Fatalf("set cluster key: %v", err)
	}
	var got *service.TokenRecord
	handler := BearerAuthMiddlewareWithOperator(service.NewTokenService(st), nil, clusterService)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got, _ = r.Context().Value(bearerContextKey).(*service.TokenRecord)
	}))
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/nodes/api-key", nil)
	request.Header.Set("Authorization", "Bearer "+key)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || got == nil || !got.Operator || got.Name != "cluster_api_key" {
		t.Fatalf("cluster key auth status=%d record=%+v body=%s", response.Code, got, response.Body.String())
	}
}

func TestBearerAuthMiddlewareDoesNotApplyAccountPasswordRestrictionToOperator(t *testing.T) {
	st := newSchemaTestStore(t)
	plaintext := strings.Repeat("o", 32)
	operatorHash := sha256.Sum256([]byte(plaintext))
	called := false
	handler := BearerAuthMiddlewareWithOperator(service.NewTokenService(st), operatorHash[:])(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/settings", nil)
	request.Header.Set("Authorization", "Bearer "+plaintext)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !called {
		t.Fatalf("operator request status=%d, called=%t, body=%s", response.Code, called, response.Body.String())
	}
}

func TestBearerAuthMiddlewareFailsClosedWithoutOperatorHash(t *testing.T) {
	called := false
	mw := BearerAuthMiddlewareWithOperator(nil, nil)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/status", nil)
	request.Header.Set("Authorization", "Bearer adm_invalid")
	response := httptest.NewRecorder()
	mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || called {
		t.Fatalf("missing operator hash response = %d, next called=%t, body=%s", response.Code, called, response.Body.String())
	}
}

func TestPrivacySignalMiddlewareHonorsConfiguredDNT(t *testing.T) {
	for _, test := range []struct {
		name       string
		configured config.WebHeadersConfig
		want       bool
	}{
		{name: "disabled by default", configured: config.WebHeadersConfig{HonorGPC: true}, want: false},
		{name: "enabled by configuration", configured: config.WebHeadersConfig{HonorGPC: true, HonorDNT: true}, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var got bool
			handler := PrivacySignalMiddleware(nil, nil, test.configured)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = requestprivacy.FromRequest(r).DNTOptOut
			}))
			r := httptest.NewRequest(http.MethodGet, "/unrelated", nil)
			r.Header.Set("DNT", "1")
			handler.ServeHTTP(httptest.NewRecorder(), r)
			if got != test.want {
				t.Fatalf("DNT opt-out = %t, want %t", got, test.want)
			}
		})
	}
}

func TestPrivacySignalMiddlewareAuditsGPC(t *testing.T) {
	st := newSchemaTestStore(t)
	audit := service.NewAuditService(st)
	handler := PrivacySignalMiddleware(audit, nil, config.WebHeadersConfig{HonorGPC: true})(okHandler())
	r := httptest.NewRequest(http.MethodGet, "/unrelated", nil)
	r.Header.Set("Sec-GPC", "1")
	handler.ServeHTTP(httptest.NewRecorder(), r)
	var action, details string
	if err := st.ServerDB.QueryRow(`SELECT action,details FROM audit_log WHERE action='compliance.gpc_honored'`).Scan(&action, &details); err != nil {
		t.Fatalf("load GPC audit record: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(details), &payload); err != nil {
		t.Fatalf("decode structured GPC audit details %q: %v", details, err)
	}
	if action != "compliance.gpc_honored" || payload["message"] != "signal: sec-gpc" {
		t.Fatalf("audit record = %q %q", action, details)
	}
}

// TestJSONErrCode verifies the HTTP status → canonical error-code mapping.
func TestJSONErrCode(t *testing.T) {
	tests := []struct {
		status int
		want   string
	}{
		{http.StatusBadRequest, "BAD_REQUEST"},
		{http.StatusUnauthorized, "UNAUTHORIZED"},
		{http.StatusForbidden, "FORBIDDEN"},
		{http.StatusNotFound, "NOT_FOUND"},
		{http.StatusConflict, "CONFLICT"},
		{422, "VALIDATION_FAILED"},
		{http.StatusTooManyRequests, "RATE_LIMITED"},
		{http.StatusServiceUnavailable, "MAINTENANCE"},
		{http.StatusInternalServerError, "SERVER_ERROR"},
		{599, "SERVER_ERROR"},
		{http.StatusTeapot, "ERROR"},
	}
	for _, tt := range tests {
		if got := jsonErrCode(tt.status); got != tt.want {
			t.Errorf("jsonErrCode(%d) = %q, want %q", tt.status, got, tt.want)
		}
	}
}

// TestJSONEscape verifies the escaped characters that would otherwise break
// a bare JSON string literal.
func TestJSONEscape(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{`plain`, `plain`},
		{`back\slash`, `back\\slash`},
		{`say "hi"`, `say \"hi\"`},
		{"line\nbreak", `line\nbreak`},
		{"carriage\rreturn", `carriage\rreturn`},
	}
	for _, tt := range tests {
		if got := jsonEscape(tt.in); got != tt.want {
			t.Errorf("jsonEscape(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// TestWriteJSONError verifies the canonical error envelope shape and that
// the message is escaped and the status code is applied.
func TestWriteJSONError(t *testing.T) {
	w := httptest.NewRecorder()
	writeJSONError(w, http.StatusForbidden, `bad "input"`)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", w.Code, http.StatusForbidden)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var got struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.OK || got.Error != "FORBIDDEN" || got.Message != `bad "input"` {
		t.Errorf("body = %+v, want forbidden error with escaped input", got)
	}
}

// TestSecurityHeadersMiddlewareProductionTLS verifies HSTS and the strict
// (blocking) CSP header are set when TLS is enabled and dev mode is off.
func TestSecurityHeadersMiddlewareProductionTLS(t *testing.T) {
	mw := SecurityHeadersMiddleware(true, false, "/api/v1")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	h := w.Header()
	if h.Get("Strict-Transport-Security") == "" {
		t.Error("expected Strict-Transport-Security header when tlsEnabled=true")
	}
	if h.Get("Content-Security-Policy") == "" {
		t.Error("expected blocking Content-Security-Policy header in production mode")
	}
	if h.Get("Content-Security-Policy-Report-Only") != "" {
		t.Error("did not expect Content-Security-Policy-Report-Only in production mode")
	}
	if got := h.Get("X-Frame-Options"); got != "SAMEORIGIN" {
		t.Errorf("X-Frame-Options = %q, want SAMEORIGIN", got)
	}
	if h.Get("X-Request-Id") == "" {
		t.Error("expected an X-Request-Id header to be set")
	}
}

func TestSecurityHeadersMiddlewareOmitsHTTPSUpgradesOnOverlayRequests(t *testing.T) {
	for _, overlayHost := range []string{"service.onion", "service.b32.i2p"} {
		t.Run(overlayHost, func(t *testing.T) {
			mw := SecurityHeadersMiddleware(true, false, "/api/v1")
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req = req.WithContext(config.WithOverlayHost(req.Context(), overlayHost))
			w := httptest.NewRecorder()
			mw(okHandler()).ServeHTTP(w, req)
			if got := w.Header().Get("Strict-Transport-Security"); got != "" {
				t.Errorf("overlay request received HSTS header %q", got)
			}
			if strings.Contains(w.Header().Get("Content-Security-Policy"), "upgrade-insecure-requests") {
				t.Error("overlay CSP must not upgrade requests to HTTPS")
			}
		})
	}
}

// TestSecurityHeadersMiddlewareDevNoTLS verifies HSTS is absent without TLS
// and CSP is sent as report-only in dev mode, and that an existing
// X-Request-Id is generated per request, regardless of caller input.
func TestSecurityHeadersMiddlewareDevNoTLS(t *testing.T) {
	mw := SecurityHeadersMiddleware(false, true, "/api/v1")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Request-Id", "550E8400-E29B-41D4-A716-446655440000")
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	h := w.Header()
	if h.Get("Strict-Transport-Security") != "" {
		t.Error("did not expect Strict-Transport-Security header when tlsEnabled=false")
	}
	if h.Get("Content-Security-Policy") != "" {
		t.Error("did not expect blocking CSP header in dev mode")
	}
	if h.Get("Content-Security-Policy-Report-Only") == "" {
		t.Error("expected Content-Security-Policy-Report-Only header in dev mode")
	}
	got := h.Get("X-Request-Id")
	if _, err := uuid.Parse(got); err != nil || got == "550e8400-e29b-41d4-a716-446655440000" {
		t.Errorf("X-Request-Id = %q, want a fresh UUID", got)
	}
}

func TestSecurityHeadersMiddlewareReplacesInvalidRequestID(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Request-Id", "invalid-id")
	w := httptest.NewRecorder()
	SecurityHeadersMiddleware(false, false, "/api/v1")(okHandler()).ServeHTTP(w, req)
	got := w.Header().Get("X-Request-Id")
	if _, err := uuid.Parse(got); err != nil {
		t.Fatalf("X-Request-Id = %q, want UUID: %v", got, err)
	}
	if req.Header.Get("X-Request-Id") != got {
		t.Fatalf("request X-Request-Id = %q, response X-Request-Id = %q", req.Header.Get("X-Request-Id"), got)
	}
}

func TestSecurityHeadersMiddlewareSharesRequestIDWithDownstreamMiddleware(t *testing.T) {
	var downstreamID string
	next := chimiddleware.RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstreamID = chimiddleware.GetReqID(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	SecurityHeadersMiddleware(false, false, "/api/v1")(next).ServeHTTP(response, request)
	if downstreamID == "" || downstreamID != response.Header().Get("X-Request-Id") || downstreamID != request.Header.Get("X-Request-Id") {
		t.Fatalf("request IDs differ: downstream=%q request=%q response=%q", downstreamID, request.Header.Get("X-Request-Id"), response.Header().Get("X-Request-Id"))
	}
}

func TestSecurityHeadersMiddlewareUsesCanonicalWebPolicy(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"caslink.example.com"}
	cfg.Web.CSP.Mode = "report-only"
	cfg.Web.HSTS.MaxAgeSeconds = 3600
	cfg.Web.HSTS.IncludeSubdomains = false
	mw := SecurityHeadersMiddlewareForConfig(true, false, "/api/v1", cfg.Server.Tracking, cfg.Web, cfg, nil)
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://caslink.example.com/", nil))
	if w.Header().Get("Content-Security-Policy") != "" || w.Header().Get("Content-Security-Policy-Report-Only") == "" {
		t.Fatalf("CSP mode was not applied: headers=%v", w.Header())
	}
	if got := w.Header().Get("Strict-Transport-Security"); got != "max-age=3600" {
		t.Fatalf("HSTS directives = %q, want max-age=3600 without preload-ineligible directives", got)
	}
	if got := w.Header().Get("Cross-Origin-Embedder-Policy"); got != "unsafe-none" {
		t.Fatalf("Cross-Origin-Embedder-Policy = %q, want unsafe-none", got)
	}
	wantReportingEndpoints := `default="https://caslink.example.com/api/v1/server/reports/default", nel="https://caslink.example.com/api/v1/server/reports/nel"`
	if got := w.Header().Get("Reporting-Endpoints"); got != wantReportingEndpoints {
		t.Fatalf("Reporting-Endpoints = %q, want %q", got, wantReportingEndpoints)
	}
	if got := w.Header().Values("Report-To"); len(got) != 1 || !strings.Contains(got[0], `"group":"default"`) || !strings.Contains(got[0], `}, {"group":"nel"`) {
		t.Fatalf("Report-To = %q, want one comma-separated default and nel group field", got)
	}
	var nel struct {
		ReportTo          string  `json:"report_to"`
		MaxAge            int     `json:"max_age"`
		IncludeSubdomains bool    `json:"include_subdomains"`
		FailureFraction   float64 `json:"failure_fraction"`
	}
	if err := json.Unmarshal([]byte(w.Header().Get("NEL")), &nel); err != nil {
		t.Fatalf("decode NEL header: %v", err)
	}
	if nel.ReportTo != "nel" || nel.MaxAge != 2592000 || !nel.IncludeSubdomains || nel.FailureFraction != 1 {
		t.Fatalf("NEL header = %+v", nel)
	}
	for _, overlayHost := range []string{"caslinkexample.onion", "caslinkexample.b32.i2p"} {
		overlayRequest := httptest.NewRequest(http.MethodGet, "https://caslink.example.com/", nil)
		overlayRequest = overlayRequest.WithContext(config.WithOverlayHost(overlayRequest.Context(), overlayHost))
		overlayResponse := httptest.NewRecorder()
		mw(okHandler()).ServeHTTP(overlayResponse, overlayRequest)
		if got := overlayResponse.Header().Get("Reporting-Endpoints"); !strings.Contains(got, "https://"+overlayHost+"/api/v1/server/reports/") {
			t.Fatalf("overlay %q Reporting-Endpoints = %q", overlayHost, got)
		}
		if got := overlayResponse.Header().Get("Report-To"); !strings.Contains(got, "https://"+overlayHost+"/api/v1/server/reports/default") || !strings.Contains(got, "https://"+overlayHost+"/api/v1/server/reports/nel") {
			t.Fatalf("overlay %q Report-To = %q", overlayHost, got)
		}
	}
	cfg.Web.Headers.COOP = "same-origin-allow-popups"
	cfg.Web.Headers.COEP = "require-corp"
	cfg.Web.Headers.CORP = "same-site"
	cfg.Web.Headers.OriginAgentCluster = false
	cfg.Web.Headers.DNSPrefetchControl = "off"
	w = httptest.NewRecorder()
	SecurityHeadersMiddlewareForConfig(true, false, "/api/v1", cfg.Server.Tracking, cfg.Web, cfg, nil)(okHandler()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://caslink.example.com/", nil))
	if w.Header().Get("Cross-Origin-Opener-Policy") != "same-origin-allow-popups" || w.Header().Get("Cross-Origin-Embedder-Policy") != "require-corp" || w.Header().Get("Cross-Origin-Resource-Policy") != "same-site" || w.Header().Get("Origin-Agent-Cluster") != "" || w.Header().Get("X-DNS-Prefetch-Control") != "off" {
		t.Fatalf("configured cross-origin headers were not applied: %v", w.Header())
	}
	wantPermissionsPolicy := strings.Join([]string{
		"autoplay=(self)", "encrypted-media=(self)", "fullscreen=(self)", "payment=(self)",
		"picture-in-picture=(self)", "publickey-credentials-get=(self)", "storage-access=(self)",
		"accelerometer=()", "camera=()", "display-capture=()", "geolocation=()", "gyroscope=()",
		"hid=()", "idle-detection=()", "magnetometer=()", "microphone=()", "midi=()",
		"screen-wake-lock=()", "serial=()", "usb=()", "xr-spatial-tracking=()",
	}, ", ")
	if got := w.Header().Get("Permissions-Policy"); got != wantPermissionsPolicy {
		t.Fatalf("Permissions-Policy = %q, want %q", got, wantPermissionsPolicy)
	}

	cfg.Web.CSP.Enabled = false
	cfg.Web.HSTS.Enabled = false
	w = httptest.NewRecorder()
	SecurityHeadersMiddlewareForConfig(true, false, "/api/v1", cfg.Server.Tracking, cfg.Web, cfg, nil)(okHandler()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://caslink.example.com/", nil))
	if w.Header().Get("Content-Security-Policy") != "" || w.Header().Get("Content-Security-Policy-Report-Only") != "" || w.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("disabled CSP/HSTS policy emitted headers: %v", w.Header())
	}
}

func TestSecurityHeadersMiddlewareReadsReloadedPolicy(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"caslink.example.com"}
	initial := cfg.Web.Headers
	var current atomic.Pointer[config.WebHeadersConfig]
	current.Store(&initial)
	middleware := SecurityHeadersMiddlewareForConfig(true, false, "/api/v1", cfg.Server.Tracking, cfg.Web, cfg, &current)
	request := httptest.NewRequest(http.MethodGet, "https://caslink.example.com/", nil)
	response := httptest.NewRecorder()
	middleware(okHandler()).ServeHTTP(response, request)
	if response.Header().Get("Cross-Origin-Embedder-Policy") != "unsafe-none" || response.Header().Get("NEL") == "" {
		t.Fatalf("initial security headers = %v", response.Header())
	}
	updated := initial
	updated.COEP = "require-corp"
	current.Store(&updated)
	response = httptest.NewRecorder()
	middleware(okHandler()).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://caslink.example.com/", nil))
	if response.Header().Get("Cross-Origin-Embedder-Policy") != "require-corp" || response.Header().Get("NEL") == "" || !strings.Contains(response.Header().Get("Reporting-Endpoints"), `nel=`) {
		t.Fatalf("reloaded security headers = %v", response.Header())
	}
}

// TestRateBucketAllow verifies the sliding-window limiter allows up to
// `limit` requests and rejects the next one within the same window.
func TestRateBucketAllow(t *testing.T) {
	b := &rateBucket{}
	for i := 0; i < 3; i++ {
		if !b.allow(3, time.Minute) {
			t.Fatalf("request %d unexpectedly denied", i)
		}
	}
	if b.allow(3, time.Minute) {
		t.Error("4th request within limit=3 should have been denied")
	}
}

// TestRateBucketAllowWindowExpiry verifies old requests are evicted once the
// sliding window has passed, freeing capacity again.
func TestRateBucketAllowWindowExpiry(t *testing.T) {
	b := &rateBucket{}
	window := 50 * time.Millisecond
	if !b.allow(1, window) {
		t.Fatal("first request should be allowed")
	}
	if b.allow(1, window) {
		t.Fatal("second immediate request should be denied")
	}
	time.Sleep(window + 20*time.Millisecond)
	if !b.allow(1, window) {
		t.Error("request after window expiry should be allowed")
	}
}

// TestRateLimiterAllowPerKey verifies buckets are tracked independently per
// key (e.g. per IP+path combination).
func TestRateLimiterAllowPerKey(t *testing.T) {
	rl := &RateLimiter{buckets: make(map[string]*rateBucket)}
	if !rl.Allow("1.2.3.4", 1, time.Minute) {
		t.Fatal("first request for key A should be allowed")
	}
	if rl.Allow("1.2.3.4", 1, time.Minute) {
		t.Error("second request for key A should be denied")
	}
	if !rl.Allow("5.6.7.8", 1, time.Minute) {
		t.Error("first request for distinct key B should be allowed")
	}
}

func TestStrictRateLimitCoversOnlyTokenActions(t *testing.T) {
	for _, test := range []struct {
		method string
		path   string
		want   bool
	}{
		{http.MethodGet, "/api/v1/server/admin/security/tokens", false},
		{http.MethodPost, "/api/v1/server/admin/security/tokens", true},
		{http.MethodPost, "/api/v1/server/admin/security/tokens/42/rotate", true},
		{http.MethodDelete, "/api/v1/server/admin/security/tokens/42", true},
		{http.MethodGet, "/api/v1/users/tokens", false},
		{http.MethodPost, "/api/v1/server/admin/token/restore", true},
	} {
		if got := strictRateLimitAction(test.method, test.path); got != test.want {
			t.Errorf("strictRateLimitAction(%q, %q) = %v, want %v", test.method, test.path, got, test.want)
		}
	}
}

func TestAuthenticationRateLimitUsesIPAndHashedLoginIdentifier(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"username":"Example"}`))
	request.Header.Set("Content-Type", "application/json")
	keys := authRateLimitKeys(request, "auth_login", "192.0.2.4")
	if len(keys) != 2 || keys[0] != "auth_login:ip:192.0.2.4" || strings.Contains(strings.Join(keys, " "), "Example") {
		t.Fatalf("login keys expose or omit identity dimensions: %#v", keys)
	}
	remainder, err := io.ReadAll(request.Body)
	if err != nil || string(remainder) != `{"username":"Example"}` {
		t.Fatalf("rate-limit identity parsing consumed the request body: body=%q err=%v", remainder, err)
	}
}

func TestAuthenticationEndpointLimitsAreFixedAndNotConfigurable(t *testing.T) {
	tests := []struct {
		path    string
		name    string
		limit   int
		seconds int
	}{
		{"/server/auth/login", "auth_login", 5, 900},
		{"/server/auth/password/reset", "auth_password_reset", 3, 3600},
		{"/server/auth/register", "auth_registration", 5, 3600},
	}
	for _, test := range tests {
		name, class, ok := authRateLimitClass(httptest.NewRequest(http.MethodPost, test.path, nil))
		if !ok || name != test.name || class.Requests != test.limit || class.Window != test.seconds {
			t.Errorf("authRateLimitClass(%q) = %q %+v %v", test.path, name, class, ok)
		}
	}
}

func TestAuthenticationEndpointLimitsDoNotThrottlePageLoads(t *testing.T) {
	paths := []string{
		"/server/auth/login",
		"/server/auth/register",
		"/server/auth/password/forgot",
		"/server/auth/password/reset",
		"/server/auth/username/forgot",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			name, _, ok := authRateLimitClass(httptest.NewRequest(http.MethodGet, path, nil))
			if ok {
				t.Fatalf("GET %s received authentication attempt limit %q", path, name)
			}
		})
	}
}

func TestRateLimitClassRecognizesAPIHealthRoute(t *testing.T) {
	policy := config.DefaultConfig().RateLimit
	name, _ := rateLimitClass(httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil), policy)
	if name != "health" {
		t.Fatalf("health route class = %q, want health", name)
	}
}

func TestRateLimitMiddlewareUsesAccountBucketsForSignedSessions(t *testing.T) {
	ctx := context.Background()
	st := newSchemaTestStore(t)
	if err := st.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatalf("initialize app secrets: %v", err)
	}
	auth := service.NewAuthService(st)
	createUser := func(username string) int64 {
		t.Helper()
		result, err := st.UsersDB.ExecContext(ctx,
			`INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`,
			username, username+"@example.test", "test-hash")
		if err != nil {
			t.Fatalf("create user %q: %v", username, err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			t.Fatalf("read user ID for %q: %v", username, err)
		}
		return id
	}
	signedSession := func(kind, id string) string {
		t.Helper()
		value, err := auth.SignSessionCookie(ctx, kind, id)
		if err != nil {
			t.Fatalf("sign %s session cookie: %v", kind, err)
		}
		return value
	}
	createUserSession := func(userID int64) string {
		t.Helper()
		id, err := auth.CreateUserSession(ctx, userID, false)
		if err != nil {
			t.Fatalf("create user session for %d: %v", userID, err)
		}
		return signedSession("user", id)
	}

	firstUserID := createUser("rate-limit-first")
	firstSession := createUserSession(firstUserID)
	secondSession := createUserSession(firstUserID)
	otherUserID := createUser("rate-limit-other")
	otherSession := createUserSession(otherUserID)
	if err := auth.CreatePrimaryAdmin(ctx, "rate-limit-admin", "test-password", "admin@example.test"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	admin, err := auth.GetAdminByUsername(ctx, "rate-limit-admin")
	if err != nil {
		t.Fatalf("load admin: %v", err)
	}
	adminSessionID, err := auth.CreateSession(ctx, admin.ID, false)
	if err != nil {
		t.Fatalf("create admin session: %v", err)
	}
	adminSession := signedSession("admin", adminSessionID)

	tokens := service.NewTokenService(st)
	apiToken, err := tokens.CreateToken(ctx, firstUserID, "user", "rate-limit-test", []string{"read"}, nil)
	if err != nil {
		t.Fatalf("create API token: %v", err)
	}

	limiter := NewRateLimiter()
	policy := config.DefaultConfig().RateLimit
	policy.Read = config.RateLimitClass{Requests: 1, Window: 60}
	policy.GlobalBurst = 100
	limiter.SetPolicy(policy)
	limiter.SetTokenService(tokens, nil)
	limiter.SetSessionIdentityResolver(sessionRateLimitIdentityResolver(auth))
	handler := RateLimitMiddleware(limiter)(okHandler())
	request := func(path, ip, cookieName, cookieValue, bearer string) int {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = net.JoinHostPort(ip, "1234")
		if cookieName != "" {
			req.AddCookie(&http.Cookie{Name: cookieName, Value: cookieValue})
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response.Code
	}

	if got := request("/server/about", "192.0.2.1", "user_session", firstSession, ""); got != http.StatusOK {
		t.Fatalf("first account request status = %d, want 200", got)
	}
	if got := request("/api/v1/urls", "192.0.2.2", "user_session", secondSession, ""); got != http.StatusTooManyRequests {
		t.Fatalf("second session for same account status = %d, want 429", got)
	}
	if got := request("/server/about", "192.0.2.3", "user_session", otherSession, ""); got != http.StatusOK {
		t.Fatalf("different user account status = %d, want 200", got)
	}
	if got := request("/api/v1/urls", "192.0.2.4", "", "", apiToken); got != http.StatusOK {
		t.Fatalf("bearer token for exhausted account status = %d, want independent 200", got)
	}
	if got := request("/server/about", "192.0.2.5", "admin_session", adminSession, ""); got != http.StatusOK {
		t.Fatalf("admin account sharing numeric ID with a user status = %d, want independent 200", got)
	}
}

func TestRateLimitMiddlewareBucketsInvalidAndExpiredSessionsByIP(t *testing.T) {
	ctx := context.Background()
	st := newSchemaTestStore(t)
	if err := st.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatalf("initialize app secrets: %v", err)
	}
	result, err := st.UsersDB.ExecContext(ctx,
		`INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`,
		"rate-limit-expired", "rate-limit-expired@example.test", "test-hash")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("read user ID: %v", err)
	}
	auth := service.NewAuthService(st)
	sessionToken, err := auth.CreateUserSession(ctx, userID, false)
	if err != nil {
		t.Fatalf("create expiring session: %v", err)
	}
	sessionID, err := auth.SessionIDFromCookie(ctx, "user", sessionToken)
	if err != nil {
		t.Fatalf("resolve expiring session: %v", err)
	}
	expiredCookie, err := auth.SignSessionCookie(ctx, "user", sessionToken)
	if err != nil {
		t.Fatalf("sign expiring session: %v", err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE user_sessions SET expires_at=? WHERE id=?`, time.Now().Add(-time.Minute).Unix(), sessionID); err != nil {
		t.Fatalf("expire session: %v", err)
	}

	limiter := NewRateLimiter()
	policy := config.DefaultConfig().RateLimit
	policy.Read = config.RateLimitClass{Requests: 1, Window: 60}
	policy.GlobalBurst = 100
	limiter.SetPolicy(policy)
	limiter.SetSessionIdentityResolver(sessionRateLimitIdentityResolver(auth))
	handler := RateLimitMiddleware(limiter)(okHandler())
	for _, test := range []struct {
		name   string
		ip     string
		cookie string
	}{
		{name: "invalid signature", ip: "198.51.100.1", cookie: "invalid.signature"},
		{name: "expired session", ip: "198.51.100.2", cookie: expiredCookie},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := func(cookie string) int {
				req := httptest.NewRequest(http.MethodGet, "/server/about", nil)
				req.RemoteAddr = net.JoinHostPort(test.ip, "1234")
				if cookie != "" {
					req.AddCookie(&http.Cookie{Name: "user_session", Value: cookie})
				}
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, req)
				return response.Code
			}
			if got := request(test.cookie); got != http.StatusOK {
				t.Fatalf("invalid session request status = %d, want 200", got)
			}
			if got := request(""); got != http.StatusTooManyRequests {
				t.Fatalf("anonymous request from same IP status = %d, want 429 from shared IP bucket", got)
			}
		})
	}
}

func TestRateLimiterFallsBackToLocalCountersWhenRedisIsUnavailable(t *testing.T) {
	base := newSchemaTestStore(t)
	cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: 0, DialTimeout: 100 * time.Millisecond})
	t.Cleanup(func() {
		if err := cache.Close(); err != nil {
			t.Errorf("close test Redis client: %v", err)
		}
	})
	st := store.NewTestClusterStoreFromStore(base, "postgres", "redis", cache)
	limiter := NewRateLimiter()
	limiter.store = st
	window := 24 * time.Hour
	if allowed, _ := limiter.allowWithBackend(context.Background(), "read:test-client", 1, window); !allowed {
		t.Fatal("first local fallback request should be allowed")
	}
	if !st.CacheFallback() {
		t.Fatal("cache outage should be exposed as a local-counter fallback")
	}
	if allowed, _ := limiter.allowWithBackend(context.Background(), "read:test-client", 1, window); allowed {
		t.Fatal("local fallback must continue enforcing configured limits")
	}
}

func TestRateLimiterRestoresLocalCountersAfterRedisFailure(t *testing.T) {
	base := newSchemaTestStore(t)
	newCache := func() *redis.Client {
		cache := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: 0, DialTimeout: 100 * time.Millisecond})
		t.Cleanup(func() {
			if err := cache.Close(); err != nil {
				t.Errorf("close test Redis client: %v", err)
			}
		})
		return cache
	}

	first := NewRateLimiter()
	first.store = store.NewTestClusterStoreFromStore(base, "postgres", "redis", newCache())
	if err := first.StartPersistence(context.Background(), first.store); err != nil {
		t.Fatalf("start first limiter persistence: %v", err)
	}
	key := "read:redis-outage-restart"
	if allowed, _ := first.allowWithBackend(context.Background(), key, 1, time.Minute); !allowed {
		t.Fatal("first local fallback request should be allowed")
	}
	stopContext, cancel := context.WithTimeout(context.Background(), time.Second)
	if err := first.Stop(stopContext); err != nil {
		cancel()
		t.Fatalf("persist local counters during shutdown: %v", err)
	}
	cancel()

	second := NewRateLimiter()
	second.store = store.NewTestClusterStoreFromStore(base, "postgres", "redis", newCache())
	if err := second.StartPersistence(context.Background(), second.store); err != nil {
		t.Fatalf("restore second limiter persistence: %v", err)
	}
	defer func() {
		stopContext, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := second.Stop(stopContext); err != nil {
			t.Errorf("stop second limiter persistence: %v", err)
		}
	}()
	if allowed, _ := second.allowWithBackend(context.Background(), key, 1, time.Minute); allowed {
		t.Fatal("restarted limiter forgot the local fallback counter after Redis failure")
	}
}

func TestRateLimiterSharesCountersAcrossInstancesWithRedis(t *testing.T) {
	address := os.Getenv("CASLINK_TEST_REDIS_ADDR")
	if address == "" {
		t.Skip("CASLINK_TEST_REDIS_ADDR is not configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	limiters := make([]*RateLimiter, 2)
	for i := range limiters {
		cache := redis.NewClient(&redis.Options{Addr: address, MaxRetries: 0})
		t.Cleanup(func() {
			if err := cache.Close(); err != nil {
				t.Errorf("close test Redis client: %v", err)
			}
		})
		if err := cache.Ping(ctx).Err(); err != nil {
			t.Fatalf("connect to test Redis: %v", err)
		}
		base := newSchemaTestStore(t)
		instanceStore := store.NewTestClusterStoreFromStore(base, "postgres", "redis", cache)
		limiters[i] = NewRateLimiter()
		limiters[i].store = instanceStore
	}
	key := fmt.Sprintf("read:shared-instance-test:%d", time.Now().UnixNano())
	if allowed, _ := limiters[0].allowWithBackend(ctx, key, 1, time.Minute); !allowed {
		t.Fatal("first instance should allow the request")
	}
	if allowed, _ := limiters[1].allowWithBackend(ctx, key, 1, time.Minute); allowed {
		t.Fatal("second instance should observe the shared Redis counter")
	}
}

func TestRateLimiterReloadsAndFlushesDurableCounters(t *testing.T) {
	st := newSchemaTestStore(t)
	windowStart := time.Now().UTC().Truncate(time.Minute)
	lastRequest := windowStart.Add(10 * time.Second)
	if err := st.SaveRateLimitCounters(context.Background(), []store.RateLimitCounter{{
		Key: "read:restored", Count: 3, Previous: 1, WindowStart: windowStart, UpdatedAt: lastRequest,
	}}); err != nil {
		t.Fatalf("seed rate-limit counters: %v", err)
	}
	limiter := NewRateLimiter()
	if err := limiter.StartPersistence(context.Background(), st); err != nil {
		t.Fatalf("start persistence: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := limiter.Stop(ctx); err != nil {
			t.Errorf("stop persistence: %v", err)
		}
	}()
	bucket := limiter.bucket("read:restored")
	bucket.mu.Lock()
	count, previous := bucket.currentCount, bucket.previousCount
	bucket.mu.Unlock()
	if count != 3 || previous != 1 {
		t.Fatalf("reloaded counters = current %d previous %d", count, previous)
	}
	if !limiter.Allow("read:restored", 10, time.Minute) {
		t.Fatal("restored counter should remain below the configured limit")
	}
}

func TestRateLimiterGCUsesSharedMaximumWindowHorizon(t *testing.T) {
	limiter := NewRateLimiter()
	now := time.Now().UTC()
	limiter.buckets["active-old-window"] = &rateBucket{
		windowStart: now.Add(-47 * time.Hour), currentCount: 1, lastRequest: now.Add(-3 * time.Hour),
	}
	limiter.buckets["expired-window"] = &rateBucket{
		windowStart: now.Add(-49 * time.Hour), currentCount: 1, lastRequest: now.Add(-49 * time.Hour),
	}
	limiter.gc()
	if _, exists := limiter.buckets["active-old-window"]; !exists {
		t.Fatal("counter inside the shared 48-hour retention horizon was removed")
	}
	if _, exists := limiter.buckets["expired-window"]; exists {
		t.Fatal("counter beyond the shared 48-hour retention horizon was retained")
	}
}

func TestRateLimiterBoundsBucketsAndEvictsLeastRecentlyUsed(t *testing.T) {
	limiter := NewRateLimiter()
	limiter.maxBuckets = 2
	first := limiter.bucket("first")
	first.mu.Lock()
	first.lastAccess = time.Now().Add(-time.Hour)
	first.mu.Unlock()
	second := limiter.bucket("second")
	second.mu.Lock()
	second.lastAccess = time.Now().Add(-30 * time.Minute)
	second.mu.Unlock()
	limiter.bucket("first")
	limiter.bucket("third")
	if len(limiter.buckets) != 2 {
		t.Fatalf("bucket count = %d, want configured bound 2", len(limiter.buckets))
	}
	if _, exists := limiter.buckets["first"]; !exists {
		t.Fatal("least recently used access evicted the recently used bucket")
	}
	if _, exists := limiter.buckets["second"]; exists {
		t.Fatal("least recently used bucket was not evicted")
	}
	if _, exists := limiter.buckets["third"]; !exists {
		t.Fatal("new bucket was not added after eviction")
	}
}

func TestRateLimiterCapsRestoredCountersByRecentUse(t *testing.T) {
	base := newSchemaTestStore(t)
	now := time.Now().UTC()
	counters := []store.RateLimitCounter{
		{Key: "oldest", Count: 1, WindowStart: now.Add(-3 * time.Minute), UpdatedAt: now.Add(-3 * time.Minute)},
		{Key: "middle", Count: 1, WindowStart: now.Add(-2 * time.Minute), UpdatedAt: now.Add(-2 * time.Minute)},
		{Key: "newest", Count: 1, WindowStart: now.Add(-time.Minute), UpdatedAt: now.Add(-time.Minute)},
	}
	if err := base.SaveRateLimitCounters(context.Background(), counters); err != nil {
		t.Fatalf("seed counters: %v", err)
	}
	if err := base.Write(context.Background(), store.ServerRole, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), `INSERT INTO rate_limits(key,count,prev_count,window_start,updated_at) VALUES(?,?,?,?,?)`,
			"expired-recent-update", 5, 0, now.Add(-49*time.Hour).Unix(), now.Unix())
		return err
	}); err != nil {
		t.Fatalf("seed expired counter with recent update: %v", err)
	}
	limiter := NewRateLimiter()
	limiter.maxBuckets = 2
	if err := limiter.StartPersistence(context.Background(), base); err != nil {
		t.Fatalf("start persistence: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := limiter.Stop(ctx); err != nil {
			t.Errorf("stop persistence: %v", err)
		}
	}()
	if len(limiter.buckets) != 2 {
		t.Fatalf("restored bucket count = %d, want cap 2", len(limiter.buckets))
	}
	if _, exists := limiter.buckets["oldest"]; exists {
		t.Fatal("oldest restored counter survived the fixed-size cap")
	}
	if _, exists := limiter.buckets["middle"]; !exists {
		t.Fatal("middle restored counter was unexpectedly evicted")
	}
	if _, exists := limiter.buckets["newest"]; !exists {
		t.Fatal("newest restored counter was unexpectedly evicted")
	}
}

// TestRateLimitMiddlewareReadClassAppliesToGET verifies GET requests use the
// configured read class.
func TestRateLimitMiddlewareReadClassAppliesToGET(t *testing.T) {
	rl := NewRateLimiter()
	policy := config.DefaultConfig().RateLimit
	policy.Read = config.RateLimitClass{Requests: 2, Window: 60}
	rl.SetPolicy(policy)
	mw := RateLimitMiddleware(rl)
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/urls", nil)
		w := httptest.NewRecorder()
		mw(okHandler()).ServeHTTP(w, req)
		want := http.StatusOK
		if i == 2 {
			want = http.StatusTooManyRequests
		}
		if w.Code != want {
			t.Fatalf("GET request %d: status = %d, want %d", i, w.Code, want)
		}
	}
}

func TestRateLimitMiddlewareActiveRequestLimitRejectsWithoutQueueAndReleasesSlot(t *testing.T) {
	limiter := NewRateLimiter()
	limiter.SetMaxActiveRequests(1)
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()
	var handlerCalls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		handlerCalls.Add(1)
		started <- struct{}{}
		<-release
		w.WriteHeader(http.StatusNoContent)
	})
	middleware := RateLimitMiddleware(limiter)(handler)
	request := func() *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
		return response
	}
	firstResponse := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstResponse <- request() }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first request did not enter the handler")
	}

	secondResponse := make(chan *httptest.ResponseRecorder, 1)
	go func() { secondResponse <- request() }()
	select {
	case response := <-secondResponse:
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("request at capacity status = %d, want 503", response.Code)
		}
		if got := response.Header().Get("Retry-After"); got != "1" {
			t.Fatalf("Retry-After = %q, want 1", got)
		}
	case <-started:
		releaseAll()
		t.Fatal("request at capacity entered the handler instead of being rejected")
	case <-time.After(2 * time.Second):
		releaseAll()
		t.Fatal("request at capacity did not return promptly")
	}
	if got := handlerCalls.Load(); got != 1 {
		t.Fatalf("handler calls while the first request is active = %d, want 1", got)
	}

	releaseAll()
	select {
	case response := <-firstResponse:
		if response.Code != http.StatusNoContent {
			t.Fatalf("first request status = %d, want 204", response.Code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first request did not finish after release")
	}
	if response := request(); response.Code != http.StatusNoContent {
		t.Fatalf("request after slot release status = %d, want 204", response.Code)
	}
}

func TestRateLimitMiddlewareActiveRequestLimitCapsConcurrentHandlers(t *testing.T) {
	const limit = 3
	const overflowCount = 12
	limiter := NewRateLimiter()
	limiter.SetMaxActiveRequests(limit)
	started := make(chan struct{}, limit+overflowCount)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()
	var active atomic.Int32
	var peak atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		current := active.Add(1)
		for observed := peak.Load(); current > observed; observed = peak.Load() {
			if peak.CompareAndSwap(observed, current) {
				break
			}
		}
		started <- struct{}{}
		<-release
		active.Add(-1)
		w.WriteHeader(http.StatusNoContent)
	})
	middleware := RateLimitMiddleware(limiter)(handler)
	request := func() int {
		response := httptest.NewRecorder()
		middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
		return response.Code
	}
	acceptedResponses := make(chan int, limit)
	for range limit {
		go func() { acceptedResponses <- request() }()
	}
	for range limit {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("request did not enter an available handler slot")
		}
	}

	rejectedResponses := make(chan *httptest.ResponseRecorder, overflowCount)
	for range overflowCount {
		go func() {
			response := httptest.NewRecorder()
			middleware.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
			rejectedResponses <- response
		}()
	}
	for index := range overflowCount {
		select {
		case response := <-rejectedResponses:
			if response.Code != http.StatusServiceUnavailable {
				releaseAll()
				t.Fatalf("overflow request %d status = %d, want 503", index+1, response.Code)
			}
			if got := response.Header().Get("Retry-After"); got != "1" {
				releaseAll()
				t.Fatalf("overflow request %d Retry-After = %q, want 1", index+1, got)
			}
		case <-time.After(2 * time.Second):
			releaseAll()
			t.Fatalf("overflow request %d waited instead of returning 503", index+1)
		}
	}
	if got := active.Load(); got != limit {
		t.Fatalf("active handlers before release = %d, want %d", got, limit)
	}
	if got := peak.Load(); got != limit {
		t.Fatalf("peak concurrent handlers = %d, want exactly %d", got, limit)
	}

	releaseAll()
	for range limit {
		select {
		case status := <-acceptedResponses:
			if status != http.StatusNoContent {
				t.Errorf("accepted request status = %d, want 204", status)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("accepted request did not finish after release")
		}
	}
	if got := active.Load(); got != 0 {
		t.Fatalf("active handlers after release = %d, want 0", got)
	}
	if status := request(); status != http.StatusNoContent {
		t.Fatalf("request after all slots released status = %d, want 204", status)
	}
}

func TestAllowlistedRequestBypassesRateLimitsButStillRunsAuthentication(t *testing.T) {
	st := newSchemaTestStore(t)
	if _, err := st.ServerDB.Exec(`INSERT INTO security_allowlist (cidr,description,added_at,added_by) VALUES (?,?,?,?)`, "198.51.100.15/32", "monitor", time.Now().UTC().Format(time.RFC3339Nano), "test"); err != nil {
		t.Fatalf("store trusted IP allowlist: %v", err)
	}
	serverConfig := config.DefaultConfig()
	serverConfig.Security.Allowlist = []config.AllowlistConfigEntry{{CIDR: "192.0.2.0/24"}}
	server := &Server{store: st, config: serverConfig}
	limiter := NewRateLimiter()
	policy := config.DefaultConfig().RateLimit
	policy.Read = config.RateLimitClass{Requests: 1, Window: 60}
	limiter.SetPolicy(policy)
	auth := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "authentication required", http.StatusUnauthorized)
	})
	handler := server.allowlistMiddleware(RateLimitMiddleware(limiter)(auth))
	for i := 0; i < 3; i++ {
		request := httptest.NewRequest(http.MethodGet, "/users", nil)
		request.RemoteAddr = "192.0.2.14:1234"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("allowlisted request %d status = %d, want authentication's %d", i+1, response.Code, http.StatusUnauthorized)
		}
	}
	for i := 0; i < 3; i++ {
		request := httptest.NewRequest(http.MethodGet, "/users", nil)
		request.RemoteAddr = "198.51.100.15:1234"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("database-allowlisted request %d status = %d, want authentication's %d", i+1, response.Code, http.StatusUnauthorized)
		}
	}
	for i, want := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
		request := httptest.NewRequest(http.MethodGet, "/users", nil)
		request.RemoteAddr = "198.51.100.22:1234"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("non-allowlisted request %d status = %d, want %d", i+1, response.Code, want)
		}
	}
}

// TestRateLimitMiddlewareLoginPathLimited verifies POST /server/auth/login
// is limited to 5 requests, with the 6th returning 429 and the canonical
// RATE_LIMITED error envelope.
func TestRateLimitMiddlewareLoginPathLimited(t *testing.T) {
	rl := NewRateLimiter()
	mw := RateLimitMiddleware(rl)
	var last *httptest.ResponseRecorder
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodPost, "/server/auth/login", nil)
		req.RemoteAddr = "9.9.9.9:1234"
		w := httptest.NewRecorder()
		mw(okHandler()).ServeHTTP(w, req)
		last = w
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("6th login attempt: status = %d, want 429", last.Code)
	}
	var envelope struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(last.Body.Bytes(), &envelope); err != nil || envelope.Error != "RATE_LIMITED" {
		t.Errorf("body = %q, want RATE_LIMITED envelope (decode error: %v)", last.Body.String(), err)
	}
	if envelope.Message != "Too many requests" {
		t.Errorf("message = %q, want canonical rate-limit message", envelope.Message)
	}
	retryAfter, err := strconv.Atoi(last.Header().Get("Retry-After"))
	if err != nil || retryAfter < 1 || retryAfter > 900 {
		t.Errorf("Retry-After = %q, want seconds from 1 through 900", last.Header().Get("Retry-After"))
	}
}

func TestRateLimitMiddlewareClusterJoinUsesAuthenticationLimit(t *testing.T) {
	rl := NewRateLimiter()
	mw := RateLimitMiddleware(rl)
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/admin/nodes/join", nil)
		req.RemoteAddr = "192.0.2.40:1234"
		w := httptest.NewRecorder()
		mw(okHandler()).ServeHTTP(w, req)
		want := http.StatusOK
		if i == 5 {
			want = http.StatusTooManyRequests
		}
		if w.Code != want {
			t.Fatalf("cluster join request %d: status = %d, want %d", i+1, w.Code, want)
		}
	}
}

func TestRateLimitMiddlewareSetupSharesBucketAcrossWizardSteps(t *testing.T) {
	rl := NewRateLimiter()
	mw := RateLimitMiddleware(rl)
	paths := []string{
		"/server/admin/setup",
		"/api/v1/server/admin/setup/verify",
		"/api/v1/server/admin/setup/account",
		"/api/v1/server/admin/setup/token",
		"/api/v1/server/admin/setup/config",
		"/api/v1/server/admin/setup/security",
		"/api/v1/server/admin/steward/profile/security/totp/setup",
		"/api/v1/server/admin/steward/profile/security/totp/verify",
		"/api/v1/server/admin/steward/profile/security/recovery-keys/ack",
		"/api/v1/server/admin/setup/services",
		"/api/v1/server/admin/setup/complete",
	}
	for index, path := range paths[:10] {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.RemoteAddr = "9.9.9.9:1234"
		w := httptest.NewRecorder()
		mw(okHandler()).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("wizard step %d (%s): status = %d, want 200", index+1, path, w.Code)
		}
	}
	blocked := httptest.NewRequest(http.MethodPost, "/server/admin/setup", nil)
	blocked.RemoteAddr = "9.9.9.9:1234"
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, blocked)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("11th setup write: status = %d, want 429", w.Code)
	}
}

func TestRateLimitMiddlewareAcceptsValidSetupBearerAcrossWizardSteps(t *testing.T) {
	rl := NewRateLimiter()
	rl.SetSetupTokenValidator(func(token string) bool { return token == "setup-token" })
	mw := RateLimitMiddleware(rl)
	paths := []string{
		"/api/v1/server/admin/setup/verify",
		"/api/v1/server/admin/setup/account",
		"/api/v1/server/admin/setup/token",
		"/api/v1/server/admin/setup/config",
		"/api/v1/server/admin/setup/security",
		"/api/v1/server/admin/setup/services",
		"/api/v1/server/admin/setup/complete",
	}
	for index := 0; index < 10; index++ {
		req := httptest.NewRequest(http.MethodPost, paths[index%len(paths)], nil)
		req.Header.Set("Authorization", "Bearer setup-token")
		req.RemoteAddr = "192.0.2.51:1234"
		w := httptest.NewRecorder()
		mw(okHandler()).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("valid setup request %d: status = %d, want 200", index+1, w.Code)
		}
	}
	blocked := httptest.NewRequest(http.MethodPost, paths[0], nil)
	blocked.Header.Set("Authorization", "Bearer setup-token")
	blocked.RemoteAddr = "192.0.2.51:1234"
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, blocked)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("11th setup request: status = %d, want 429 from the write limit", w.Code)
	}
}

// TestRateLimitMiddlewareUnmatchedPathBypasses verifies a POST to a path not
// matching login/register/password/2fa is never rate-limited.
func TestRateLimitMiddlewareWriteClassAppliesToEveryWrite(t *testing.T) {
	rl := NewRateLimiter()
	mw := RateLimitMiddleware(rl)
	for i := 0; i < 11; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/urls", nil)
		req.RemoteAddr = "9.9.9.9:1234"
		w := httptest.NewRecorder()
		mw(okHandler()).ServeHTTP(w, req)
		want := http.StatusOK
		if i == 10 {
			want = http.StatusTooManyRequests
		}
		if w.Code != want {
			t.Fatalf("request %d: status = %d, want %d", i, w.Code, want)
		}
	}
}

// TestRateLimitMiddlewareDomainAddLimited verifies POST .../domains (add a
// custom domain, PART 36) is limited to 10 per hour, 11th returns 429.
func TestRateLimitMiddlewareDomainAddLimited(t *testing.T) {
	rl := NewRateLimiter()
	mw := RateLimitMiddleware(rl)
	var last *httptest.ResponseRecorder
	for i := 0; i < 11; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains", nil)
		req.RemoteAddr = "9.9.9.9:1234"
		w := httptest.NewRecorder()
		mw(okHandler()).ServeHTTP(w, req)
		last = w
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("11th domain add: status = %d, want 429", last.Code)
	}
}

// TestRateLimitMiddlewareDomainVerifySharesBucketAcrossDomains verifies that
// verify attempts against DIFFERENT domain strings from one IP share a single
// bucket (per-IP-per-rule key), so an attacker cannot sidestep the 15/hour
// verify limit by cycling distinct domains. Each verify triggers an outbound
// DNS TXT lookup, so this shared-bucket behavior is the abuse guard.
func TestRateLimitMiddlewareDomainVerifySharesBucketAcrossDomains(t *testing.T) {
	rl := NewRateLimiter()
	mw := RateLimitMiddleware(rl)
	var last *httptest.ResponseRecorder
	for i := 0; i < 11; i++ {
		// A distinct domain each iteration — the bucket must still be shared.
		path := fmt.Sprintf("/api/v1/users/domains/d%d.caslink.test/verify", i)
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.RemoteAddr = "9.9.9.9:1234"
		w := httptest.NewRecorder()
		mw(okHandler()).ServeHTTP(w, req)
		last = w
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("11th verify (distinct domains): status = %d, want 429 (shared client write bucket)", last.Code)
	}
}

// TestRateLimitMiddlewareDomainNamedLikeLoginNotMisclassified guards the switch
// ordering: a domain literally named "login.caslink.test" must be treated as a
// domain operation (10/hour add), not the stricter 5/15min login rule that a
// naive substring match on "/login" would otherwise select.
func TestRateLimitMiddlewareDomainNamedLikeLoginNotMisclassified(t *testing.T) {
	rl := NewRateLimiter()
	mw := RateLimitMiddleware(rl)
	// The add rule allows 10; if it were misclassified as "login" it would
	// block after 5. Send 6 and require all 6 to pass.
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains", nil)
		req.RemoteAddr = "7.7.7.7:1234"
		w := httptest.NewRecorder()
		mw(okHandler()).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("add request %d: status = %d, want 200 (domain_add rule, not login)", i, w.Code)
		}
	}
	// A verify against a domain named like a login endpoint must classify as
	// domain_verify (15/hour), not login (5/15min): 6 must all pass.
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/users/domains/login.caslink.test/verify", nil)
		req.RemoteAddr = "8.8.8.8:1234"
		w := httptest.NewRecorder()
		mw(okHandler()).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("verify request %d: status = %d, want 200 (domain_verify rule, not login)", i, w.Code)
		}
	}
}

// TestRealIP covers normalization of the already-resolved remote address.
func TestRealIP(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		want       string
	}{
		{"port removed", "4.4.4.4:80", "4.4.4.4"},
		{"mapped IPv4 normalized", "[::ffff:192.0.2.1]:443", "192.0.2.1"},
		{"invalid address rejected", "no-port-here", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tt.remoteAddr
			if got := realIP(req); got != tt.want {
				t.Errorf("realIP() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRealIPMiddlewarePreservesPeerAndStripsUntrustedHeaders(t *testing.T) {
	resolver := config.NewTrustedProxyResolver(nil)
	var trustedSeen, untrustedSeen bool
	handler := realIPMiddleware(resolver, "auto")(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if config.OriginalPeer(r) == "10.0.0.2:8080" && config.IsTrustedRequest(r) && r.RemoteAddr == "203.0.113.4" {
			trustedSeen = true
		}
		if config.OriginalPeer(r) == "8.8.8.8:8080" && !config.IsTrustedRequest(r) && r.Header.Get("X-Forwarded-Prefix") == "" && r.Header.Get("X-Forwarded-Host") == "" {
			untrustedSeen = true
		}
	}))

	trusted := httptest.NewRequest(http.MethodGet, "/", nil)
	trusted.RemoteAddr = "10.0.0.2:8080"
	trusted.Header.Set("X-Forwarded-For", "203.0.113.4")
	handler.ServeHTTP(httptest.NewRecorder(), trusted)

	untrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	untrusted.RemoteAddr = "8.8.8.8:8080"
	untrusted.Header.Set("X-Forwarded-Prefix", "/attacker")
	untrusted.Header.Set("X-Forwarded-Host", "attacker.test")
	handler.ServeHTTP(httptest.NewRecorder(), untrusted)
	if !trustedSeen || !untrustedSeen {
		t.Fatalf("trusted context observed=%t, untrusted context observed=%t", trustedSeen, untrustedSeen)
	}
}

func TestRealIPMiddlewareUsesUpdatedProxyHeaderImmediately(t *testing.T) {
	resolver := config.NewTrustedProxyResolver(nil)
	handler := realIPMiddleware(resolver, "auto")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("resolved-client", r.RemoteAddr)
	}))
	resolver.UpdateClientIPHeader("X-Real-IP")
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "10.0.0.1:8080"
	request.Header.Set("X-Forwarded-For", "203.0.113.10")
	request.Header.Set("X-Real-IP", "203.0.113.11")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := response.Header().Get("resolved-client"); got != "203.0.113.11" {
		t.Fatalf("resolved client IP = %q, want 203.0.113.11", got)
	}
}

func TestCustomDomainMiddlewareRejectsUnknownHostAndPreservesAcceptedHost(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Domains = []string{"primary.example.com"}
	middleware := CustomDomainMiddleware(nil, cfg)
	handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		if got := config.RequestFQDNConfigured(r, cfg); got != "primary.example.com" {
			t.Errorf("resolved request host = %q, want primary.example.com", got)
		}
	}))

	primary := httptest.NewRequest(http.MethodGet, "/", nil)
	primary.Host = "primary.example.com"
	primaryResponse := httptest.NewRecorder()
	handler.ServeHTTP(primaryResponse, primary)
	if primaryResponse.Code != http.StatusNoContent {
		t.Fatalf("primary host status = %d, want %d", primaryResponse.Code, http.StatusNoContent)
	}

	unknown := httptest.NewRequest(http.MethodGet, "/", nil)
	unknown.Host = "attacker.example"
	unknownResponse := httptest.NewRecorder()
	handler.ServeHTTP(unknownResponse, unknown)
	if unknownResponse.Code != http.StatusNotFound {
		t.Fatalf("unknown host status = %d, want %d", unknownResponse.Code, http.StatusNotFound)
	}
}

func TestBaseURLPathMiddleware(t *testing.T) {
	var got string
	handler := baseURLPathMiddleware("/mount")(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.URL.Path }))
	for input, want := range map[string]string{"/mount": "/", "/mount/": "/", "/mount/api/v1": "/api/v1", "/mounted": "/mounted"} {
		req := httptest.NewRequest(http.MethodGet, input, nil)
		handler.ServeHTTP(httptest.NewRecorder(), req)
		if got != want {
			t.Errorf("path %q became %q, want %q", input, got, want)
		}
	}
}

func TestBaseURLPathMiddlewarePrefixesRedirects(t *testing.T) {
	handler := baseURLPathMiddleware("/mount")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/users/dashboard?welcome=1", http.StatusSeeOther)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/mount/", nil))
	if got, want := response.Header().Get("Location"), "/mount/users/dashboard?welcome=1"; got != want {
		t.Fatalf("redirect Location = %q, want %q", got, want)
	}
}

// TestCSRFMiddlewareExemptPaths verifies /.well-known/* and healthz routes
// bypass CSRF validation entirely, even on unsafe methods with no token.
func TestCSRFMiddlewareExemptPaths(t *testing.T) {
	mw := CSRFMiddleware("/api/v1")
	paths := []string{"/.well-known/security.txt", "/server/healthz", "/api/v1/server/healthz"}
	for _, p := range paths {
		req := httptest.NewRequest(http.MethodPost, p, nil)
		w := httptest.NewRecorder()
		mw(okHandler()).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("path %q: status = %d, want 200 (exempt)", p, w.Code)
		}
	}
}

// TestCSRFMiddlewareSafeMethodSetsCookie verifies a GET request passes
// through and receives a csrf_token cookie when none was present.
func TestCSRFMiddlewareSafeMethodSetsCookie(t *testing.T) {
	mw := CSRFMiddleware("/api/v1")
	req := httptest.NewRequest(http.MethodGet, "/users/settings", nil)
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	found := false
	for _, c := range w.Result().Cookies() {
		if c.Name == csrfCookieName && c.Value != "" {
			found = true
		}
	}
	if !found {
		t.Error("expected csrf_token cookie to be set on safe-method request")
	}
	if cookie, err := req.Cookie(csrfCookieName); err != nil || cookie.Value == "" {
		t.Error("expected issued CSRF token to be available to the rendering handler")
	}
}

func TestCSRFMiddlewareSignsAndChecksPersistedTokens(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx := context.Background()
	if err := st.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	issuedKey, _, err := st.CSRFTokenSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	mw := CSRFMiddlewareWithSecrets("/api/v1", nil, st, nil)
	get := httptest.NewRequest(http.MethodGet, "http://caslink.test/server/contact", nil)
	getResponse := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(getResponse, get)
	cookies := getResponse.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != csrfCookieName || !validCSRFToken(cookies[0].Value, issuedKey, nil) {
		t.Fatalf("GET did not issue a valid signed token: %+v", cookies)
	}
	token := cookies[0].Value
	if err := st.RotateCSRFTokenSecret(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	currentKey, previousKey, err := st.CSRFTokenSecrets(ctx)
	if err != nil || !validCSRFToken(token, currentKey, previousKey) {
		t.Fatalf("previous-key token invalid after rotation: %v", err)
	}
	post := httptest.NewRequest(http.MethodPost, "http://caslink.test/server/contact", nil)
	post.Header.Set("Origin", "http://caslink.test")
	post.AddCookie(cookies[0])
	post.Header.Set(csrfHeaderName, token)
	postResponse := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(postResponse, post)
	if postResponse.Code != http.StatusOK {
		t.Fatalf("previous-key token status=%d, want 200", postResponse.Code)
	}
	tamperedLast := "0"
	if token[len(token)-1] == '0' {
		tamperedLast = "1"
	}
	tampered := token[:len(token)-1] + tamperedLast
	badPost := httptest.NewRequest(http.MethodPost, "http://caslink.test/server/contact", nil)
	badPost.Header.Set("Origin", "http://caslink.test")
	badPost.AddCookie(&http.Cookie{Name: csrfCookieName, Value: tampered})
	badPost.Header.Set(csrfHeaderName, tampered)
	badResponse := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(badResponse, badPost)
	if badResponse.Code != http.StatusForbidden {
		t.Fatalf("tampered signed token status=%d, want 403", badResponse.Code)
	}
}

func TestCSRFMiddlewareRotatesTokenAfterLoginPost(t *testing.T) {
	mw := CSRFMiddleware("/api/v1")
	get := httptest.NewRequest(http.MethodGet, "/server/auth/login", nil)
	getResponse := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(getResponse, get)
	issued := getResponse.Result().Cookies()[0]
	post := httptest.NewRequest(http.MethodPost, "/server/auth/login", nil)
	post.Header.Set("Origin", "http://example.com")
	post.AddCookie(issued)
	post.Header.Set(csrfHeaderName, issued.Value)
	postResponse := httptest.NewRecorder()
	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current, err := r.Cookie(csrfCookieName)
		if err != nil || current.Value == issued.Value || !validCSRFToken(current.Value, csrfFallbackSecret, nil) {
			t.Errorf("login handler received unrotated CSRF token: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(postResponse, post)
	if postResponse.Code != http.StatusOK {
		t.Fatalf("login POST status=%d, want 200", postResponse.Code)
	}
	rotated := postResponse.Result().Cookies()
	if len(rotated) != 1 || rotated[0].Name != csrfCookieName || rotated[0].Value == issued.Value {
		t.Fatalf("login POST did not set a rotated token: %+v", rotated)
	}
}

// TestCSRFMiddlewareBearerExempt verifies a POST with a Bearer Authorization
// header bypasses cookie CSRF validation.
func TestCSRFMiddlewareBearerExempt(t *testing.T) {
	mw := CSRFMiddleware("/api/v1")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/urls", nil)
	req.Header.Set("Authorization", "Bearer sometoken")
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (bearer-exempt)", w.Code)
	}
}

// TestCSRFMiddlewareMissingCookieRejected verifies an unsafe-method request
// with no csrf_token cookie at all is rejected with 403.
func csrfTestToken(t *testing.T) string {
	t.Helper()
	token, err := newCSRFToken(csrfFallbackSecret)
	if err != nil {
		t.Fatalf("generate CSRF test token: %v", err)
	}
	return token
}

func TestCSRFMiddlewareMissingCookieRejected(t *testing.T) {
	mw := CSRFMiddleware("/api/v1")
	req := httptest.NewRequest(http.MethodPost, "/users/settings", nil)
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
	var envelope struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil || envelope.Error != "CSRF_FAILED" || envelope.Message != "CSRF token validation failed" {
		t.Errorf("body = %q, want canonical CSRF_FAILED envelope (decode error: %v)", w.Body.String(), err)
	}
}

func TestCSRFMiddlewareLogsFailureWithoutTokenValues(t *testing.T) {
	logDir := t.TempDir()
	securityLogger, err := logger.New(logDir, true)
	if err != nil {
		t.Fatalf("create security logger: %v", err)
	}
	t.Cleanup(securityLogger.Close)

	req := httptest.NewRequest(http.MethodPost, "/server/consent", nil)
	req.Header.Set("Origin", "http://example.com")
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "secret-cookie-token"})
	mw := CSRFMiddleware("/api/v1", securityLogger)
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)
	var envelope struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); w.Code != http.StatusForbidden || err != nil || envelope.Error != "CSRF_FAILED" {
		t.Fatalf("status=%d body=%s, want CSRF_FAILED 403 (decode error: %v)", w.Code, w.Body.String(), err)
	}
	logBytes, err := os.ReadFile(filepath.Join(logDir, "security.log"))
	if err != nil {
		t.Fatalf("read security log: %v", err)
	}
	logLine := string(logBytes)
	if !strings.Contains(logLine, "security.csrf_failure") || !strings.Contains(logLine, `endpoint="/server/consent"`) || !strings.Contains(logLine, `reason="missing_submitted_token"`) {
		t.Errorf("security log missing CSRF failure details: %s", logLine)
	}
	if strings.Contains(logLine, "secret-cookie-token") {
		t.Error("security log must not contain CSRF token values")
	}
}

// TestCSRFMiddlewareMismatchedTokenRejected verifies a cookie present but a
// mismatched (or missing) submitted token is rejected.
func TestCSRFMiddlewareMismatchedTokenRejected(t *testing.T) {
	mw := CSRFMiddleware("/api/v1")
	req := httptest.NewRequest(http.MethodPost, "/users/settings", nil)
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "cookie-value"})
	req.Header.Set(csrfHeaderName, "different-value")
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
}

// TestCSRFMiddlewareMatchingHeaderTokenAccepted verifies a matching cookie +
// X-CSRF-Token header pair is accepted.
func TestCSRFMiddlewareMatchingHeaderTokenAccepted(t *testing.T) {
	mw := CSRFMiddleware("/api/v1")
	req := httptest.NewRequest(http.MethodPost, "/users/settings", nil)
	req.Header.Set("Origin", "http://example.com")
	token := csrfTestToken(t)
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	req.Header.Set(csrfHeaderName, token)
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (matching token accepted)", w.Code)
	}
}

// TestCSRFMiddlewareMatchingFormFieldAccepted verifies the form-field
// fallback (csrf_token) is used when no X-CSRF-Token header is present.
func TestCSRFMiddlewareMatchingFormFieldAccepted(t *testing.T) {
	mw := CSRFMiddleware("/api/v1")
	token := csrfTestToken(t)
	req := httptest.NewRequest(http.MethodPost, "/users/settings", strings.NewReader(csrfFormField+"="+url.QueryEscape(token)))
	req.Header.Set("Origin", "http://example.com")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (matching form field accepted via query)", w.Code)
	}
}

func TestCSRFMiddlewareDoesNotAcceptQueryToken(t *testing.T) {
	mw := CSRFMiddleware("/api/v1")
	token := csrfTestToken(t)
	req := httptest.NewRequest(http.MethodPost, "/users/settings?"+csrfFormField+"="+url.QueryEscape(token), nil)
	req.Header.Set("Origin", "http://example.com")
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("query CSRF token status = %d, want 403", w.Code)
	}
}

func TestCSRFMiddlewareConfiguredScopeAndOrigin(t *testing.T) {
	newRequest := func(path string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://caslink.example.com"+path, nil)
		req.Host = "caslink.example.com"
		req.Header.Set("Origin", "http://caslink.example.com")
		return req
	}
	t.Run("same-origin strict session bypasses token", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Server.Domains = []string{"caslink.example.com"}
		req := newRequest("/users/settings")
		req.AddCookie(&http.Cookie{Name: "user_session", Value: "session"})
		w := httptest.NewRecorder()
		CSRFMiddlewareWithConfig("/api/v1", cfg)(okHandler()).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("same-origin session status = %d, want 200", w.Code)
		}
	})
	t.Run("trusted proxy origin resolves to the public host", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Server.Domains = []string{"caslink.example.com"}
		req := httptest.NewRequest(http.MethodPost, "http://backend.internal/users/settings", nil)
		req.Header.Set("Origin", "https://caslink.example.com")
		req.Header.Set("X-Forwarded-Host", "caslink.example.com")
		req.Header.Set("X-Forwarded-Proto", "https")
		req = req.WithContext(config.WithTrustedProxy(req.Context(), true))
		req.AddCookie(&http.Cookie{Name: "user_session", Value: "session"})
		w := httptest.NewRecorder()
		CSRFMiddlewareWithConfig("/api/v1", cfg)(okHandler()).ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("trusted-proxy same-origin session status = %d, want 200", w.Code)
		}
	})
	t.Run("cross-origin request requires the double-submit token", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Server.Domains = []string{"caslink.example.com"}
		req := newRequest("/users/settings")
		req.Header.Set("Origin", "http://attacker.test")
		w := httptest.NewRecorder()
		CSRFMiddlewareWithConfig("/api/v1", cfg)(okHandler()).ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("cross-origin request status = %d, want 403", w.Code)
		}
	})
	t.Run("disabled middleware bypasses validation", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Server.CSRF.Enabled = false
		w := httptest.NewRecorder()
		CSRFMiddlewareWithConfig("/api/v1", cfg)(okHandler()).ServeHTTP(w, newRequest("/users/settings"))
		if w.Code != http.StatusOK {
			t.Fatalf("disabled CSRF status = %d, want 200", w.Code)
		}
	})
	t.Run("backend paths never receive CSRF", func(t *testing.T) {
		cfg := config.DefaultConfig()
		w := httptest.NewRecorder()
		CSRFMiddlewareWithConfig("/api/v1", cfg)(okHandler()).ServeHTTP(w, newRequest("/api/v1/users/settings"))
		if w.Code != http.StatusOK {
			t.Fatalf("backend status = %d, want 200", w.Code)
		}
	})
	t.Run("configured exempt path bypasses validation", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Server.CSRF.ExemptPaths = []string{"/server/oauth/*"}
		w := httptest.NewRecorder()
		CSRFMiddlewareWithConfig("/api/v1", cfg)(okHandler()).ServeHTTP(w, newRequest("/server/oauth/callback"))
		if w.Code != http.StatusOK {
			t.Fatalf("exempt path status = %d, want 200", w.Code)
		}
	})
	t.Run("secure cookie setting is honored", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Server.CSRF.Secure = "true"
		w := httptest.NewRecorder()
		CSRFMiddlewareWithConfig("/api/v1", cfg)(okHandler()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://caslink.test/", nil))
		cookies := w.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != csrfCookieName || !cookies[0].Secure {
			t.Fatalf("csrf cookie = %+v, want Secure cookie", cookies)
		}
	})
}

func TestCSRFMiddlewareSetupTokenEntryIsOnlySetupExemption(t *testing.T) {
	cfg := config.DefaultConfig()
	for _, path := range []string{"/server/admin/setup", "/server/admin/setup/account"} {
		req := httptest.NewRequest(http.MethodPost, "http://caslink.example.com"+path, nil)
		w := httptest.NewRecorder()
		CSRFMiddlewareWithConfig("/api/v1", cfg)(okHandler()).ServeHTTP(w, req)
		if path == "/server/admin/setup" && w.Code != http.StatusOK {
			t.Fatalf("initial setup token post status = %d, want 200", w.Code)
		}
		if path != "/server/admin/setup" && w.Code != http.StatusForbidden {
			t.Fatalf("later setup action status = %d, want 403 without a CSRF token", w.Code)
		}
	}
}

// TestEnsureCSRFCookieNoOpWhenPresent verifies ensureCSRFCookie does not
// overwrite an already-present, non-empty cookie.
func TestEnsureCSRFCookieNoOpWhenPresent(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfTestToken(t)})
	w := httptest.NewRecorder()
	ensureCSRFCookie(w, req)

	if len(w.Result().Cookies()) != 0 {
		t.Errorf("expected no Set-Cookie when a valid cookie already exists, got %v", w.Result().Cookies())
	}
}

// TestUserAuthMiddlewareNoCookieRedirects verifies a missing user_session
// cookie redirects to the login page without touching the auth service.
func TestUserAuthMiddlewareNoCookieRedirects(t *testing.T) {
	mw := UserAuthMiddleware(nil)
	req := httptest.NewRequest(http.MethodGet, "/users/dashboard", nil)
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/server/auth/login" {
		t.Errorf("Location = %q, want /server/auth/login", loc)
	}
}

// TestUserAuthMiddlewareInvalidSessionRedirects verifies an invalid session
// cookie value (rejected by a real AuthService/store) also redirects.
func TestUserAuthMiddlewareInvalidSessionRedirects(t *testing.T) {
	st := newSchemaTestStore(t)
	authService := service.NewAuthService(st)
	mw := UserAuthMiddleware(authService)

	req := httptest.NewRequest(http.MethodGet, "/users/dashboard", nil)
	req.AddCookie(&http.Cookie{Name: "user_session", Value: "does-not-exist"})
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/server/auth/login?session_expired=1" {
		t.Fatalf("Location = %q, want login with session-expired signal", loc)
	}
}

func TestOptionalUserAuthAllowsGuestsAndInvalidSessions(t *testing.T) {
	authService := service.NewAuthService(newSchemaTestStore(t))
	handler := OptionalUserAuthMiddleware(authService)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := GetUserFromContext(r.Context()); ok {
			t.Error("guest request unexpectedly received an authenticated user")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, sessionID := range []string{"", "expired-session"} {
		req := httptest.NewRequest(http.MethodPost, "/urls", nil)
		if sessionID != "" {
			req.AddCookie(&http.Cookie{Name: authService.SessionCookieName("user"), Value: sessionID})
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent {
			t.Errorf("session %q status = %d, want 204", sessionID, w.Code)
		}
	}
}

func TestOptionalUserAuthAttachesValidSessionAndRestrictsPasswordChangeSession(t *testing.T) {
	st := newSchemaTestStore(t)
	result, err := st.UsersDB.Exec(`INSERT INTO users(username,email,password_hash,must_change_password) VALUES(?,?,?,0)`, "optional-user", "optional@example.test", "unused-test-hash")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	authService := service.NewAuthService(st)
	sessionID, err := authService.CreateUserSession(t.Context(), userID, false)
	if err != nil {
		t.Fatal(err)
	}
	var gotUser *service.User
	handler := OptionalUserAuthMiddleware(authService)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, _ = GetUserFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodPost, "/urls", nil)
	req.AddCookie(&http.Cookie{Name: authService.SessionCookieName("user"), Value: sessionID})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent || gotUser == nil || gotUser.ID != userID {
		t.Fatalf("valid session response = %d, user = %+v", w.Code, gotUser)
	}

	if _, err := st.UsersDB.Exec(`UPDATE users SET must_change_password = 1 WHERE id = ?`, userID); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/server/auth/login?password_change_required=1" {
		t.Fatalf("temporary-password response = %d, location = %q", w.Code, w.Header().Get("Location"))
	}
}

func TestUserAuthMiddlewareExpiredFetchSignalsSessionExpiry(t *testing.T) {
	st := newSchemaTestStore(t)
	mw := UserAuthMiddleware(service.NewAuthService(st))
	for _, requestKind := range []string{"fetch-metadata", "json-accept", "xhr"} {
		t.Run(requestKind, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/users/dashboard", nil)
			switch requestKind {
			case "fetch-metadata":
				req.Header.Set("Sec-Fetch-Dest", "empty")
			case "json-accept":
				req.Header.Set("Accept", "application/json")
			default:
				req.Header.Set("X-Requested-With", "XMLHttpRequest")
			}
			req.AddCookie(&http.Cookie{Name: "user_session", Value: "expired-session"})
			w := httptest.NewRecorder()
			mw(okHandler()).ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized || w.Header().Get("X-Caslink-Session-Expired") != "true" || !strings.Contains(w.Body.String(), `"TOKEN_EXPIRED"`) {
				t.Fatalf("expiry response = status %d, header %q, body %s", w.Code, w.Header().Get("X-Caslink-Session-Expired"), w.Body.String())
			}
			if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
				t.Fatalf("Content-Type = %q, want JSON", got)
			}
		})
	}
}

func TestUserAuthMiddlewareRestrictsTemporaryPasswordSession(t *testing.T) {
	st := newSchemaTestStore(t)
	result, err := st.UsersDB.Exec(`INSERT INTO users(username,email,password_hash,must_change_password) VALUES(?,?,?,1)`, "forced-user", "forced@example.test", "unused-test-hash")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	authService := service.NewAuthService(st)
	sessionID, err := authService.CreateUserSession(t.Context(), userID, false)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/users/dashboard", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: sessionID})
	response := httptest.NewRecorder()
	UserAuthMiddleware(authService)(okHandler()).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login?password_change_required=1" {
		t.Fatalf("restricted session status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
}

func TestPasswordChangeRestrictionCoversPublicRoutesAndBearerTokens(t *testing.T) {
	st := newSchemaTestStore(t)
	authService := service.NewAuthService(st)
	user, err := authService.RegisterUser(t.Context(), "password-restricted", "password-restricted@example.test", "temporary-password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `UPDATE users SET must_change_password=1 WHERE id=?`, user.ID); err != nil {
		t.Fatal(err)
	}
	sessionID, err := authService.CreateUserSession(t.Context(), user.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	middleware := PasswordChangeRestrictionMiddleware(authService, "/api/v1")
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.AddCookie(&http.Cookie{Name: authService.SessionCookieName("user"), Value: sessionID})
	response := httptest.NewRecorder()
	middleware(page).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/password/change-required" {
		t.Fatalf("restricted public page status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	request = httptest.NewRequest(http.MethodGet, "/server/auth/password/change-required", nil)
	request.AddCookie(&http.Cookie{Name: authService.SessionCookieName("user"), Value: sessionID})
	response = httptest.NewRecorder()
	middleware(page).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("restricted password-change form status=%d", response.Code)
	}

	tokens := service.NewTokenService(st)
	plaintext, err := tokens.CreateToken(t.Context(), user.ID, "user", "login", []string{"global"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	bearer := BearerAuthMiddleware(tokens)(page)
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	request.Header.Set("Authorization", "Bearer "+plaintext)
	response = httptest.NewRecorder()
	bearer.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "PASSWORD_CHANGE_REQUIRED") {
		t.Fatalf("restricted bearer request status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", nil)
	request.Header.Set("Authorization", "Bearer "+plaintext)
	response = httptest.NewRecorder()
	bearer.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("restricted password-change request status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestPasswordChangeRestrictionPassesDeletedSessionsToAuthMiddleware(t *testing.T) {
	st := newSchemaTestStore(t)
	authService := service.NewAuthService(st)
	if err := authService.CreatePrimaryAdmin(t.Context(), "expired-admin", "expired-admin-password", "expired-admin@caslink.test"); err != nil {
		t.Fatal(err)
	}
	adminID, err := authService.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, err := authService.CreateSession(t.Context(), adminID, false)
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := authService.SessionIDFromCookie(t.Context(), "admin", sessionToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(t.Context(), `DELETE FROM admin_sessions WHERE id=?`, sessionID); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/", nil)
	request.Header.Set("Sec-Fetch-Dest", "empty")
	request.AddCookie(&http.Cookie{Name: authService.SessionCookieName("admin"), Value: sessionToken})
	response := httptest.NewRecorder()
	handler := PasswordChangeRestrictionMiddleware(authService)(AdminAuthMiddleware(authService, "administration")(okHandler()))
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || response.Header().Get("X-Caslink-Session-Expired") != "true" {
		t.Fatalf("deleted admin session status=%d expired=%q body=%s, want 401 session-expired", response.Code, response.Header().Get("X-Caslink-Session-Expired"), response.Body.String())
	}
}

func TestUserAuthMiddlewareExposesOnlySessionFingerprint(t *testing.T) {
	st := newSchemaTestStore(t)
	result, err := st.UsersDB.Exec(`INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "fingerprint-user", "fingerprint@example.test", "unused-test-hash")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	authService := service.NewAuthService(st)
	sessionID, err := authService.CreateUserSession(t.Context(), userID, false)
	if err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256([]byte(sessionID))
	wantFingerprint := hex.EncodeToString(wantSum[:])
	var gotFingerprint string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotFingerprint, _ = r.Context().Value(credentialFingerprintContextKey).(string)
		w.WriteHeader(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodGet, "/users/data/export", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: sessionID})
	response := httptest.NewRecorder()
	UserAuthMiddleware(authService)(handler).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.Code)
	}
	if gotFingerprint != wantFingerprint {
		t.Fatalf("fingerprint = %q, want SHA-256 fingerprint", gotFingerprint)
	}
	if gotFingerprint == sessionID {
		t.Fatal("middleware exposed the raw session ID as its fingerprint")
	}
}

func TestAdminAuthMiddlewareExposesOnlySessionFingerprint(t *testing.T) {
	st := newSchemaTestStore(t)
	authService := service.NewAuthService(st)
	if err := authService.CreatePrimaryAdmin(t.Context(), "fingerprint-admin", "fingerprint-admin-password", "fingerprint-admin@example.test"); err != nil {
		t.Fatal(err)
	}
	adminID, err := authService.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := authService.CreateSession(t.Context(), adminID, false)
	if err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256([]byte(sessionID))
	wantFingerprint := hex.EncodeToString(wantSum[:])
	var gotFingerprint string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotFingerprint, _ = r.Context().Value(credentialFingerprintContextKey).(string)
		w.WriteHeader(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	request.AddCookie(&http.Cookie{Name: authService.SessionCookieName("admin"), Value: sessionID})
	response := httptest.NewRecorder()
	AdminAuthMiddleware(authService, "administration")(handler).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.Code)
	}
	if gotFingerprint != wantFingerprint {
		t.Fatalf("fingerprint = %q, want SHA-256 fingerprint", gotFingerprint)
	}
	if gotFingerprint == sessionID {
		t.Fatal("middleware exposed the raw session ID as its fingerprint")
	}
}

// TestAdminAuthMiddlewareDefaultsAdminPath verifies an unauthenticated
// administrator is sent to the shared login page.
func TestAdminAuthMiddlewareDefaultsAdminPath(t *testing.T) {
	mw := AdminAuthMiddleware(nil, "")
	req := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/server/auth/login" {
		t.Errorf("Location = %q, want /server/auth/login", loc)
	}
}

// TestAdminAuthMiddlewareCustomPathRedirect verifies a custom admin path does
// not create a separate login route.
func TestAdminAuthMiddlewareCustomPathRedirect(t *testing.T) {
	mw := AdminAuthMiddleware(nil, "control-panel")
	req := httptest.NewRequest(http.MethodGet, "/server/control-panel", nil)
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if loc := w.Header().Get("Location"); loc != "/server/auth/login" {
		t.Errorf("Location = %q, want /server/auth/login", loc)
	}
}

func TestPrimaryAdminRecoveryMiddlewareBlocksPrimaryOnly(t *testing.T) {
	st := newSchemaTestStore(t)
	authService := service.NewAuthService(st)
	if err := authService.CreatePrimaryAdmin(t.Context(), "primary", "primary-password", "primary@caslink.test"); err != nil {
		t.Fatal(err)
	}
	primaryID, err := authService.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	primarySession, err := authService.CreateSession(t.Context(), primaryID, false)
	if err != nil {
		t.Fatal(err)
	}
	result, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO admins(username,email,password_hash,is_primary) VALUES('secondary','secondary@caslink.test','unused',0)`)
	if err != nil {
		t.Fatal(err)
	}
	secondaryID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	secondarySession, err := authService.CreateSession(t.Context(), secondaryID, false)
	if err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	if _, err := config.CreateSetupRecoveryTokenForScope(configDir, "restore"); err != nil {
		t.Fatal(err)
	}
	protected := AdminAuthMiddleware(authService, "administration", configDir)(okHandler())
	for _, tc := range []struct {
		name, session, wantLocation string
		wantStatus                  int
	}{{"primary", primarySession, "/server/administration/setup", http.StatusSeeOther}, {"secondary", secondarySession, "", http.StatusOK}} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/administration", nil)
			request.AddCookie(&http.Cookie{Name: authService.SessionCookieName("admin"), Value: tc.session})
			response := httptest.NewRecorder()
			protected.ServeHTTP(response, request)
			if response.Code != tc.wantStatus || response.Header().Get("Location") != tc.wantLocation {
				t.Fatalf("status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
			}
		})
	}
}

func TestPrimaryAdminRecoveryMiddlewareRejectsPrimaryProfileToken(t *testing.T) {
	st := newSchemaTestStore(t)
	authService := service.NewAuthService(st)
	if err := authService.CreatePrimaryAdmin(t.Context(), "primary", "primary-password", "primary@caslink.test"); err != nil {
		t.Fatal(err)
	}
	primaryID, err := authService.PrimaryAdminID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	tokens := service.NewTokenService(st)
	primaryToken, err := tokens.CreateToken(t.Context(), primaryID, "admin", "profile", []string{"global"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	if _, err := config.CreateSetupRecoveryTokenForScope(configDir, "credentials"); err != nil {
		t.Fatal(err)
	}
	record, err := tokens.ValidateToken(t.Context(), primaryToken)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	request = request.WithContext(context.WithValue(request.Context(), bearerContextKey, record))
	response := httptest.NewRecorder()
	PrimaryAdminRecoveryMiddleware(configDir, tokens)(okHandler()).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("primary profile token recovery status=%d body=%s", response.Code, response.Body.String())
	}
}

// TestOrgMemberMiddlewareNoUserUnauthorized verifies a request with no user
// in context is rejected with 401 before touching orgService.
func TestOrgMemberMiddlewareNoUserUnauthorized(t *testing.T) {
	mw := OrgMemberMiddleware(nil)
	req := httptest.NewRequest(http.MethodGet, "/orgs/acme", nil)
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
}

// TestOrgMemberMiddlewareMissingSlugBadRequest verifies a request with a
// user in context but no chi "slug" URL param returns 400.
func TestOrgMemberMiddlewareMissingSlugBadRequest(t *testing.T) {
	mw := OrgMemberMiddleware(nil)
	req := httptest.NewRequest(http.MethodGet, "/orgs/", nil)
	ctx := context.WithValue(req.Context(), userContextKey, &service.User{ID: 1})
	req = req.WithContext(ctx)
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
}

// TestBearerAuthMiddlewareMissingHeaderUnauthorized verifies a request with
// no Authorization header is rejected 401 with a WWW-Authenticate header,
// without touching tokenService.
func TestBearerAuthMiddlewareMissingHeaderUnauthorized(t *testing.T) {
	mw := BearerAuthMiddleware(nil)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/urls", nil)
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
	if w.Header().Get("WWW-Authenticate") == "" {
		t.Error("expected WWW-Authenticate header")
	}
}

// TestBearerAuthMiddlewareInvalidTokenUnauthorized verifies an invalid
// bearer token (checked against a real, empty-token TokenService/store) is
// rejected 401.
func TestBearerAuthMiddlewareInvalidTokenUnauthorized(t *testing.T) {
	st := newSchemaTestStore(t)
	tokenService := service.NewTokenService(st)
	mw := BearerAuthMiddleware(tokenService)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/urls", nil)
	req.Header.Set("Authorization", "Bearer adm_doesnotexist")
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
}

func TestBearerAuthMiddlewareReportsRevokedToken(t *testing.T) {
	st := newSchemaTestStore(t)
	tokens := service.NewTokenService(st)
	token, err := tokens.CreateToken(context.Background(), 31, "user", "revoked", nil, nil)
	if err != nil {
		t.Fatalf("CreateToken() error = %v", err)
	}
	rec, err := tokens.ValidateToken(context.Background(), token)
	if err != nil {
		t.Fatalf("ValidateToken() before revoke error = %v", err)
	}
	if err := tokens.RevokeToken(context.Background(), rec.ID, "user", 31); err != nil {
		t.Fatalf("RevokeToken() error = %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/urls", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	BearerAuthMiddleware(tokens)(okHandler()).ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"error": "TOKEN_REVOKED"`) {
		t.Fatalf("body = %s, want TOKEN_REVOKED", w.Body.String())
	}
	if !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("WWW-Authenticate = %q, want invalid_token", w.Header().Get("WWW-Authenticate"))
	}
}

func TestBearerAuthMiddlewareReportsExpiredToken(t *testing.T) {
	st := newSchemaTestStore(t)
	tokens := service.NewTokenService(st)
	expired := time.Now().UTC().Add(-time.Minute)
	token, err := tokens.CreateToken(context.Background(), 32, "user", "expired", nil, &expired)
	if err != nil {
		t.Fatalf("CreateToken() error = %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/urls", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	BearerAuthMiddleware(tokens)(okHandler()).ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"error": "TOKEN_EXPIRED"`) {
		t.Fatalf("body = %s, want TOKEN_EXPIRED", w.Body.String())
	}
}

// TestRequireBearerAdmin verifies the admin-scope gate: only a token whose
// OwnerType is "admin" (an adm_ token) passes; usr_/org_ tokens and a missing
// token record are rejected 403 (PART 24: usr_ tokens must be rejected on
// admin endpoints).
func TestRequireBearerAdmin(t *testing.T) {
	cases := []struct {
		name     string
		rec      *service.TokenRecord
		wantCode int
	}{
		{"admin token passes", &service.TokenRecord{OwnerType: "admin"}, http.StatusOK},
		{"admin token case-insensitive", &service.TokenRecord{OwnerType: "Admin"}, http.StatusOK},
		{"user token rejected", &service.TokenRecord{OwnerType: "user"}, http.StatusForbidden},
		{"org token rejected", &service.TokenRecord{OwnerType: "org"}, http.StatusForbidden},
		{"nil record rejected", nil, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/config/users", nil)
			if tc.rec != nil {
				ctx := context.WithValue(req.Context(), bearerContextKey, tc.rec)
				req = req.WithContext(ctx)
			}
			w := httptest.NewRecorder()
			RequireBearerAdmin(okHandler()).ServeHTTP(w, req)
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", w.Code, tc.wantCode)
			}
		})
	}
}

// TestRequireBearerAdminNoContextValue verifies a request with no bearer
// record in context at all (middleware misordered / never ran) is rejected 403
// rather than panicking.
func TestRequireBearerAdminNoContextValue(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/config/users", nil)
	w := httptest.NewRecorder()
	RequireBearerAdmin(okHandler()).ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
}

func TestTokenScopeAllowsREST(t *testing.T) {
	tests := []struct {
		name   string
		owner  string
		scope  string
		path   string
		method string
		want   bool
	}{
		{name: "global writes", owner: "user", scope: "global", path: "/api/v1/users/alice/urls", method: http.MethodDelete, want: true},
		{name: "read allows get", owner: "user", scope: "read", path: "/api/v1/users", method: http.MethodGet, want: true},
		{name: "read allows head", owner: "user", scope: "read", path: "/api/v1/users", method: http.MethodHead, want: true},
		{name: "read allows options", owner: "user", scope: "read", path: "/api/v1/users", method: http.MethodOptions, want: true},
		{name: "read blocks post", owner: "user", scope: "read", path: "/api/v1/users", method: http.MethodPost},
		{name: "read-write allows get", owner: "user", scope: "read-write", path: "/api/v1/users", method: http.MethodGet, want: true},
		{name: "read-write allows head", owner: "user", scope: "read-write", path: "/api/v1/users", method: http.MethodHead, want: true},
		{name: "read-write allows options", owner: "user", scope: "read-write", path: "/api/v1/users", method: http.MethodOptions, want: true},
		{name: "read-write allows post", owner: "user", scope: "read-write", path: "/api/v1/users", method: http.MethodPost, want: true},
		{name: "read-write allows put", owner: "user", scope: "read-write", path: "/api/v1/users", method: http.MethodPut, want: true},
		{name: "read-write allows patch", owner: "user", scope: "read-write", path: "/api/v1/users", method: http.MethodPatch, want: true},
		{name: "read-write blocks account deletion request", owner: "user", scope: "read-write", path: "/api/v1/users/data/delete", method: http.MethodPost},
		{name: "read-write allows account deletion cancellation", owner: "user", scope: "read-write", path: "/api/v1/users/data/delete/request-1/cancel", method: http.MethodPost, want: true},
		{name: "read-write blocks delete", owner: "user", scope: "read-write", path: "/api/v1/users/1", method: http.MethodDelete},
		{name: "read-write blocks trace", owner: "user", scope: "read-write", path: "/api/v1/users", method: http.MethodTrace},
		{name: "unknown scope denied", owner: "user", scope: "custom", path: "/api/v1/users", method: http.MethodGet},
		{name: "user agent register", owner: "user", scope: "agent", path: "/api/v1/users/agents/register", method: http.MethodPost, want: true},
		{name: "user agent heartbeat", owner: "user", scope: "agent", path: "/api/v1/users/agents/heartbeat", method: http.MethodPost, want: true},
		{name: "user agent report", owner: "user", scope: "agent", path: "/api/v1/users/agents/report", method: http.MethodPost, want: true},
		{name: "user agent management denied", owner: "user", scope: "agent", path: "/api/v1/users/agents/node-1", method: http.MethodDelete},
		{name: "user agent nested username path denied", owner: "user", scope: "agent", path: "/api/v1/users/alice/agents/register", method: http.MethodPost},
		{name: "org agent registration", owner: "org", scope: "agent", path: "/api/v1/orgs/acme/agents/register", method: http.MethodPost, want: true},
		{name: "org agent management denied", owner: "org", scope: "agent", path: "/api/v1/orgs/acme/agents/node-1", method: http.MethodGet},
		{name: "admin agent registration", owner: "admin", scope: "agent", path: "/api/v1/server/administration/agents/register", method: http.MethodPost, want: true},
		{name: "admin agent management denied", owner: "admin", scope: "agent", path: "/api/v1/server/administration/agents/node-1", method: http.MethodDelete},
		{name: "agent auth check", owner: "admin", scope: "agent", path: "/api/v1/server/auth/check", method: http.MethodGet, want: true},
		{name: "agent cannot use normal resource", owner: "user", scope: "agent", path: "/api/v1/users/alice/urls", method: http.MethodGet},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			record := &service.TokenRecord{OwnerType: test.owner, Scope: test.scope}
			request := httptest.NewRequest(test.method, test.path, nil)
			if got := tokenScopeAllowsREST(record, request); got != test.want {
				t.Fatalf("tokenScopeAllowsREST() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestBearerAuthMiddlewareEnforcesTokenScopes(t *testing.T) {
	st := newSchemaTestStore(t)
	tokens := service.NewTokenService(st)
	owner, err := service.NewAuthService(st).RegisterUser(t.Context(), "scope-owner", "scope-owner@example.test", "scope-owner-password")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name      string
		scope     string
		method    string
		path      string
		want      int
		plaintext string
	}{
		{name: "read get", scope: "read", method: http.MethodGet, path: "/api/v1/users", want: http.StatusOK},
		{name: "read post denied", scope: "read", method: http.MethodPost, path: "/api/v1/users", want: http.StatusForbidden},
		{name: "read-write post", scope: "read-write", method: http.MethodPost, path: "/api/v1/users", want: http.StatusOK},
		{name: "read-write account deletion denied", scope: "read-write", method: http.MethodPost, path: "/api/v1/users/data/delete", want: http.StatusForbidden},
		{name: "read-write delete denied", scope: "read-write", method: http.MethodDelete, path: "/api/v1/users/1", want: http.StatusForbidden},
		{name: "read-write trace denied", scope: "read-write", method: http.MethodTrace, path: "/api/v1/users", want: http.StatusForbidden},
		{name: "server rejects owner token class", scope: "global", method: http.MethodGet, path: "/api/v1/users", want: http.StatusUnauthorized, plaintext: "own_0123456789abcdefghijklmnopqrstu"},
		{name: "agent registration", scope: "agent", method: http.MethodPost, path: "/api/v1/users/agents/register", want: http.StatusOK},
		{name: "agent management denied", scope: "agent", method: http.MethodGet, path: "/api/v1/users/agents/node-1", want: http.StatusForbidden},
		{name: "agent ordinary resource denied", scope: "agent", method: http.MethodGet, path: "/api/v1/users/urls", want: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			plaintext := test.plaintext
			if plaintext == "" {
				var err error
				plaintext, err = tokens.CreateToken(t.Context(), owner.ID, "user", test.name, []string{test.scope}, nil)
				if err != nil {
					t.Fatal(err)
				}
			}
			request := httptest.NewRequest(test.method, test.path, nil)
			request.Header.Set("Authorization", "Bearer "+plaintext)
			response := httptest.NewRecorder()
			BearerAuthMiddleware(tokens)(okHandler()).ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.want, response.Body.String())
			}
		})
	}
}

func TestBearerAuthMiddlewareHeadDoesNotRecordTokenUse(t *testing.T) {
	st := newSchemaTestStore(t)
	tokens := service.NewTokenService(st)
	owner, err := service.NewAuthService(st).RegisterUser(t.Context(), "head-token-owner", "head-token-owner@example.test", "head-token-owner-password")
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := tokens.CreateToken(t.Context(), owner.ID, "user", "head-read-only", []string{"read"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var tokenID int64
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT id FROM tokens WHERE owner_type='user' AND owner_id=? AND name='head-read-only'`, owner.ID).Scan(&tokenID); err != nil {
		t.Fatalf("load test token id: %v", err)
	}
	lastUsed := func() sql.NullTime {
		t.Helper()
		var value sql.NullTime
		if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT last_used_at FROM tokens WHERE id=?`, tokenID).Scan(&value); err != nil {
			t.Fatalf("load token last-used time: %v", err)
		}
		return value
	}
	request := func(method string) *http.Request {
		req := httptest.NewRequest(method, "/api/v1/users", nil)
		req.Header.Set("Authorization", "Bearer "+plaintext)
		return req
	}
	response := httptest.NewRecorder()
	BearerAuthMiddleware(tokens)(okHandler()).ServeHTTP(response, request(http.MethodHead))
	if response.Code != http.StatusOK {
		t.Fatalf("HEAD status = %d, want 200", response.Code)
	}
	deadline := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(deadline) {
		if used := lastUsed(); used.Valid {
			t.Fatalf("HEAD recorded token use at %s", used.Time)
		}
		time.Sleep(10 * time.Millisecond)
	}
	response = httptest.NewRecorder()
	BearerAuthMiddleware(tokens)(okHandler()).ServeHTTP(response, request(http.MethodGet))
	if response.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", response.Code)
	}
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if used := lastUsed(); used.Valid {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("GET did not record token use")
}

func TestRequireAdminTokenScope(t *testing.T) {
	for _, test := range []struct {
		name     string
		method   string
		path     string
		scope    string
		operator bool
		wantCode int
	}{
		{name: "read scope can read", method: http.MethodGet, scope: "read", wantCode: http.StatusOK},
		{name: "read scope cannot mutate", method: http.MethodPost, scope: "read", wantCode: http.StatusForbidden},
		{name: "read-write scope cannot call admin read", method: http.MethodGet, scope: "read-write", wantCode: http.StatusForbidden},
		{name: "read-write scope cannot mutate admin", method: http.MethodPatch, scope: "read-write", wantCode: http.StatusForbidden},
		{name: "agent scope reaches owner agent route", method: http.MethodPost, path: "/api/v1/server/administration/agents/register", scope: "agent", wantCode: http.StatusOK},
		{name: "global scope can mutate", method: http.MethodPost, scope: "global", wantCode: http.StatusOK},
		{name: "operator can mutate", method: http.MethodPost, operator: true, wantCode: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := test.path
			if path == "" {
				path = "/api/v1/server/administration/settings"
			}
			request := httptest.NewRequest(test.method, path, nil)
			record := &service.TokenRecord{OwnerType: "admin", Scope: test.scope, Operator: test.operator}
			request = request.WithContext(context.WithValue(request.Context(), bearerContextKey, record))
			response := httptest.NewRecorder()
			RequireAdminTokenScope(okHandler()).ServeHTTP(response, request)
			if response.Code != test.wantCode {
				t.Fatalf("status = %d, want %d", response.Code, test.wantCode)
			}
		})
	}
}

// TestGetUserFromContext covers both the present and absent cases.
func TestGetUserFromContext(t *testing.T) {
	user := &service.User{ID: 42}
	ctx := context.WithValue(context.Background(), userContextKey, user)
	got, ok := GetUserFromContext(ctx)
	if !ok || got != user {
		t.Errorf("GetUserFromContext() = %v, %v, want %v, true", got, ok, user)
	}

	_, ok = GetUserFromContext(context.Background())
	if ok {
		t.Error("expected ok=false for empty context")
	}
}

// TestGetAdminFromContext covers both the present and absent cases.
func TestGetAdminFromContext(t *testing.T) {
	admin := &service.Admin{ID: 7}
	ctx := context.WithValue(context.Background(), adminContextKey, admin)
	got, ok := GetAdminFromContext(ctx)
	if !ok || got != admin {
		t.Errorf("GetAdminFromContext() = %v, %v, want %v, true", got, ok, admin)
	}

	_, ok = GetAdminFromContext(context.Background())
	if ok {
		t.Error("expected ok=false for empty context")
	}
}

// TestStatusRecorderDefaultsTo200OnWrite verifies Write() without a prior
// WriteHeader() call records status 200, matching http.ResponseWriter's
// implicit behavior.
func TestStatusRecorderDefaultsTo200OnWrite(t *testing.T) {
	w := httptest.NewRecorder()
	sr := &statusRecorder{ResponseWriter: w}
	n, err := sr.Write([]byte("hello"))
	if err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if n != 5 {
		t.Errorf("Write returned n=%d, want 5", n)
	}
	if sr.status != http.StatusOK {
		t.Errorf("status = %d, want 200", sr.status)
	}
	if sr.bytes != 5 {
		t.Errorf("bytes = %d, want 5", sr.bytes)
	}
}

func TestStatusRecorderUnwrapsResponseWriter(t *testing.T) {
	w := httptest.NewRecorder()
	sr := &statusRecorder{ResponseWriter: w}
	if got := sr.Unwrap(); got != w {
		t.Fatalf("Unwrap() = %T, want underlying response writer", got)
	}
}

// TestStatusRecorderCapturesExplicitStatus verifies an explicit WriteHeader
// call is recorded and passed through to the underlying ResponseWriter.
func TestStatusRecorderCapturesExplicitStatus(t *testing.T) {
	w := httptest.NewRecorder()
	sr := &statusRecorder{ResponseWriter: w}
	sr.WriteHeader(http.StatusTeapot)
	_, _ = sr.Write([]byte("abc"))

	if sr.status != http.StatusTeapot {
		t.Errorf("sr.status = %d, want %d", sr.status, http.StatusTeapot)
	}
	if w.Code != http.StatusTeapot {
		t.Errorf("underlying recorder Code = %d, want %d", w.Code, http.StatusTeapot)
	}
	if sr.bytes != 3 {
		t.Errorf("bytes = %d, want 3", sr.bytes)
	}
}

// fakeAccessLogger records the arguments of the last Access() call so tests
// can assert accessLogMiddleware invoked it correctly.
type fakeAccessLogger struct {
	called         bool
	ip             string
	method         string
	path           string
	status         int
	bytes          int
	healthFailures []string
}

func (f *fakeAccessLogger) Access(ip, method, path, proto string, status, bytes int, duration time.Duration) {
	f.called = true
	f.ip = ip
	f.method = method
	f.path = path
	f.status = status
	f.bytes = bytes
}

func (f *fakeAccessLogger) HealthCheckFailure(status int, path string) {
	f.healthFailures = append(f.healthFailures, fmt.Sprintf("%d %s", status, path))
}

// TestAccessLogMiddlewareRecordsRequest verifies the middleware invokes the
// AccessLogger with the observed method/path/status/bytes and still lets
// the response through unmodified.
func TestAccessLogMiddlewareRecordsRequest(t *testing.T) {
	logger := &fakeAccessLogger{}
	mw := accessLogMiddleware(logger)
	req := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	req.RemoteAddr = "8.8.8.8:1111"
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusOK || w.Body.String() != "ok" {
		t.Fatalf("response passthrough broken: code=%d body=%q", w.Code, w.Body.String())
	}
	if !logger.called {
		t.Fatal("expected AccessLogger.Access to be called")
	}
	if logger.method != http.MethodGet || logger.path != "/server/about" {
		t.Errorf("method/path = %q/%q, want GET//server/about", logger.method, logger.path)
	}
	if logger.status != http.StatusOK {
		t.Errorf("status = %d, want 200", logger.status)
	}
	if logger.bytes != 2 {
		t.Errorf("bytes = %d, want 2 (len(\"ok\"))", logger.bytes)
	}
	if logger.ip != "8.8.8.8" {
		t.Errorf("ip = %q, want 8.8.8.8", logger.ip)
	}
}

// TestAccessLogMiddlewareNilLoggerDoesNotPanic verifies a nil AccessLogger
// (the documented "e.g., in tests" case) is safely skipped.
func TestAccessLogMiddlewareNilLoggerDoesNotPanic(t *testing.T) {
	mw := accessLogMiddleware(nil)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	mw(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}
}

func TestAccessLogMiddlewareSuppressesSuccessfulHealthChecks(t *testing.T) {
	for _, path := range []string{"/server/healthz", "/api/healthz", "/api/v1/server/healthz", "/healthz"} {
		t.Run(path, func(t *testing.T) {
			accessLogger := &fakeAccessLogger{}
			request := httptest.NewRequest(http.MethodGet, path, nil)
			response := httptest.NewRecorder()
			accessLogMiddleware(accessLogger)(okHandler()).ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", response.Code)
			}
			if accessLogger.called || len(accessLogger.healthFailures) != 0 {
				t.Fatalf("successful health check was logged: %#v", accessLogger)
			}
		})
	}
}

func TestAccessLogMiddlewareLogsFailedHealthCheckToAccessAndError(t *testing.T) {
	accessLogger := &fakeAccessLogger{}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	response := httptest.NewRecorder()
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	accessLogMiddleware(accessLogger)(handler).ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !accessLogger.called || accessLogger.status != http.StatusServiceUnavailable {
		t.Fatalf("failed health request access log = %#v, status = %d", accessLogger, response.Code)
	}
	if len(accessLogger.healthFailures) != 1 || accessLogger.healthFailures[0] != "503 /api/v1/server/healthz" {
		t.Fatalf("health failure error logs = %#v", accessLogger.healthFailures)
	}
}

// TestPathSecurityMiddlewareBlocksTraversal verifies both decoded ".." and
// percent-encoded "%2e" traversal attempts are rejected with 400.
func TestPathSecurityMiddlewareBlocksTraversal(t *testing.T) {
	paths := []string{"/../etc/passwd", "/foo/../../bar", "/foo%2e%2e/bar"}
	for _, p := range paths {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		w := httptest.NewRecorder()
		PathSecurityMiddleware(okHandler()).ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("path %q: status = %d, want 400", p, w.Code)
		}
	}
}

// TestPathSecurityMiddlewareCollapsesDoubleSlashes verifies a clean, valid
// path is normalized (double slashes collapsed) and passed through.
func TestPathSecurityMiddlewareCollapsesDoubleSlashes(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/foo//bar", nil)
	var gotPath string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	})
	w := httptest.NewRecorder()
	PathSecurityMiddleware(h).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if gotPath != "/foo/bar" {
		t.Errorf("normalized path = %q, want /foo/bar", gotPath)
	}
}

// TestPathSecurityMiddlewarePreservesTrailingSlash verifies a trailing
// slash on the original path is preserved after path.Clean normalization.
func TestPathSecurityMiddlewarePreservesTrailingSlash(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/foo/bar/", nil)
	var gotPath string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	})
	w := httptest.NewRecorder()
	PathSecurityMiddleware(h).ServeHTTP(w, req)

	if gotPath != "/foo/bar/" {
		t.Errorf("normalized path = %q, want /foo/bar/ (trailing slash preserved)", gotPath)
	}
}

// TestURLNormalizeMiddlewareRedirectsTrailingSlash verifies a trailing
// slash on a non-file path issues a 301 to the canonical (slash-stripped)
// URL, preserving the query string.
func TestURLNormalizeMiddlewareRedirectsTrailingSlash(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/server/about/?x=1", nil)
	w := httptest.NewRecorder()
	URLNormalizeMiddleware(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "/server/about?x=1" {
		t.Errorf("Location = %q, want /server/about?x=1", loc)
	}
}

// TestURLNormalizeMiddlewareExemptsRoot verifies root "/" is never
// redirected.
func TestURLNormalizeMiddlewareExemptsRoot(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	URLNormalizeMiddleware(okHandler()).ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("path %q: status = %d, want 200 (root is exempt)", "/", w.Code)
	}
}

// TestURLNormalizeMiddlewareFileLikeTrailingSlashExempt verifies the
// "file-like path" exemption documented on URLNormalizeMiddleware:
// "Requests for paths that end with a file extension are exempt". The
// trailing slash is trimmed before checking the last path segment for a
// dot, so a file-like path with a trailing slash is passed through
// unchanged instead of being redirected.
func TestURLNormalizeMiddlewareFileLikeTrailingSlashExempt(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/static/app.css/", nil)
	w := httptest.NewRecorder()
	URLNormalizeMiddleware(okHandler()).ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("path %q: status = %d, want 200 (file-like path is exempt from trailing-slash redirect)", "/static/app.css/", w.Code)
	}
}

// TestURLNormalizeMiddlewarePassesThroughCleanPath verifies a path with no
// trailing slash is passed straight through.
func TestURLNormalizeMiddlewarePassesThroughCleanPath(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	w := httptest.NewRecorder()
	URLNormalizeMiddleware(okHandler()).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", w.Code)
	}
}

func TestMFARequirementMiddlewareBlocksRequiredAccountsAndAllowsEnrollment(t *testing.T) {
	admin := &service.Admin{ID: 7, Username: "alice"}
	user := &service.User{ID: 9, Username: "bob"}
	for _, tc := range []struct {
		name, method, path, apiBase, wantURL string
		accountType                          string
		wantStatus                           int
	}{
		{name: "admin page blocked", method: http.MethodGet, path: "/server/admin/alice/profile", accountType: "admin", wantURL: "/server/admin/alice/profile/security", wantStatus: http.StatusForbidden},
		{name: "admin enrollment allowed", method: http.MethodGet, path: "/server/admin/alice/profile/security", accountType: "admin", wantStatus: http.StatusOK},
		{name: "admin API enrollment allowed", method: http.MethodGet, path: "/api/v1/server/admin/alice/profile/security/totp/setup", apiBase: "/api/v1", accountType: "admin", wantStatus: http.StatusOK},
		{name: "user page blocked", method: http.MethodGet, path: "/users/profile", accountType: "user", wantURL: "/users/security", wantStatus: http.StatusForbidden},
		{name: "user API enrollment allowed", method: http.MethodPost, path: "/api/v1/users/security/2fa/start", apiBase: "/api/v1", accountType: "user", wantStatus: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.accountType == "admin" {
				request = request.WithContext(context.WithValue(request.Context(), adminContextKey, admin))
			} else {
				request = request.WithContext(context.WithValue(request.Context(), userContextKey, user))
			}
			middleware := MFARequirementMiddleware(nil, "admin", tc.apiBase, func() bool { return tc.accountType == "admin" }, func() bool { return tc.accountType == "user" })
			recorder := httptest.NewRecorder()
			middleware(okHandler()).ServeHTTP(recorder, request)
			if recorder.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", recorder.Code, tc.wantStatus, recorder.Body.String())
			}
			if tc.wantURL != "" && !strings.Contains(recorder.Body.String(), tc.wantURL) {
				t.Errorf("MFA response does not link to %q: %s", tc.wantURL, recorder.Body.String())
			}
			if tc.wantStatus == http.StatusForbidden && !strings.Contains(recorder.Body.String(), "MFA enrollment required") {
				t.Errorf("missing MFA enrollment message: %s", recorder.Body.String())
			}
		})
	}
}

func TestMFARequirementMiddlewareRequiresAConfiguredFactorMethod(t *testing.T) {
	admin := &service.Admin{ID: 71, Username: "alice", TOTPEnabled: true}
	request := httptest.NewRequest(http.MethodGet, "/server/admin/alice/profile", nil)
	request = request.WithContext(context.WithValue(request.Context(), adminContextKey, admin))
	methods := []string{"passkey"}
	middleware := MFARequirementMiddleware(nil, "admin", "/api/v1", func() bool { return true }, func() bool { return false }, func() []string { return methods })
	recorder := httptest.NewRecorder()
	middleware(okHandler()).ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("TOTP-only account under passkey-only policy status = %d, want 403", recorder.Code)
	}

	methods = []string{"totp"}
	recorder = httptest.NewRecorder()
	middleware(okHandler()).ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("TOTP-only account under TOTP policy status = %d, want 200", recorder.Code)
	}
}

func TestMFAEnrollmentRouteAllowlistIsNarrow(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		want         bool
	}{
		{method: http.MethodGet, path: "/users/security", want: true},
		{method: http.MethodPost, path: "/users/security/recovery-keys/ack", want: true},
		{method: http.MethodPost, path: "/api/v1/users/reauthenticate", want: true},
		{method: http.MethodGet, path: "/api/v1/users/security/sessions", want: false},
		{method: http.MethodPost, path: "/server/admin/alice/profile/security/totp/verify", want: true},
		{method: http.MethodGet, path: "/server/admin/alice/profile/security/sessions", want: false},
	} {
		if got := mfaEnrollmentRouteAllowed(tc.method, tc.path, "admin", "/api/v1"); got != tc.want {
			t.Errorf("mfaEnrollmentRouteAllowed(%s, %q) = %t, want %t", tc.method, tc.path, got, tc.want)
		}
	}
}

func TestMFAEnrollmentLogoutExemptionMatchesRegisteredPOSTRoutes(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		want         bool
	}{
		{method: http.MethodPost, path: "/server/auth/logout", want: true},
		{method: http.MethodPost, path: "/api/v1/server/auth/logout", want: true},
		{method: http.MethodGet, path: "/server/auth/logout", want: false},
		{method: http.MethodGet, path: "/api/v1/server/auth/logout", want: false},
		{method: http.MethodPost, path: "/server/admin/alice/logout", want: false},
		{method: http.MethodPost, path: "/users/csrf/refresh", want: false},
	} {
		if got := mfaEnrollmentRouteAllowed(tc.method, tc.path, "admin", "/api/v1"); got != tc.want {
			t.Errorf("mfaEnrollmentRouteAllowed(%s, %q) = %t, want %t", tc.method, tc.path, got, tc.want)
		}
	}
}

func TestAdminMFAEnrollmentAllowlistMatchesRegisteredMethods(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		want         bool
	}{
		{method: http.MethodGet, path: "/server/admin/alice/profile/security", want: true},
		{method: http.MethodPost, path: "/server/admin/alice/profile/security", want: false},
		{method: http.MethodGet, path: "/api/v1/server/admin/alice/profile/security", want: true},
		{method: http.MethodGet, path: "/server/admin/alice/profile/security/totp/setup", want: true},
		{method: http.MethodPost, path: "/server/admin/alice/profile/security/totp/setup", want: true},
		{method: http.MethodGet, path: "/server/admin/alice/profile/security/totp/verify", want: false},
		{method: http.MethodPost, path: "/api/v1/server/admin/alice/profile/security/totp/verify", want: true},
		{method: http.MethodGet, path: "/server/admin/alice/profile/security/sessions", want: false},
		{method: http.MethodPost, path: "/server/admin/alice/profile/security/sessions/revoke", want: false},
	} {
		if got := mfaEnrollmentRouteAllowed(tc.method, tc.path, "admin", "/api/v1"); got != tc.want {
			t.Errorf("mfaEnrollmentRouteAllowed(%s, %q) = %t, want %t", tc.method, tc.path, got, tc.want)
		}
	}
}

func TestDatabaseMirrorSyncMaintenanceMiddleware(t *testing.T) {
	var downstreamCalls int
	handler := DatabaseMirrorSyncMaintenanceMiddleware(func() bool { return true }, "/api/v1")(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			downstreamCalls++
			w.WriteHeader(http.StatusNoContent)
		}),
	)
	writeRequest := httptest.NewRequest(http.MethodPost, "/api/v1/urls", strings.NewReader(`{"url":"https://example.test"}`))
	writeRequest.Header.Set("Accept", "application/json")
	writeResponse := httptest.NewRecorder()
	handler.ServeHTTP(writeResponse, writeRequest)
	var envelope struct {
		OK      bool              `json:"ok"`
		Error   string            `json:"error"`
		Details map[string]string `json:"details"`
	}
	if writeResponse.Code != http.StatusServiceUnavailable || writeResponse.Header().Get("Retry-After") != "5" {
		t.Fatalf("write response status=%d Retry-After=%q", writeResponse.Code, writeResponse.Header().Get("Retry-After"))
	}
	if err := json.Unmarshal(writeResponse.Body.Bytes(), &envelope); err != nil || envelope.OK || envelope.Error != "MAINTENANCE" || envelope.Details["reason"] != "database_sync" {
		t.Fatalf("write maintenance envelope = %+v, error %v", envelope, err)
	}
	if downstreamCalls != 0 {
		t.Fatalf("maintenance middleware called downstream %d times for write", downstreamCalls)
	}
	readResponse := httptest.NewRecorder()
	handler.ServeHTTP(readResponse, httptest.NewRequest(http.MethodGet, "/api/v1/urls", nil))
	if readResponse.Code != http.StatusNoContent || downstreamCalls != 1 {
		t.Fatalf("read response status=%d downstream calls=%d, want 204 and one call", readResponse.Code, downstreamCalls)
	}
}
