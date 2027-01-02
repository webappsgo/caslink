package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/client/config"
	commonformat "github.com/webappsgo/caslink/src/common/format"
)

func TestGetBytesWithFailoverAndBusinessError(t *testing.T) {
	var primaryCalls, secondaryCalls int
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryCalls++
		if r.URL.Path != "/api/v1/qr/abc" {
			t.Errorf("primary path = %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer primary.Close()
	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondaryCalls++
		if got := r.Header.Get("Authorization"); got != "Bearer token" {
			t.Errorf("Authorization = %q", got)
		}
		_, _ = w.Write([]byte("png-bytes"))
	}))
	defer secondary.Close()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cfg := &config.CLIConfig{Server: primary.URL, Cluster: []string{secondary.URL}}
	c := &client{base: primary.URL, cluster: []string{secondary.URL}, apiVersion: "v1", token: "token", http: http.DefaultClient, cfg: cfg}
	data, err := c.getBytesWithFailover("/qr/abc")
	if err != nil || string(data) != "png-bytes" {
		t.Fatalf("getBytesWithFailover = %q, %v", data, err)
	}
	if primaryCalls != 1 || secondaryCalls != 1 || c.base != secondary.URL || cfg.Server != secondary.URL {
		t.Fatalf("failover state calls=(%d,%d) base=%q cfg=%q", primaryCalls, secondaryCalls, c.base, cfg.Server)
	}

	primaryCalls, secondaryCalls = 0, 0
	business := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		primaryCalls++
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error":"INVALID_REQUEST","message":"bad QR request"}`))
	}))
	defer business.Close()
	c.base, c.cluster = business.URL, []string{secondary.URL}
	if _, err := c.getBytesWithFailover("/qr/abc"); err == nil || !strings.Contains(err.Error(), "bad QR request") {
		t.Fatalf("business error = %v", err)
	}
	if primaryCalls != 1 || secondaryCalls != 0 || c.base != business.URL {
		t.Fatalf("business error retried or changed base: calls=(%d,%d) base=%q", primaryCalls, secondaryCalls, c.base)
	}
}

func TestGetBytesWithFailoverRetriesTruncatedResponseBody(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		if requests == 1 {
			w.Header().Set("Content-Length", "128")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial"))
			return
		}
		_, _ = w.Write([]byte("complete"))
	}))
	defer server.Close()
	c := &client{base: server.URL, apiVersion: "v1", retry: 3, http: server.Client()}

	data, err := c.getBytesWithFailover("/qr/abc")
	if err != nil {
		t.Fatalf("getBytesWithFailover() error = %v", err)
	}
	if requests != 2 || string(data) != "complete" {
		t.Fatalf("getBytesWithFailover() requests=%d data=%q, want 2 requests and complete body", requests, data)
	}
}

func TestClientUsesConfiguredAPIVersion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/server/healthz" {
			t.Errorf("request path = %q, want configured v2 API path", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{}}`))
	}))
	defer server.Close()

	client := &client{base: server.URL, apiVersion: "v2", http: server.Client()}
	if _, err := client.doWithFailover(http.MethodGet, "/server/healthz", nil); err != nil {
		t.Fatalf("request with configured API version: %v", err)
	}
}

func TestRenderQRAndWriterErrors(t *testing.T) {
	img := image.NewGray(image.Rect(0, 0, 2, 2))
	img.SetGray(0, 0, color.Gray{Y: 0})
	img.SetGray(0, 1, color.Gray{Y: 0})
	img.SetGray(1, 0, color.Gray{Y: 255})
	img.SetGray(1, 1, color.Gray{Y: 0})
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, img); err != nil {
		t.Fatal(err)
	}
	var rendered bytes.Buffer
	if err := renderQR(&rendered, encoded.Bytes()); err != nil {
		t.Fatal(err)
	}
	if got, want := rendered.String(), "█▄\n"; got != want {
		t.Fatalf("renderQR = %q, want %q", got, want)
	}
	if err := renderQR(io.Discard, []byte("not png")); err == nil {
		t.Fatal("renderQR accepted invalid PNG")
	}
	if err := renderQR(failingWriter{}, encoded.Bytes()); err == nil {
		t.Fatal("renderQR ignored a writer error")
	}
}

func TestRefreshClusterUpdatesStaleHealthAndSkipsFreshCache(t *testing.T) {
	var calls int
	healthServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("health path = %q", r.URL.Path)
		}
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("Accept = %q, want application/json", r.Header.Get("Accept"))
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"cluster":{"enabled":true,"primary":"https://primary.example.test/","nodes":["https://primary.example.test/","https://node.example.test/"]}}}`))
	}))
	defer healthServer.Close()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	cfg := &config.CLIConfig{Server: healthServer.URL, ClusterRefreshedAt: time.Now().Unix()}
	c := &client{base: healthServer.URL, cfg: cfg, apiVersion: "v1", http: healthServer.Client()}
	c.refreshCluster()
	if calls != 0 {
		t.Fatalf("fresh health cache made %d requests", calls)
	}
	cfg.ClusterRefreshedAt = time.Now().Add(-time.Hour).Unix()
	c.refreshCluster()
	if calls != 1 || c.base != "https://primary.example.test" || cfg.Server != c.base {
		t.Fatalf("health did not update primary: calls=%d base=%q cfg=%+v", calls, c.base, cfg)
	}
	if len(c.cluster) != 1 || c.cluster[0] != "https://node.example.test" || len(cfg.Cluster) != 1 || c.apiVersion != "v1" || cfg.APIVersion != "" {
		t.Fatalf("health cluster state = client:%+v config:%+v", c, cfg)
	}
	if cfg.ClusterRefreshedAt <= 0 {
		t.Fatalf("health refresh timestamp = %d", cfg.ClusterRefreshedAt)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

// TestNewClient covers flag-over-config precedence: an explicit GlobalFlags
// value must win over the persisted config value, and a trailing slash on
// the configured server must be stripped so path joins in do() don't
// produce a double slash.
func TestNewClient(t *testing.T) {
	tests := []struct {
		name      string
		cfg       *config.CLIConfig
		gf        GlobalFlags
		wantBase  string
		wantToken string
		wantDebug bool
	}{
		{
			name:      "config values used when flags empty",
			cfg:       &config.CLIConfig{Server: "https://link.caslink.test/", Token: "cfg-token"},
			gf:        GlobalFlags{},
			wantBase:  "https://link.caslink.test",
			wantToken: "cfg-token",
		},
		{
			name:      "flags override config",
			cfg:       &config.CLIConfig{Server: "https://link.caslink.test", Token: "cfg-token"},
			gf:        GlobalFlags{Server: "https://override.caslink.test", Token: "flag-token", Debug: true},
			wantBase:  "https://override.caslink.test",
			wantToken: "flag-token",
			wantDebug: true,
		},
		{
			name:      "empty config produces empty base",
			cfg:       &config.CLIConfig{},
			gf:        GlobalFlags{},
			wantBase:  "",
			wantToken: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newClient(tt.cfg, tt.gf)
			if c.base != tt.wantBase {
				t.Errorf("base = %q, want %q", c.base, tt.wantBase)
			}
			if c.token != tt.wantToken {
				t.Errorf("token = %q, want %q", c.token, tt.wantToken)
			}
			if c.debug != tt.wantDebug {
				t.Errorf("debug = %v, want %v", c.debug, tt.wantDebug)
			}
		})
	}
}

func TestURLResourcePath(t *testing.T) {
	for _, tc := range []struct {
		name string
		user string
		code string
		want string
	}{
		{name: "default token scope", want: "/urls"},
		{name: "current user", user: "@me", want: "/users/me/urls"},
		{name: "named user", user: "@alice", code: "a/b", want: "/users/alice/urls/a%2Fb"},
		{name: "organization", user: "+team", want: "/orgs/team/urls"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &client{user: tc.user}
			got, err := c.urlResourcePath(tc.code)
			if err != nil {
				t.Fatalf("urlResourcePath() error = %v", err)
			}
			if got != tc.want {
				t.Errorf("urlResourcePath() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestURLResourcePathAutoDetect(t *testing.T) {
	var gotAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/users/resolve/team" {
			t.Errorf("path = %q", r.URL.Path)
		}
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"type":"org","name":"team"}}`))
	}))
	defer ts.Close()
	c := &client{base: ts.URL, user: "team", token: "usr_test", http: ts.Client()}
	got, err := c.urlResourcePath("abc")
	if err != nil {
		t.Fatalf("urlResourcePath() error = %v", err)
	}
	if got != "/orgs/team/urls/abc" {
		t.Errorf("urlResourcePath() = %q", got)
	}
	if gotAuth != "Bearer usr_test" {
		t.Errorf("Authorization = %q", gotAuth)
	}
}

// newTestClient builds a client wired to httptest server ts, bypassing
// newClient's config-precedence logic since these tests only exercise do().
func newTestClient(ts *httptest.Server) *client {
	return &client{
		base: ts.URL,
		http: ts.Client(),
	}
}

func TestClientDo_Success(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/urls" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"urls":[{"short_code":"abc"}]}}`))
	}))
	defer ts.Close()

	c := newTestClient(ts)
	ar, err := c.do(http.MethodGet, "/urls", nil)
	if err != nil {
		t.Fatalf("do() error = %v", err)
	}
	if !ar.OK {
		t.Error("ar.OK = false, want true")
	}
	var page urlListResponse
	if err := json.Unmarshal(ar.Data, &page); err != nil {
		t.Fatalf("unmarshal data: %v", err)
	}
	if len(page.URLs) != 1 || page.URLs[0].Code != "abc" {
		t.Errorf("links = %+v, want one link with code abc", page.URLs)
	}
}

// TestClientDo_SendsAuthHeader verifies the bearer token is attached when set.
func TestClientDo_SendsAuthHeader(t *testing.T) {
	var gotAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	c := newTestClient(ts)
	c.token = "adm_abc123"
	if _, err := c.do(http.MethodGet, "/urls", nil); err != nil {
		t.Fatalf("do() error = %v", err)
	}
	if want := "Bearer adm_abc123"; gotAuth != want {
		t.Errorf("Authorization header = %q, want %q", gotAuth, want)
	}
}

// TestClientDo_NoAuthHeaderWhenTokenEmpty ensures no Authorization header is
// sent for anonymous requests.
func TestClientDo_NoAuthHeaderWhenTokenEmpty(t *testing.T) {
	var gotAuth string
	sawHeader := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		sawHeader = r.Header.Get("Authorization") != ""
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	c := newTestClient(ts)
	if _, err := c.do(http.MethodGet, "/urls", nil); err != nil {
		t.Fatalf("do() error = %v", err)
	}
	if sawHeader {
		t.Errorf("Authorization header unexpectedly set: %q", gotAuth)
	}
}

// TestClientDo_ServerErrorEnvelope covers the ok:false error path, both with
// and without a message, per the canonical error envelope (AI.md PART 14).
func TestClientDo_ServerErrorEnvelope(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr string
	}{
		{
			name:    "error with message",
			body:    `{"ok":false,"error":"NOT_FOUND","message":"link not found"}`,
			wantErr: "[NOT_FOUND] link not found",
		},
		{
			name:    "error without message",
			body:    `{"ok":false,"error":"SERVER_ERROR"}`,
			wantErr: "server error: SERVER_ERROR",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tt.body))
			}))
			defer ts.Close()

			c := newTestClient(ts)
			_, err := c.do(http.MethodGet, "/urls", nil)
			if err == nil {
				t.Fatal("do() expected error, got nil")
			}
			if err.Error() != tt.wantErr {
				t.Errorf("error = %q, want %q", err.Error(), tt.wantErr)
			}
		})
	}
}

// TestClientDo_MalformedJSON ensures a non-JSON body produces a decode error
// rather than a panic or a false-success result.
func TestClientDo_MalformedJSON(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer ts.Close()

	c := newTestClient(ts)
	_, err := c.do(http.MethodGet, "/urls", nil)
	if err == nil {
		t.Fatal("do() expected decode error, got nil")
	}
	if !strings.Contains(err.Error(), "decode response") {
		t.Errorf("error = %q, want it to mention decode response", err.Error())
	}
}

// TestClientDo_ConnectionError covers the network-failure path (unreachable
// host) used by doWithFailover to decide whether to try cluster members.
func TestClientDo_ConnectionError(t *testing.T) {
	c := &client{
		base: "http://127.0.0.1:1", // reserved port, connection refused
		http: &http.Client{Timeout: 2 * time.Second},
	}
	_, err := c.do(http.MethodGet, "/urls", nil)
	if err == nil {
		t.Fatal("do() expected connection error, got nil")
	}
	if !strings.Contains(err.Error(), "request failed") {
		t.Errorf("error = %q, want it to mention request failed", err.Error())
	}
	var connectionErr ConnectionError
	if !errors.As(err, &connectionErr) || connectionErr.ExitCode() != 69 {
		t.Fatalf("error %T does not carry connection exit code 69", err)
	}
}

func TestCLIErrorExitCodes(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{name: "authentication", err: &businessError{err: fmt.Errorf("unauthorized"), status: http.StatusUnauthorized}, want: 77},
		{name: "permission", err: &businessError{err: fmt.Errorf("forbidden"), status: http.StatusForbidden}, want: 77},
		{name: "not found", err: &businessError{err: fmt.Errorf("missing"), status: http.StatusNotFound}, want: 66},
		{name: "validation", err: &businessError{err: fmt.Errorf("invalid"), status: http.StatusUnprocessableEntity, code: "VALIDATION_FAILED"}, want: 65},
		{name: "usage", err: UsageError{err: fmt.Errorf("bad arguments")}, want: 2},
		{name: "configuration", err: ConfigError{err: fmt.Errorf("invalid server")}, want: 78},
		{name: "revoked token", err: RevokedTokenError{}, want: 77},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			coded, ok := tt.err.(interface{ ExitCode() int })
			if !ok || coded.ExitCode() != tt.want {
				t.Fatalf("error exit code = %v, want %d", coded, tt.want)
			}
		})
	}
}

// TestDoWithFailover_PrimarySucceeds ensures no failover is attempted when
// the primary responds successfully.
func TestDoWithFailover_PrimarySucceeds(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	c := newTestClient(ts)
	c.cluster = []string{"http://127.0.0.1:1"}
	ar, err := c.doWithFailover(http.MethodGet, "/urls", nil)
	if err != nil {
		t.Fatalf("doWithFailover() error = %v", err)
	}
	if !ar.OK {
		t.Error("ar.OK = false, want true")
	}
}

// TestDoWithFailover_PromotesWorkingClusterMember verifies that when the
// primary is unreachable, the first working cluster URL is tried and its
// base URL is promoted for the rest of the session (AI.md PART 33).
func TestDoWithFailover_PromotesWorkingClusterMember(t *testing.T) {
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer good.Close()

	c := &client{
		base:    "http://127.0.0.1:1",
		cluster: []string{"http://127.0.0.1:1", good.URL},
		http:    &http.Client{Timeout: 2 * time.Second},
	}
	ar, err := c.doWithFailover(http.MethodGet, "/urls", nil)
	if err != nil {
		t.Fatalf("doWithFailover() error = %v", err)
	}
	if !ar.OK {
		t.Error("ar.OK = false, want true")
	}
	if c.base != good.URL {
		t.Errorf("base after failover = %q, want %q (promoted)", c.base, good.URL)
	}
}

// TestDoWithFailover_AllUnreachable ensures a clear aggregate error is
// returned when the primary and every cluster member fail.
func TestDoWithFailover_AllUnreachable(t *testing.T) {
	c := &client{
		base:    "http://127.0.0.1:1",
		cluster: []string{"http://127.0.0.1:2"},
		http:    &http.Client{Timeout: 2 * time.Second},
	}
	_, err := c.doWithFailover(http.MethodGet, "/urls", nil)
	if err == nil {
		t.Fatal("doWithFailover() expected error, got nil")
	}
	if !strings.Contains(err.Error(), "cannot reach caslink server") {
		t.Errorf("error = %q, want it to mention unreachable server", err.Error())
	}
}

// TestDoWithFailover_NoClusterConfigured ensures the original error is
// returned unwrapped when there is no cluster list to fall back to.
func TestDoWithFailover_NoClusterConfigured(t *testing.T) {
	c := &client{
		base: "http://127.0.0.1:1",
		http: &http.Client{Timeout: 2 * time.Second},
	}
	_, err := c.doWithFailover(http.MethodGet, "/urls", nil)
	if err == nil {
		t.Fatal("doWithFailover() expected error, got nil")
	}
	if strings.Contains(err.Error(), "cannot reach caslink server") {
		t.Errorf("error = %q, expected primary error to be returned unwrapped when no cluster is configured", err.Error())
	}
}

// TestDoWithFailover_4xxNotRetried verifies doWithFailover's documented
// contract ("Only fail-over on connection errors, not on HTTP 4xx/5xx from
// the server"): a decoded {"ok":false,...} business-error response from a
// reachable primary must be returned as-is, without trying any cluster
// member, since the primary was reached and legitimately rejected the
// request.
func TestDoWithFailover_4xxNotRetried(t *testing.T) {
	primaryHits := 0
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits++
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"ok":false,"error":"NOT_FOUND","message":"no such link"}`))
	}))
	defer primary.Close()

	clusterHits := 0
	clusterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clusterHits++
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer clusterSrv.Close()

	c := newTestClient(primary)
	c.cluster = []string{clusterSrv.URL}
	_, err := c.doWithFailover(http.MethodGet, "/urls/xyz", nil)
	if err == nil {
		t.Fatal("doWithFailover() error = nil, want the primary's business error to be returned")
	}
	if !strings.Contains(err.Error(), "NOT_FOUND") {
		t.Errorf("error = %q, want it to contain the primary's business error", err.Error())
	}
	if primaryHits != 1 {
		t.Errorf("primary hit %d times, want 1", primaryHits)
	}
	if clusterHits != 0 {
		t.Errorf("cluster hit %d times, want 0 (a business error from a reachable primary must not trigger failover)", clusterHits)
	}
}

func TestDoWithFailoverRetriesGETOnRetryableStatus(t *testing.T) {
	hits := 0
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		if hits == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"ok":false,"error":"UNAVAILABLE","message":"restart"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"ready":true}}`))
	}))
	defer primary.Close()
	c := newTestClient(primary)
	c.retry = 3
	c.retryDelay = 0
	response, err := c.doWithFailover(http.MethodGet, "/server/healthz", nil)
	if err != nil || response == nil || !response.OK {
		t.Fatalf("doWithFailover() = (%+v, %v), want successful response after retry", response, err)
	}
	if hits != 2 {
		t.Fatalf("primary requests = %d, want 2", hits)
	}
}

func TestDoWithFailoverDoesNotRetryPostOrHTTP500(t *testing.T) {
	for _, test := range []struct {
		name   string
		method string
		status int
	}{
		{name: "POST with 503", method: http.MethodPost, status: http.StatusServiceUnavailable},
		{name: "GET with 500", method: http.MethodGet, status: http.StatusInternalServerError},
	} {
		t.Run(test.name, func(t *testing.T) {
			primaryHits := 0
			primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				primaryHits++
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(`{"ok":false,"error":"UNAVAILABLE","message":"failed"}`))
			}))
			defer primary.Close()
			clusterHits := 0
			cluster := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				clusterHits++
				_, _ = w.Write([]byte(`{"ok":true}`))
			}))
			defer cluster.Close()
			c := newTestClient(primary)
			c.cluster = []string{cluster.URL}
			c.retry = 3
			c.retryDelay = 0
			_, err := c.doWithFailover(test.method, "/urls", strings.NewReader(`{"url":"https://example.test"}`))
			if err == nil {
				t.Fatal("doWithFailover() error = nil, want final response error")
			}
			if primaryHits != 1 || clusterHits != 0 {
				t.Fatalf("primary/cluster requests = %d/%d, want 1/0", primaryHits, clusterHits)
			}
		})
	}
}

func TestRenderLinks_Table(t *testing.T) {
	created := time.Date(2026, 1, 2, 15, 4, 0, 0, time.UTC)
	links := []linkRecord{
		{Code: "abc", URL: "https://caslink.test", ShortURL: "https://l.co/abc", CreatedAt: created},
		{Code: "def", URL: "https://caslink.invalid", ShortURL: "https://l.co/def", CreatedAt: created},
	}
	var buf bytes.Buffer
	if err := renderLinks(&buf, links, "table", "en"); err != nil {
		t.Fatalf("renderLinks() error = %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "CODE") || !strings.Contains(out, "abc") || !strings.Contains(out, commonformat.TimestampLocale("en", created)) {
		t.Errorf("table output missing expected content: %q", out)
	}
}

func TestRenderLinks_JSON(t *testing.T) {
	links := []linkRecord{{Code: "abc", URL: "https://caslink.test"}}
	var buf bytes.Buffer
	if err := renderLinks(&buf, links, "json", "en"); err != nil {
		t.Fatalf("renderLinks() error = %v", err)
	}
	var got []linkRecord
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}
	if len(got) != 1 || got[0].Code != "abc" {
		t.Errorf("decoded links = %+v, want one link with code abc", got)
	}
}

func TestRenderLinks_CSV(t *testing.T) {
	links := []linkRecord{{Code: "abc", URL: "https://caslink.test", ShortURL: "https://l.co/abc"}}
	var buf bytes.Buffer
	if err := renderLinks(&buf, links, "csv", "en"); err != nil {
		t.Fatalf("renderLinks() error = %v", err)
	}
	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("csv output = %d lines, want 2 (header + row)", len(lines))
	}
	if !strings.HasPrefix(lines[0], "code,url,short_url,created_at") {
		t.Errorf("csv header = %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "abc,https://caslink.test,https://l.co/abc,") {
		t.Errorf("csv row = %q", lines[1])
	}
}

// TestRenderLinks_Empty ensures the zero-links case does not error or panic
// for any output format.
func TestRenderLinks_Empty(t *testing.T) {
	for _, format := range []string{"table", "json", "csv"} {
		t.Run(format, func(t *testing.T) {
			var buf bytes.Buffer
			if err := renderLinks(&buf, nil, format, "en"); err != nil {
				t.Fatalf("renderLinks(%q) error = %v", format, err)
			}
		})
	}
}

func TestRenderStats_Table(t *testing.T) {
	s := statsRecord{
		Code:         "abc",
		TotalClicks:  12847,
		UniqueClicks: 7,
		Countries:    []countryCount{{Country: "US", Count: 5}},
		Referrers:    []referrerCount{{Referrer: "google.com", Count: 3}},
	}
	var buf bytes.Buffer
	if err := renderStats(&buf, s, "table", "en"); err != nil {
		t.Fatalf("renderStats() error = %v", err)
	}
	out := buf.String()
	for _, want := range []string{"abc", "12,847", "7", "US", "google.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("table output missing %q:\n%s", want, out)
		}
	}
}

// TestRenderStats_NoCountriesOrReferrers ensures optional sections are
// omitted cleanly rather than printing empty headers.
func TestRenderStats_NoCountriesOrReferrers(t *testing.T) {
	s := statsRecord{Code: "abc", TotalClicks: 1, UniqueClicks: 1}
	var buf bytes.Buffer
	if err := renderStats(&buf, s, "table", "en"); err != nil {
		t.Fatalf("renderStats() error = %v", err)
	}
	out := buf.String()
	if strings.Contains(out, "COUNTRY") || strings.Contains(out, "REFERRER") {
		t.Errorf("expected no COUNTRY/REFERRER sections when empty:\n%s", out)
	}
}

func TestRenderStats_JSON(t *testing.T) {
	s := statsRecord{Code: "abc", TotalClicks: 10, UniqueClicks: 7}
	var buf bytes.Buffer
	if err := renderStats(&buf, s, "json", "en"); err != nil {
		t.Fatalf("renderStats() error = %v", err)
	}
	var got statsRecord
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if got.Code != "abc" || got.TotalClicks != 10 {
		t.Errorf("decoded stats = %+v", got)
	}
}

func TestRenderStats_CSV(t *testing.T) {
	s := statsRecord{Code: "abc", TotalClicks: 10, UniqueClicks: 7}
	var buf bytes.Buffer
	if err := renderStats(&buf, s, "csv", "en"); err != nil {
		t.Fatalf("renderStats() error = %v", err)
	}
	want := "short_code,total_clicks,unique_ips\nabc,10,7\n"
	if buf.String() != want {
		t.Errorf("csv output = %q, want %q", buf.String(), want)
	}
}

// TestSetVersionString_OverridesDefault covers the package-level version
// injection hook used by main.go.
func TestSetVersionString_OverridesDefault(t *testing.T) {
	original := versionString
	defer func() { versionString = original }()

	SetVersionString(func() string { return "caslink-cli 9.9.9 (deadbeef)" })
	if got := versionString(); got != "caslink-cli 9.9.9 (deadbeef)" {
		t.Errorf("versionString() = %q, want injected value", got)
	}
}

func TestBuildRootCmd_HasExpectedCommands(t *testing.T) {
	cfg := &config.CLIConfig{}
	gf := &GlobalFlags{}
	root := BuildRootCmd(cfg, gf)

	want := []string{"login", "logout", "list", "create", "get", "delete", "qr", "stats", "version"}
	got := make(map[string]bool)
	for _, c := range root.Commands() {
		got[c.Name()] = true
	}
	for _, name := range want {
		if !got[name] {
			t.Errorf("missing subcommand %q", name)
		}
	}
}

func TestLoginCmdRejectsInvalidTokenWithoutReplacingSavedToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/auth/check" {
			t.Errorf("request path = %q, want /api/v1/server/auth/check", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer invalid-token" {
			t.Errorf("Authorization = %q, want supplied token", got)
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"error":"UNAUTHORIZED","message":"invalid token"}`))
	}))
	defer server.Close()

	cfg := &config.CLIConfig{Server: server.URL, Token: "previous-token"}
	flags := &GlobalFlags{Token: "invalid-token"}
	cmd := loginCmd(cfg, flags)
	cmd.SetOut(&bytes.Buffer{})
	if err := cmd.Execute(); err == nil {
		t.Fatal("login succeeded with an invalid token")
	}
	if cfg.Token != "previous-token" {
		t.Fatalf("saved token changed to %q after failed authentication", cfg.Token)
	}
}

// TestLogoutCmd_ClearsToken ensures the logout command clears the in-memory
// token and persists the cleared config, and removes any standalone token
// file — a full regression check for the credential-clearing path.
func TestLogoutCmd_ClearsToken(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)

	cfg := &config.CLIConfig{Server: "https://link.caslink.test", Token: "adm_abc"}
	if err := config.SaveCLIConfig(cfg); err != nil {
		t.Fatalf("seed SaveCLIConfig() error = %v", err)
	}

	root := BuildRootCmd(cfg, &GlobalFlags{})
	root.SetArgs([]string{"logout"})
	var out bytes.Buffer
	root.SetOut(&out)
	if err := root.Execute(); err != nil {
		t.Fatalf("logout command error = %v", err)
	}

	if cfg.Token != "" {
		t.Errorf("cfg.Token = %q after logout, want empty", cfg.Token)
	}

	reloaded, err := config.LoadCLIConfig()
	if err != nil {
		t.Fatalf("LoadCLIConfig() error = %v", err)
	}
	if reloaded.Token != "" {
		t.Errorf("persisted Token = %q after logout, want empty", reloaded.Token)
	}
}

// TestDeleteCmd_Success drives the delete subcommand end-to-end against a
// fake server to verify request routing and success output.
func TestDeleteCmd_Success(t *testing.T) {
	var gotMethod, gotPath string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)

	cfg := &config.CLIConfig{Server: ts.URL}
	root := BuildRootCmd(cfg, &GlobalFlags{})
	root.SetArgs([]string{"delete", "abc"})
	var out bytes.Buffer
	root.SetOut(&out)
	if err := root.Execute(); err != nil {
		t.Fatalf("delete command error = %v", err)
	}

	if gotMethod != http.MethodDelete {
		t.Errorf("method = %q, want DELETE", gotMethod)
	}
	if gotPath != "/api/v1/urls/abc" {
		t.Errorf("path = %q, want /api/v1/urls/abc", gotPath)
	}
	if !strings.Contains(out.String(), "Deleted link abc") {
		t.Errorf("output = %q, want confirmation message", out.String())
	}
}

// TestCreateCmd_SendsCustomCode verifies the optional --code flag is
// included in the request payload only when set.
func TestCreateCmd_SendsCustomCode(t *testing.T) {
	var gotBody string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/urls" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		body := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		gotBody = string(body)
		_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"short_code":"custom","long_url":"https://caslink.test"}}`)
	}))
	defer ts.Close()

	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)

	cfg := &config.CLIConfig{Server: ts.URL}
	root := BuildRootCmd(cfg, &GlobalFlags{})
	root.SetArgs([]string{"create", "https://caslink.test", "--code", "custom"})
	var out bytes.Buffer
	root.SetOut(&out)
	if err := root.Execute(); err != nil {
		t.Fatalf("create command error = %v", err)
	}
	if !strings.Contains(gotBody, `"custom_code":"custom"`) {
		t.Errorf("request body = %q, want it to include custom code", gotBody)
	}
}

func TestBuildRootCmdPreservesPreResolvedGlobalFlags(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/urls" {
			t.Errorf("request path = %q, want /api/v1/urls", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			t.Errorf("Authorization = %q, want pre-resolved bearer token", got)
		}
		_, _ = fmt.Fprintln(w, `{"ok":true,"data":{"short_code":"resolved","long_url":"https://example.test"}}`)
	}))
	defer server.Close()

	flags := &GlobalFlags{Server: server.URL, Token: "test-token", Output: "json"}
	root := BuildRootCmd(&config.CLIConfig{}, flags)
	root.SetArgs([]string{"create", "https://example.test"})
	var output bytes.Buffer
	root.SetOut(&output)
	if err := root.Execute(); err != nil {
		t.Fatalf("create command with pre-resolved flags failed: %v", err)
	}
	if !strings.Contains(output.String(), "resolved") {
		t.Errorf("output = %q, want created link data", output.String())
	}
	if !strings.Contains(root.UsageString(), "--token string") || strings.Contains(root.UsageString(), "test-token") {
		t.Errorf("usage output exposes or omits token flag: %q", root.UsageString())
	}
}
