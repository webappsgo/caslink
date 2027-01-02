package tui

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/webappsgo/caslink/src/client/config"
	commonbanner "github.com/webappsgo/caslink/src/common/banner"
	commonformat "github.com/webappsgo/caslink/src/common/format"
)

func newTestModel() model {
	return model{
		cfg:        &config.CLIConfig{Server: "https://link.caslink.test", Token: "sometoken12345", Lang: "en"},
		banner:     commonbanner.Client("caslink-cli", "dev", "https://link.caslink.test"),
		activeView: viewLinks,
		loading:    true,
		styles:     newStyles(),
	}
}

func TestFetchLinksCmd_UsesServerURLContract(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/urls" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("missing bearer authorization")
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"urls":[{"short_code":"abc","long_url":"https://caslink.test"}]}}`))
	}))
	defer ts.Close()
	msg := fetchLinksCmd(&config.CLIConfig{Server: ts.URL, Token: "test-token"})().(fetchLinksMsg)
	if msg.err != nil {
		t.Fatalf("fetchLinksCmd() error = %v", msg.err)
	}
	if len(msg.links) != 1 || msg.links[0].Code != "abc" || msg.links[0].URL != "https://caslink.test" {
		t.Errorf("links = %+v", msg.links)
	}
}

func TestRequestJSONUsesConfiguredAPIVersion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/urls" {
			t.Errorf("request path = %q, want configured v2 API path", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"urls":[]}}`))
	}))
	defer server.Close()

	cfg := &config.CLIConfig{Server: server.URL, APIVersion: "v2"}
	if _, err := requestJSON(cfg, "/urls"); err != nil {
		t.Fatalf("request with configured API version: %v", err)
	}
}

func TestRequestJSONRetriesTruncatedResponseBody(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		if requests == 1 {
			w.Header().Set("Content-Length", "128")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true,"data":`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"urls":[]}}`))
	}))
	defer server.Close()

	data, err := requestJSON(&config.CLIConfig{Server: server.URL}, "/urls")
	if err != nil {
		t.Fatalf("requestJSON() error = %v", err)
	}
	if requests != 2 || string(data) != `{"urls":[]}` {
		t.Fatalf("requestJSON() requests=%d data=%s, want 2 requests and empty URL list", requests, data)
	}
}

func TestFetchStatsCmd_UsesServerStatsContract(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/urls/abc/stats" {
			t.Errorf("path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"short_code":"abc","total_clicks":8,"unique_ips":5,"last_24h":2}}`))
	}))
	defer ts.Close()
	msg := fetchStatsCmd(&config.CLIConfig{Server: ts.URL}, "abc")().(fetchStatsMsg)
	if msg.err != nil {
		t.Fatalf("fetchStatsCmd() error = %v", msg.err)
	}
	if msg.stats == nil || msg.stats.TotalClicks != 8 || msg.stats.UniqueIPs != 5 || msg.stats.Last24h != 2 {
		t.Errorf("stats = %+v", msg.stats)
	}
}

func TestUpdate_WindowSizeMsgSetsDimensions(t *testing.T) {
	m := newTestModel()
	newM, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	got := newM.(model)
	if got.width != 100 || got.height != 40 {
		t.Errorf("width/height = %d/%d, want 100/40", got.width, got.height)
	}
}

func TestUpdate_FetchLinksMsg_Success(t *testing.T) {
	m := newTestModel()
	links := []linkRecord{{Code: "abc", URL: "https://caslink.test"}}

	newM, _ := m.Update(fetchLinksMsg{links: links})
	got := newM.(model)

	if got.loading {
		t.Error("loading = true, want false after fetch completes")
	}
	if got.err != "" {
		t.Errorf("err = %q, want empty", got.err)
	}
	if len(got.links) != 1 || got.links[0].Code != "abc" {
		t.Errorf("links = %+v", got.links)
	}
}

func TestUpdate_FetchLinksMsg_Error(t *testing.T) {
	m := newTestModel()
	newM, _ := m.Update(fetchLinksMsg{err: fmt.Errorf("boom")})
	got := newM.(model)

	if got.loading {
		t.Error("loading = true, want false after fetch completes")
	}
	if got.err != "boom" {
		t.Errorf("err = %q, want %q", got.err, "boom")
	}
}

func TestUpdate_FetchLinksMsg_RevokedTokenOffersRelogin(t *testing.T) {
	m := newTestModel()
	m.width = 100
	updated, _ := m.Update(fetchLinksMsg{err: revokedTokenError{}})
	got := updated.(model)
	if !got.revoked {
		t.Fatal("revoked = false, want true")
	}
	if !strings.Contains(got.View(), "Your session has been revoked.") || !strings.Contains(got.View(), "l: re-login") {
		t.Fatalf("revoked view does not offer re-login:\n%s", got.View())
	}
}

func TestUpdate_QuitKeys(t *testing.T) {
	for _, k := range []tea.KeyType{tea.KeyCtrlC} {
		m := newTestModel()
		_, cmd := m.Update(tea.KeyMsg{Type: k})
		if cmd == nil {
			t.Fatalf("expected quit command for key %v", k)
		}
		if _, ok := cmd().(tea.QuitMsg); !ok {
			t.Errorf("cmd() = %T, want tea.QuitMsg", cmd())
		}
	}

	m := newTestModel()
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	if cmd == nil {
		t.Fatal("expected quit command for 'q'")
	}
}

func TestUpdate_ViewSwitching(t *testing.T) {
	tests := []struct {
		key  string
		want view
	}{
		{"1", viewLinks},
		{"2", viewStats},
		{"3", viewSettings},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			m := newTestModel()
			m.activeView = viewSettings // start somewhere else to prove it actually changes
			if tt.want == viewSettings {
				m.activeView = viewLinks
			}
			newM, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(tt.key)})
			got := newM.(model)
			if got.activeView != tt.want {
				t.Errorf("activeView = %v, want %v", got.activeView, tt.want)
			}
		})
	}
}

func TestUpdate_RefreshOnlyWhenViewingLinks(t *testing.T) {
	m := newTestModel()
	m.activeView = viewLinks
	m.loading = false

	newM, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("r")})
	got := newM.(model)
	if !got.loading {
		t.Error("loading = false, want true after 'r' on links view")
	}
	if cmd == nil {
		t.Error("expected fetchLinksCmd to be returned")
	}

	m2 := newTestModel()
	m2.activeView = viewSettings
	m2.loading = false
	newM2, cmd2 := m2.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("r")})
	got2 := newM2.(model)
	if got2.loading {
		t.Error("loading = true, want false — 'r' should be a no-op outside links view")
	}
	if cmd2 != nil {
		t.Error("expected no command when 'r' pressed outside links view")
	}
}

func TestUpdate_CursorNavigation(t *testing.T) {
	m := newTestModel()
	m.links = []linkRecord{{Code: "a"}, {Code: "b"}, {Code: "c"}}
	m.cursor = 0

	// Up at the top stays at 0.
	newM, _ := m.Update(tea.KeyMsg{Type: tea.KeyUp})
	got := newM.(model)
	if got.cursor != 0 {
		t.Errorf("cursor = %d, want 0 (clamped)", got.cursor)
	}

	// Down moves forward.
	newM, _ = got.Update(tea.KeyMsg{Type: tea.KeyDown})
	got = newM.(model)
	if got.cursor != 1 {
		t.Errorf("cursor = %d, want 1", got.cursor)
	}

	// Down at the bottom stays clamped.
	got.cursor = 2
	newM, _ = got.Update(tea.KeyMsg{Type: tea.KeyDown})
	got = newM.(model)
	if got.cursor != 2 {
		t.Errorf("cursor = %d, want 2 (clamped at len-1)", got.cursor)
	}
}

func TestUpdate_CursorNavigation_EmptyLinks(t *testing.T) {
	m := newTestModel()
	m.links = nil
	m.cursor = 0

	newM, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	got := newM.(model)
	if got.cursor != 0 {
		t.Errorf("cursor = %d, want 0 when there are no links", got.cursor)
	}
}

func TestView_LoadingBeforeWindowSize(t *testing.T) {
	m := newTestModel()
	if got := m.View(); got != "Loading..." {
		t.Errorf("View() = %q, want %q before a WindowSizeMsg", got, "Loading...")
	}
}

func TestRenderLinks_States(t *testing.T) {
	base := newTestModel()
	base.width = 100

	t.Run("loading", func(t *testing.T) {
		m := base
		m.loading = true
		if out := m.renderLinks(); !strings.Contains(out, "Loading links") {
			t.Errorf("renderLinks() = %q, want loading message", out)
		}
	})

	t.Run("error", func(t *testing.T) {
		m := base
		m.loading = false
		m.err = "connection refused"
		if out := m.renderLinks(); !strings.Contains(out, "connection refused") {
			t.Errorf("renderLinks() = %q, want error message", out)
		}
	})

	t.Run("empty", func(t *testing.T) {
		m := base
		m.loading = false
		m.err = ""
		m.links = nil
		if out := m.renderLinks(); !strings.Contains(out, "No links found") {
			t.Errorf("renderLinks() = %q, want empty-state message", out)
		}
	})

	t.Run("populated with long URL truncation", func(t *testing.T) {
		m := base
		m.loading = false
		m.err = ""
		m.links = []linkRecord{
			{Code: "abc", URL: strings.Repeat("x", 200), CreatedAt: time.Now()},
		}
		out := m.renderLinks()
		if !strings.Contains(out, "abc") {
			t.Errorf("renderLinks() = %q, want it to include the code", out)
		}
		if strings.Contains(out, strings.Repeat("x", 200)) {
			t.Error("renderLinks() did not truncate an overlong URL")
		}
	})
}

func TestRenderStatsPanel_States(t *testing.T) {
	m := newTestModel()
	m.width = 100

	t.Run("no links", func(t *testing.T) {
		mm := m
		mm.links = nil
		if out := mm.renderStatsPanel(); !strings.Contains(out, "No links available") {
			t.Errorf("renderStatsPanel() = %q", out)
		}
	})

	t.Run("cursor beyond range", func(t *testing.T) {
		mm := m
		mm.links = []linkRecord{{Code: "a"}}
		mm.cursor = 5
		if out := mm.renderStatsPanel(); !strings.Contains(out, "Select a link") {
			t.Errorf("renderStatsPanel() = %q", out)
		}
	})

	t.Run("selected link shown", func(t *testing.T) {
		mm := m
		mm.links = []linkRecord{{Code: "abc", URL: "https://caslink.test", ShortURL: "https://l.co/abc"}}
		mm.cursor = 0
		mm.stats = &statsRecord{TotalClicks: 5, UniqueIPs: 3, Last24h: 1, Last7d: 2, Last30d: 4}
		out := mm.renderStatsPanel()
		for _, want := range []string{"abc", "https://caslink.test", "https://l.co/abc", "Clicks:      5", "Unique IPs:  3", "Last 24h:    1"} {
			if !strings.Contains(out, want) {
				t.Errorf("renderStatsPanel() = %q, want it to contain %q", out, want)
			}
		}
	})
}

func TestRenderLinksAndStatsUseHumanReadableValues(t *testing.T) {
	m := newTestModel()
	m.width = 100
	m.loading = false
	m.links = []linkRecord{{Code: "abc", URL: "https://caslink.test", CreatedAt: time.Date(2026, time.January, 5, 14, 3, 7, 0, time.UTC)}}
	m.stats = &statsRecord{TotalClicks: 12847, UniqueIPs: 3, Last24h: 1, Last7d: 2, Last30d: 4}
	if out := m.renderLinks(); !strings.Contains(out, commonformat.TimestampLocale(m.cfg.Lang, m.links[0].CreatedAt)) {
		t.Errorf("renderLinks() omitted human-readable timestamp: %q", out)
	}
	if out := m.renderStatsPanel(); !strings.Contains(out, "Clicks:      12,847") {
		t.Errorf("renderStatsPanel() omitted locale-grouped count: %q", out)
	}
}

func TestRenderSettings_MasksToken(t *testing.T) {
	m := newTestModel()
	out := m.renderSettings()
	if strings.Contains(out, "sometoken12345") {
		t.Error("renderSettings() leaked the raw token")
	}
	if !strings.Contains(out, m.cfg.Server) {
		t.Errorf("renderSettings() = %q, want it to include the server", out)
	}
}

func TestMaskToken(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", "(none)"},
		{"short (<=8 chars) fully masked", "abcd", "••••"},
		{"exactly 8 chars fully masked", "abcdefgh", "••••••••"},
		{"long token shows prefix and suffix", "abcd1234567890wxyz", "abcd" + strings.Repeat("•", len("abcd1234567890wxyz")-8) + "wxyz"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := maskToken(tt.in); got != tt.want {
				t.Errorf("maskToken(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestMaskToken_NeverExposesMiddle(t *testing.T) {
	tok := "adm_verysecrettoken1234567890"
	masked := maskToken(tok)
	middle := tok[4 : len(tok)-4]
	if strings.Contains(masked, middle) {
		t.Errorf("maskToken(%q) = %q leaked the middle portion", tok, masked)
	}
}

func TestMin(t *testing.T) {
	tests := []struct{ a, b, want int }{
		{1, 2, 1},
		{2, 1, 1},
		{5, 5, 5},
		{-1, 3, -1},
	}
	for _, tt := range tests {
		if got := min(tt.a, tt.b); got != tt.want {
			t.Errorf("min(%d, %d) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestView_FullRenderContainsExpectedSections(t *testing.T) {
	m := newTestModel()
	m.width = 100
	m.height = 40
	m.loading = false
	m.links = []linkRecord{{Code: "abc", URL: "https://caslink.test"}}

	out := m.View()
	if !strings.Contains(out, "caslink-cli · dev") || !strings.Contains(out, "Server: https://link.caslink.test") {
		t.Error("View() missing startup banner lines")
	}
	if !strings.Contains(out, "quit") {
		t.Error("View() missing help bar")
	}
}
