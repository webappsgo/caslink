// Package tui implements the interactive TUI for caslink-cli.
package tui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/webappsgo/caslink/src/client/config"
	commonbanner "github.com/webappsgo/caslink/src/common/banner"
	"github.com/webappsgo/caslink/src/common/display"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/common/urlutil"
)

// view identifies the active panel.
type view int

const (
	viewLinks view = iota
	viewStats
	viewSettings
)

// linkRecord is a simplified link for display.
type linkRecord struct {
	Code      string    `json:"short_code"`
	URL       string    `json:"long_url"`
	ShortURL  string    `json:"-"`
	CreatedAt time.Time `json:"created_at"`
}

type urlListResponse struct {
	URLs []linkRecord `json:"urls"`
}

type statsRecord struct {
	TotalClicks int `json:"total_clicks"`
	UniqueIPs   int `json:"unique_ips"`
	Last24h     int `json:"last_24h"`
	Last7d      int `json:"last_7d"`
	Last30d     int `json:"last_30d"`
}

// apiResponse is the server envelope.
type apiResponse struct {
	OK      bool            `json:"ok"`
	Data    json.RawMessage `json:"data,omitempty"`
	Error   string          `json:"error,omitempty"`
	Message string          `json:"message,omitempty"`
}

// model is the root bubbletea model for the TUI.
type model struct {
	cfg          *config.CLIConfig
	banner       commonbanner.Banner
	activeView   view
	links        []linkRecord
	stats        *statsRecord
	statsLoading bool
	cursor       int
	loading      bool
	err          string
	revoked      bool
	width        int
	height       int
	styles       styles
}

// styles holds pre-built lipgloss styles.
type styles struct {
	title     lipgloss.Style
	selected  lipgloss.Style
	normal    lipgloss.Style
	muted     lipgloss.Style
	tab       lipgloss.Style
	activeTab lipgloss.Style
	border    lipgloss.Style
	help      lipgloss.Style
	error     lipgloss.Style
}

func newStyles() styles {
	return styles{
		title: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("75")).
			MarginBottom(1),
		selected: lipgloss.NewStyle().
			Background(lipgloss.Color("24")).
			Foreground(lipgloss.Color("255")).
			PaddingLeft(1).PaddingRight(1),
		normal: lipgloss.NewStyle().
			PaddingLeft(1).PaddingRight(1),
		muted: lipgloss.NewStyle().
			Foreground(lipgloss.Color("244")),
		tab: lipgloss.NewStyle().
			Foreground(lipgloss.Color("244")).
			PaddingLeft(1).PaddingRight(1),
		activeTab: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("75")).
			Underline(true).
			PaddingLeft(1).PaddingRight(1),
		border: lipgloss.NewStyle().
			Border(lipgloss.NormalBorder()).
			BorderForeground(lipgloss.Color("240")),
		help: lipgloss.NewStyle().
			Foreground(lipgloss.Color("244")).
			MarginTop(1),
		error: lipgloss.NewStyle().
			Foreground(lipgloss.Color("196")).
			Bold(true),
	}
}

// fetchLinksMsg carries the result of fetching links.
type fetchLinksMsg struct {
	links []linkRecord
	err   error
}

type fetchStatsMsg struct {
	stats *statsRecord
	err   error
}

type loginProcessMsg struct{ err error }

type revokedTokenError struct{}

func (revokedTokenError) Error() string { return "your session has been revoked. Log in again." }

func requestJSON(cfg *config.CLIConfig, path string) (json.RawMessage, error) {
	apiVersion := cfg.APIVersion
	if apiVersion == "" {
		apiVersion = "v1"
	}
	bases := append([]string{strings.TrimRight(cfg.Server, "/")}, cfg.Cluster...)
	var lastErr error
	retries, retryDelay := cfg.RetryPolicy()
	client := &http.Client{Timeout: 30 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
	defer cancel()
	for _, base := range bases {
		var responseStatus int
		var responseStatusErr *httpretry.HTTPStatusError
		var envelope apiResponse
		err := httpretry.DoWithResponse(ctx, client, retries, retryDelay, func(requestCtx context.Context) (*http.Request, error) {
			requestURL := urlutil.BuildAPIURL(base, "/api/{api_version}"+path, map[string]string{"api_version": apiVersion}, nil)
			if requestURL == "" {
				return nil, fmt.Errorf("invalid server URL")
			}
			req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, requestURL, nil)
			if err != nil {
				return nil, err
			}
			if cfg.Token != "" {
				req.Header.Set("Authorization", "Bearer "+cfg.Token)
			}
			return req, nil
		}, func(resp *http.Response) error {
			responseStatus = resp.StatusCode
			responseStatusErr = httpretry.StatusError(resp)
			envelope = apiResponse{}
			body, readErr := io.ReadAll(resp.Body)
			if readErr != nil {
				return readErr
			}
			if resp.ContentLength > int64(len(body)) {
				return io.ErrUnexpectedEOF
			}
			if httpretry.CanRetry(http.MethodGet, resp.Header, responseStatusErr) {
				return responseStatusErr
			}
			return json.Unmarshal(body, &envelope)
		})
		if err != nil {
			lastErr = err
			if ctx.Err() != nil || !httpretry.CanRetry(http.MethodGet, nil, err) {
				return nil, err
			}
			continue
		}
		if responseStatus == http.StatusUnauthorized && (envelope.Error == "TOKEN_REVOKED" || envelope.Error == "TOKEN_EXPIRED") {
			rejectedToken := cfg.Token
			cfg.Token = ""
			if cfg.CachedToken == rejectedToken {
				_ = config.SaveCLIConfig(cfg)
			}
			if tokenFile, pathErr := config.GetTokenFile(); pathErr == nil {
				if contents, readErr := os.ReadFile(tokenFile); readErr == nil && strings.TrimSpace(string(contents)) == rejectedToken {
					_ = os.Remove(tokenFile)
				}
			}
			return nil, revokedTokenError{}
		}
		if !envelope.OK {
			if httpretry.CanRetry(http.MethodGet, nil, responseStatusErr) && ctx.Err() == nil {
				lastErr = responseStatusErr
				continue
			}
			return nil, fmt.Errorf("[%s] %s", envelope.Error, envelope.Message)
		}
		if responseStatus < http.StatusOK || responseStatus >= http.StatusMultipleChoices {
			lastErr = &httpretry.HTTPStatusError{Status: responseStatus}
			if httpretry.CanRetry(http.MethodGet, nil, lastErr) && ctx.Err() == nil {
				continue
			}
			return nil, lastErr
		}
		return envelope.Data, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no server URL is configured")
	}
	return nil, fmt.Errorf("request failed: %w", lastErr)
}

func urlResourcePath(cfg *config.CLIConfig, code string) (string, error) {
	base := "/urls"
	name := strings.TrimSpace(cfg.UserContext)
	if name != "" {
		kind := ""
		switch name[0] {
		case '@':
			kind, name = "user", strings.TrimSpace(name[1:])
		case '+':
			kind, name = "org", strings.TrimSpace(name[1:])
		}
		if name == "" {
			return "", fmt.Errorf("--user requires a user or organization name")
		}
		if kind == "" {
			data, err := requestJSON(cfg, "/users/resolve/"+url.PathEscape(name))
			if err != nil {
				return "", fmt.Errorf("resolve --user %q: %w", name, err)
			}
			var resolved struct {
				Type string `json:"type"`
				Name string `json:"name"`
			}
			if err := json.Unmarshal(data, &resolved); err != nil {
				return "", fmt.Errorf("parse user context: %w", err)
			}
			kind, name = resolved.Type, resolved.Name
		}
		switch kind {
		case "user":
			base = "/users/" + url.PathEscape(name) + "/urls"
		case "org":
			base = "/orgs/" + url.PathEscape(name) + "/urls"
		default:
			return "", fmt.Errorf("server returned unknown --user context type %q", kind)
		}
	}
	if code != "" {
		base += "/" + url.PathEscape(code)
	}
	return base, nil
}

// fetchLinksCmd fires an HTTP request to list links.
func fetchLinksCmd(cfg *config.CLIConfig) tea.Cmd {
	return func() tea.Msg {
		path, err := urlResourcePath(cfg, "")
		if err != nil {
			return fetchLinksMsg{err: err}
		}
		data, err := requestJSON(cfg, path)
		if err != nil {
			return fetchLinksMsg{err: err}
		}
		var page urlListResponse
		if err := json.Unmarshal(data, &page); err != nil {
			return fetchLinksMsg{err: fmt.Errorf("parse links: %w", err)}
		}
		for i := range page.URLs {
			page.URLs[i].ShortURL = strings.TrimRight(cfg.Server, "/") + "/" + page.URLs[i].Code
		}
		return fetchLinksMsg{links: page.URLs}
	}
}

func fetchStatsCmd(cfg *config.CLIConfig, code string) tea.Cmd {
	return func() tea.Msg {
		path, err := urlResourcePath(cfg, code)
		if err != nil {
			return fetchStatsMsg{err: err}
		}
		data, err := requestJSON(cfg, path+"/stats")
		if err != nil {
			return fetchStatsMsg{err: err}
		}
		var stats statsRecord
		if err := json.Unmarshal(data, &stats); err != nil {
			return fetchStatsMsg{err: fmt.Errorf("parse statistics: %w", err)}
		}
		return fetchStatsMsg{stats: &stats}
	}
}

// NewApp returns a configured bubbletea program for the TUI.
func NewApp(cfg *config.CLIConfig, startup commonbanner.Banner) *tea.Program {
	m := model{
		cfg:        cfg,
		banner:     startup,
		activeView: viewLinks,
		loading:    true,
		styles:     newStyles(),
	}
	return tea.NewProgram(m, tea.WithAltScreen())
}

func (m model) Init() tea.Cmd {
	return fetchLinksCmd(m.cfg)
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height

	case fetchLinksMsg:
		m.loading = false
		if msg.err != nil {
			m.revoked = errors.As(msg.err, new(revokedTokenError))
			m.err = msg.err.Error()
			if m.revoked {
				m.err = "Your session has been revoked."
			}
		} else {
			m.links = msg.links
			m.err = ""
			m.revoked = false
		}
	case fetchStatsMsg:
		m.statsLoading = false
		if msg.err != nil {
			m.revoked = errors.As(msg.err, new(revokedTokenError))
			m.err = msg.err.Error()
			if m.revoked {
				m.err = "Your session has been revoked."
			}
			m.stats = nil
		} else {
			m.err = ""
			m.revoked = false
			m.stats = msg.stats
		}
	case loginProcessMsg:
		if msg.err != nil {
			m.err = msg.err.Error()
			m.revoked = false
			return m, nil
		}
		cfg, err := config.LoadCLIConfig()
		if err != nil {
			m.err = err.Error()
			return m, nil
		}
		cfg.UserContext = m.cfg.UserContext
		m.cfg = cfg
		m.loading = true
		m.revoked = false
		m.err = ""
		return m, fetchLinksCmd(m.cfg)

	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit

		case "1":
			m.activeView = viewLinks
		case "2":
			m.activeView = viewStats
			if m.cursor >= 0 && m.cursor < len(m.links) {
				m.statsLoading = true
				m.stats = nil
				return m, fetchStatsCmd(m.cfg, m.links[m.cursor].Code)
			}
		case "3":
			m.activeView = viewSettings

		case "r":
			if m.activeView == viewLinks {
				m.loading = true
				return m, fetchLinksCmd(m.cfg)
			}
		case "l":
			if m.revoked {
				cmd := exec.Command(os.Args[0], "--server", m.cfg.Server, "--prompt", "login")
				return m, tea.ExecProcess(cmd, func(err error) tea.Msg { return loginProcessMsg{err: err} })
			}

		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
				if m.activeView == viewStats {
					m.statsLoading, m.stats = true, nil
					return m, fetchStatsCmd(m.cfg, m.links[m.cursor].Code)
				}
			}
		case "down", "j":
			if m.cursor < len(m.links)-1 {
				m.cursor++
				if m.activeView == viewStats {
					m.statsLoading, m.stats = true, nil
					return m, fetchStatsCmd(m.cfg, m.links[m.cursor].Code)
				}
			}
		}
	}

	return m, nil
}

func (m model) View() string {
	if m.width == 0 {
		return "Loading..."
	}

	var b strings.Builder

	fancy := display.EmojiEnabled() && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	for _, line := range commonbanner.Lines(m.banner, fancy) {
		b.WriteString(m.styles.title.Render(line))
		b.WriteString("\n")
	}

	// Navigation tabs
	tabs := []string{"1: Links", "2: Stats", "3: Settings"}
	for i, t := range tabs {
		if view(i) == m.activeView {
			b.WriteString(m.styles.activeTab.Render(t))
		} else {
			b.WriteString(m.styles.tab.Render(t))
		}
	}
	b.WriteString("\n")
	b.WriteString(strings.Repeat("─", min(m.width, 80)))
	b.WriteString("\n")

	// Content area
	switch m.activeView {
	case viewLinks:
		b.WriteString(m.renderLinks())
	case viewStats:
		b.WriteString(m.renderStatsPanel())
	case viewSettings:
		b.WriteString(m.renderSettings())
	}

	// Help bar
	if m.revoked {
		b.WriteString(m.styles.help.Render("l: re-login  q: quit"))
	} else {
		b.WriteString(m.styles.help.Render("j/k: navigate  r: refresh  q: quit"))
	}

	return b.String()
}

func (m model) renderLinks() string {
	var b strings.Builder

	if m.loading {
		return m.styles.muted.Render("\n  Loading links...")
	}
	if m.err != "" {
		return m.styles.error.Render("\n  Error: " + m.err)
	}
	if len(m.links) == 0 {
		return m.styles.muted.Render("\n  No links found. Use 'caslink-cli create <url>' to add one.")
	}

	// Column header
	b.WriteString(m.styles.muted.Render(
		fmt.Sprintf("  %-12s %-40s %s\n", "CODE", "URL", "CREATED"),
	))

	maxURL := m.width - 30
	if maxURL < 20 {
		maxURL = 20
	}
	if maxURL > 60 {
		maxURL = 60
	}

	for i, l := range m.links {
		urlDisplay := l.URL
		if len(urlDisplay) > maxURL {
			urlDisplay = urlDisplay[:maxURL-1] + "…"
		}
		line := fmt.Sprintf("  %-12s %-*s %s", l.Code, maxURL, urlDisplay, commonformat.TimestampLocale(m.cfg.Lang, l.CreatedAt))
		if i == m.cursor {
			b.WriteString(m.styles.selected.Render(line))
		} else {
			b.WriteString(m.styles.normal.Render(line))
		}
		b.WriteString("\n")
	}

	return b.String()
}

func (m model) renderStatsPanel() string {
	if len(m.links) == 0 {
		return m.styles.muted.Render("\n  No links available for stats.")
	}
	if m.cursor >= len(m.links) {
		return m.styles.muted.Render("\n  Select a link from the Links tab first.")
	}
	l := m.links[m.cursor]
	if m.statsLoading {
		return m.styles.muted.Render("\n  Loading statistics…")
	}
	if m.err != "" {
		return m.styles.error.Render("\n  Error: " + m.err)
	}
	if m.stats == nil {
		return m.styles.muted.Render("\n  Statistics are not available.")
	}
	lang := m.cfg.Lang
	return fmt.Sprintf(
		"\n  Link:        %s\n  URL:         %s\n  Short:       %s\n  Clicks:      %s\n  Unique IPs:  %s\n  Last 24h:    %s\n  Last 7 days: %s\n  Last 30 days: %s\n",
		l.Code, l.URL, l.ShortURL,
		commonformat.Count(lang, int64(m.stats.TotalClicks)), commonformat.Count(lang, int64(m.stats.UniqueIPs)),
		commonformat.Count(lang, int64(m.stats.Last24h)), commonformat.Count(lang, int64(m.stats.Last7d)), commonformat.Count(lang, int64(m.stats.Last30d)),
	)
}

func (m model) renderSettings() string {
	return fmt.Sprintf(
		"\n  Server: %s\n  Token:  %s\n  Lang:   %s\n  Color:  %s\n",
		m.cfg.Server,
		maskToken(m.cfg.Token),
		m.cfg.Lang,
		m.cfg.Color,
	)
}

// maskToken returns a safe display version of a token.
func maskToken(tok string) string {
	if tok == "" {
		return "(none)"
	}
	if len(tok) <= 8 {
		return strings.Repeat("•", len(tok))
	}
	return tok[:4] + strings.Repeat("•", len(tok)-8) + tok[len(tok)-4:]
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
