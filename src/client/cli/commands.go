// Package cli implements the cobra command tree for caslink-cli.
package cli

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/webappsgo/caslink/src/client/config"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/common/urlutil"
)

// GlobalFlags holds values parsed from persistent root flags.
// Exported so main.go can populate it before handing off to cobra.
type GlobalFlags struct {
	Server string
	Token  string
	User   string
	Prompt bool
	Output string
	Debug  bool
}

// apiResponse mirrors the server's standard JSON envelope.
type apiResponse struct {
	OK      bool            `json:"ok"`
	Data    json.RawMessage `json:"data,omitempty"`
	Error   string          `json:"error,omitempty"`
	Message string          `json:"message,omitempty"`
}

// linkRecord is a single link as returned by the API.
type linkRecord struct {
	Code      string     `json:"short_code"`
	URL       string     `json:"long_url"`
	ShortURL  string     `json:"short_url"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

type urlListResponse struct {
	URLs []*linkRecord `json:"urls"`
}

// statsRecord holds per-link analytics.
type statsRecord struct {
	Code         string          `json:"short_code"`
	TotalClicks  int64           `json:"total_clicks"`
	UniqueClicks int64           `json:"unique_ips"`
	Countries    []countryCount  `json:"countries,omitempty"`
	Referrers    []referrerCount `json:"top_referers,omitempty"`
}

type countryCount struct {
	Country string `json:"country"`
	Count   int64  `json:"count"`
}

type referrerCount struct {
	Referrer string `json:"referer"`
	Count    int64  `json:"count"`
}

// client wraps an http.Client with auth, base URL, and cluster failover
// per AI.md PART 33.
type client struct {
	base       string
	cluster    []string // additional URLs to try on primary failure
	token      string
	apiVersion string // API URL version segment (e.g. "v1"), from /api/autodiscover
	http       *http.Client
	output     string
	debug      bool
	user       string
	retry      int
	retryDelay time.Duration
	cfg        *config.CLIConfig // kept for cluster persistence
}

func (c *client) apiVersionSegment() string {
	if c.apiVersion == "" {
		return "v1"
	}
	return c.apiVersion
}

func validClusterURL(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Hostname() != ""
}

func newClient(cfg *config.CLIConfig, gf GlobalFlags) *client {
	base := cfg.Server
	if gf.Server != "" {
		base = gf.Server
	}
	tok := cfg.Token
	if gf.Token != "" {
		tok = gf.Token
	}
	out := cfg.OutputFormat
	if gf.Output != "" {
		out = gf.Output
	}
	ver := cfg.APIVersion
	if ver == "" {
		ver = "v1"
	}
	timeout, err := time.ParseDuration(cfg.Timeout)
	if err != nil || timeout <= 0 {
		timeout = 30 * time.Second
	}
	retries, retryDelay := cfg.RetryPolicy()
	return &client{
		base:       strings.TrimRight(base, "/"),
		cluster:    cfg.Cluster,
		token:      tok,
		apiVersion: ver,
		http:       &http.Client{Timeout: timeout},
		output:     out,
		debug:      gf.Debug,
		user:       gf.User,
		retry:      retries,
		retryDelay: retryDelay,
		cfg:        cfg,
	}
}

// urlResourcePath selects the user's or organization's URL API context.
// With no --user flag, the server's token-scoped /urls route is used.
func (c *client) urlResourcePath(code string) (string, error) {
	base := "/urls"
	name := strings.TrimSpace(c.user)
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
			var resolved struct {
				Type string `json:"type"`
				Name string `json:"name"`
			}
			ar, err := c.doWithFailover(http.MethodGet, "/users/resolve/"+url.PathEscape(name), nil)
			if err != nil {
				return "", fmt.Errorf("resolve --user %q: %w", name, err)
			}
			if err := json.Unmarshal(ar.Data, &resolved); err != nil {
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

// getBytesWithFailover fetches a binary response such as the QR image.
func (c *client) getBytesWithFailover(path string) ([]byte, error) {
	base := c.base
	bases := append([]string{base}, c.cluster...)
	var lastErr error
	ctx, cancel := c.requestContext(context.Background())
	defer cancel()
	for _, candidate := range bases {
		c.base = strings.TrimRight(candidate, "/")
		var responseStatus int
		var responseStatusErr *httpretry.HTTPStatusError
		var data []byte
		err := httpretry.DoWithResponse(ctx, c.http, c.retry, c.retryDelay, func(requestCtx context.Context) (*http.Request, error) {
			requestURL := urlutil.BuildAPIURL(c.base, "/api/{api_version}"+path, map[string]string{"api_version": c.apiVersionSegment()}, nil)
			if requestURL == "" {
				return nil, fmt.Errorf("invalid server URL")
			}
			req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, requestURL, nil)
			if err != nil {
				return nil, err
			}
			if c.token != "" {
				req.Header.Set("Authorization", "Bearer "+c.token)
			}
			return req, nil
		}, func(resp *http.Response) error {
			responseStatus = resp.StatusCode
			responseStatusErr = httpretry.StatusError(resp)
			var readErr error
			data, readErr = io.ReadAll(resp.Body)
			if readErr != nil {
				return readErr
			}
			if resp.ContentLength > int64(len(data)) {
				return io.ErrUnexpectedEOF
			}
			if httpretry.CanRetry(http.MethodGet, resp.Header, responseStatusErr) {
				return responseStatusErr
			}
			return nil
		})
		if err != nil {
			lastErr = err
			if ctx.Err() != nil || !canFailoverRequest(http.MethodGet, err) {
				break
			}
			continue
		}
		if responseStatus >= 200 && responseStatus < 300 {
			c.base = strings.TrimRight(candidate, "/")
			if c.base != base && c.cfg != nil {
				c.cfg.Server = c.base
				_ = config.SaveCLIConfig(c.cfg)
			}
			return data, nil
		}
		var apiErr apiResponse
		if json.Unmarshal(data, &apiErr) == nil && !apiErr.OK {
			if canFailoverRequest(http.MethodGet, responseStatusErr) && ctx.Err() == nil {
				lastErr = responseStatusErr
				continue
			}
			c.base = base
			if apiErr.Message != "" {
				return nil, fmt.Errorf("[%s] %s", apiErr.Error, apiErr.Message)
			}
			return nil, fmt.Errorf("server error: %s", apiErr.Error)
		}
		lastErr = responseStatusErr
		if canFailoverRequest(http.MethodGet, lastErr) && ctx.Err() == nil {
			continue
		}
		c.base = base
		return nil, lastErr
	}
	c.base = base
	if ctx.Err() != nil && lastErr == nil {
		lastErr = ctx.Err()
	}
	return nil, fmt.Errorf("QR request failed: %w", lastErr)
}

// renderQR converts the server's PNG response into a monochrome terminal QR.
func renderQR(w io.Writer, data []byte) error {
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("decode QR image: %w", err)
	}
	bounds := img.Bounds()
	black := func(x, y int) bool {
		if x >= bounds.Max.X || y >= bounds.Max.Y {
			return false
		}
		r, g, b, _ := img.At(x, y).RGBA()
		return (299*r+587*g+114*b)/1000 < 0x8000
	}
	for y := bounds.Min.Y; y < bounds.Max.Y; y += 2 {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			top, bottom := black(x, y), black(x, y+1)
			switch {
			case top && bottom:
				_, err = io.WriteString(w, "█")
			case top:
				_, err = io.WriteString(w, "▀")
			case bottom:
				_, err = io.WriteString(w, "▄")
			default:
				_, err = io.WriteString(w, " ")
			}
			if err != nil {
				return err
			}
		}
		if _, err = io.WriteString(w, "\n"); err != nil {
			return err
		}
	}
	return nil
}

// refreshCluster calls the health endpoint against the primary URL and updates
// the cluster list in the config when the cached data is stale (>30 minutes).
// Errors are non-fatal — the existing cluster list is kept.
func (c *client) refreshCluster() {
	if c.cfg == nil {
		return
	}
	// Skip refresh if cache is fresh (< 30 minutes old).
	if c.cfg.ClusterRefreshedAt > 0 &&
		time.Now().Unix()-c.cfg.ClusterRefreshedAt < 30*60 {
		return
	}
	response, err := c.doWithFailover(http.MethodGet, "/server/healthz", nil)
	if err != nil {
		return
	}
	var health struct {
		Cluster struct {
			Primary string   `json:"primary"`
			Nodes   []string `json:"nodes"`
		} `json:"cluster"`
	}
	if json.Unmarshal(response.Data, &health) != nil {
		return
	}
	primary := strings.TrimRight(health.Cluster.Primary, "/")
	if primary != "" && validClusterURL(primary) {
		c.base = primary
		c.cfg.Server = primary
	}
	c.cluster = c.cluster[:0]
	for _, node := range health.Cluster.Nodes {
		node = strings.TrimRight(node, "/")
		if node != "" && validClusterURL(node) && node != strings.TrimRight(c.cfg.Server, "/") {
			c.cluster = append(c.cluster, node)
		}
	}
	c.cfg.Cluster = append([]string(nil), c.cluster...)
	c.cfg.ClusterRefreshedAt = time.Now().Unix()
	_ = config.SaveCLIConfig(c.cfg) // non-fatal if save fails
}

// businessError wraps a successfully-decoded {"ok":false,...} response from
// the server (an HTTP 4xx/5xx business error), as opposed to a connection-
// level failure (network error, non-decodable body). doWithFailover must
// never retry a businessError against other cluster members — the primary
// was reached and legitimately rejected the request.
type businessError struct {
	err        error
	status     int
	code       string
	retryAfter time.Duration
}

func (e *businessError) Error() string { return e.err.Error() }
func (e *businessError) Unwrap() error {
	return errors.Join(e.err, &httpretry.HTTPStatusError{Status: e.status, RetryAfter: e.retryAfter})
}
func (e *businessError) ExitCode() int {
	switch e.status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return 77
	case http.StatusNotFound:
		return 66
	case http.StatusUnprocessableEntity:
		if e.code == "VALIDATION_FAILED" {
			return 65
		}
	}
	return 1
}

// RevokedTokenError signals a token rejected after its server-side revocation or expiry.
type RevokedTokenError struct{ cleanupErr error }

func (e RevokedTokenError) Error() string {
	message := "Error: your API token has been revoked or has expired. Run 'caslink-cli login' to re-authenticate."
	if e.cleanupErr != nil {
		message += "\nWarning: could not clear cached credentials: " + e.cleanupErr.Error()
	}
	return message
}
func (RevokedTokenError) ExitCode() int { return 77 }

// UsageError identifies invalid command-line syntax for the shared exit code.
type UsageError struct{ err error }

func (e UsageError) Error() string { return e.err.Error() }
func (e UsageError) Unwrap() error { return e.err }
func (UsageError) ExitCode() int   { return 2 }

// ConnectionError identifies transport failures when the server cannot be reached.
type ConnectionError struct{ err error }

func (e ConnectionError) Error() string { return e.err.Error() }
func (e ConnectionError) Unwrap() error { return e.err }
func (ConnectionError) ExitCode() int   { return 69 }

// ConfigError identifies malformed or missing client configuration.
type ConfigError struct{ err error }

func (e ConfigError) Error() string { return e.err.Error() }
func (e ConfigError) Unwrap() error { return e.err }
func (ConfigError) ExitCode() int   { return 78 }

func usageArgs(validate cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd, args); err != nil {
			return UsageError{err: err}
		}
		return nil
	}
}

// doWithFailover wraps do() with cluster failover per AI.md PART 33.
// On a connection-level error to the primary, each cluster URL is tried in
// order. The first success promotes that URL for the rest of the session.
// 4xx business errors (including 401) are never retried or failed over.
func (c *client) doWithFailover(method, path string, body io.Reader) (*apiResponse, error) {
	ctx, cancel := c.requestContext(context.Background())
	defer cancel()
	var payload []byte
	if body != nil {
		var readErr error
		payload, readErr = io.ReadAll(body)
		if readErr != nil {
			return nil, readErr
		}
	}
	request := func(base string) (*apiResponse, error) {
		previous := c.base
		c.base = base
		defer func() { c.base = previous }()
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(payload)
		}
		return c.doWithContext(ctx, method, path, reader)
	}
	ar, err := request(c.base)
	if err == nil {
		return ar, nil
	}
	if ctx.Err() != nil {
		return nil, err
	}
	// Fail over only after connection failures or exhausted 5xx retries.
	var bizErr *businessError
	if errors.As(err, &bizErr) {
		if !canFailoverRequest(method, err) {
			return nil, err
		}
	} else if !canFailoverRequest(method, err) {
		return nil, err
	}
	if len(c.cluster) == 0 {
		return nil, err
	}
	lastErr := err
	for _, alt := range c.cluster {
		if ctx.Err() != nil {
			break
		}
		altBase := strings.TrimRight(alt, "/")
		if altBase == c.base {
			continue
		}
		saved := c.base
		ar2, err2 := request(altBase)
		if err2 == nil {
			c.base = altBase
			if c.debug {
				fmt.Fprintf(os.Stderr, "cluster failover: promoted %s (was %s)\n", altBase, saved)
			}
			if c.cfg != nil {
				c.cfg.Server = altBase
				_ = config.SaveCLIConfig(c.cfg)
			}
			return ar2, nil
		}
		if errors.As(err2, &bizErr) && !canFailoverRequest(method, err2) {
			return nil, err2
		}
		if !errors.As(err2, &bizErr) && !canFailoverRequest(method, err2) {
			return nil, err2
		}
		lastErr = err2
	}
	return nil, fmt.Errorf("cannot reach caslink server at any of %d configured URLs (last error: %w)",
		1+len(c.cluster), lastErr)
}

func (c *client) do(method, path string, body io.Reader) (*apiResponse, error) {
	ctx, cancel := c.requestContext(context.Background())
	defer cancel()
	return c.doWithContext(ctx, method, path, body)
}

func (c *client) doWithContext(ctx context.Context, method, path string, body io.Reader) (*apiResponse, error) {
	if c.base == "" {
		return nil, ConfigError{err: fmt.Errorf("no server is configured; use --server or run login")}
	}
	var payload []byte
	if body != nil {
		var err error
		payload, err = io.ReadAll(body)
		if err != nil {
			return nil, fmt.Errorf("read request body: %w", err)
		}
	}
	var responseStatus int
	var responseStatusErr *httpretry.HTTPStatusError
	var ar apiResponse
	err := httpretry.DoWithResponse(ctx, c.http, c.retry, c.retryDelay, func(requestCtx context.Context) (*http.Request, error) {
		requestURL := urlutil.BuildAPIURL(c.base, "/api/{api_version}"+path, map[string]string{"api_version": c.apiVersionSegment()}, nil)
		if requestURL == "" {
			return nil, fmt.Errorf("invalid server URL")
		}
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(requestCtx, method, requestURL, reader)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if c.debug {
			_, _ = fmt.Fprintf(os.Stderr, ">> %s %s\n", method, requestURL)
		}
		return req, nil
	}, func(resp *http.Response) error {
		responseStatus = resp.StatusCode
		responseStatusErr = httpretry.StatusError(resp)
		if responseStatus == http.StatusNoContent {
			ar = apiResponse{OK: true}
			return nil
		}
		var attemptResponse apiResponse
		decodeErr := json.NewDecoder(resp.Body).Decode(&attemptResponse)
		if decodeErr != nil {
			if responseStatus < http.StatusOK || responseStatus >= http.StatusMultipleChoices {
				if httpretry.CanRetry(method, nil, responseStatusErr) {
					return responseStatusErr
				}
				return nil
			}
			return decodeErr
		}
		ar = attemptResponse
		if httpretry.CanRetry(method, nil, responseStatusErr) {
			return responseStatusErr
		}
		return nil
	})
	if err != nil {
		var statusError *httpretry.HTTPStatusError
		if errors.As(err, &statusError) {
			responseStatusErr = statusError
		} else {
			var requestError *httpretry.RequestError
			if errors.As(err, &requestError) {
				return nil, ConnectionError{err: fmt.Errorf("request failed: %w", err)}
			}
			return nil, fmt.Errorf("decode response (HTTP %d): %w", responseStatus, err)
		}
	}
	if responseStatus == http.StatusNoContent {
		return &apiResponse{OK: true}, nil
	}

	// Handle token revocation per AI.md PART 33.
	// On TOKEN_REVOKED or TOKEN_EXPIRED the CLI clears the cached token
	// so the next invocation prompts for fresh credentials.
	if responseStatus == http.StatusUnauthorized &&
		(ar.Error == "TOKEN_REVOKED" || ar.Error == "TOKEN_EXPIRED") {
		rejectedToken := c.token
		c.token = ""
		var cleanupErr error
		if c.cfg != nil && c.cfg.Token == rejectedToken {
			c.cfg.Token = ""
			cleanupErr = config.SaveCLIConfig(c.cfg)
		}
		if tokenFile, err := config.GetTokenFile(); err == nil {
			if contents, readErr := os.ReadFile(tokenFile); readErr == nil && strings.TrimSpace(string(contents)) == rejectedToken {
				if removeErr := os.Remove(tokenFile); removeErr != nil {
					cleanupErr = errors.Join(cleanupErr, removeErr)
				}
			}
		}
		return nil, RevokedTokenError{cleanupErr: cleanupErr}
	}

	if !ar.OK || responseStatus < http.StatusOK || responseStatus >= http.StatusMultipleChoices {
		if ar.Message != "" {
			return nil, &businessError{err: fmt.Errorf("[%s] %s", ar.Error, ar.Message), status: responseStatus, code: ar.Error, retryAfter: responseStatusErr.RetryAfter}
		}
		if ar.Error != "" {
			return nil, &businessError{err: fmt.Errorf("server error: %s", ar.Error), status: responseStatus, code: ar.Error, retryAfter: responseStatusErr.RetryAfter}
		}
		return nil, &businessError{err: fmt.Errorf("server returned HTTP %d", responseStatus), status: responseStatus, retryAfter: responseStatusErr.RetryAfter}
	}
	return &ar, nil
}

func (c *client) requestContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	timeout := 30 * time.Second
	if c != nil && c.http != nil && c.http.Timeout > 0 {
		timeout = c.http.Timeout
	}
	return context.WithTimeout(parent, timeout)
}

func canFailoverRequest(method string, err error) bool {
	return httpretry.CanRetry(method, nil, err)
}

// BuildRootCmd constructs and returns the root cobra command.
func BuildRootCmd(cfg *config.CLIConfig, gf *GlobalFlags) *cobra.Command {
	root := &cobra.Command{
		Use:           "caslink-cli",
		Short:         "CLI client for caslink URL shortener",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return UsageError{err: err}
	})

	root.PersistentFlags().StringVar(&gf.Server, "server", gf.Server, "caslink server URL (overrides config)")
	root.PersistentFlags().StringVar(&gf.Token, "token", gf.Token, "API bearer token (overrides config)")
	root.PersistentFlags().StringVar(&gf.User, "user", gf.User, "user or organization context (@user or +org)")
	root.PersistentFlags().BoolVar(&gf.Prompt, "prompt", gf.Prompt, "prompt for a fresh API token")
	root.PersistentFlags().StringVar(&gf.Output, "output", gf.Output, "output format: table|json|csv")
	root.PersistentFlags().BoolVar(&gf.Debug, "debug", gf.Debug, "enable debug output")
	for _, name := range []string{"server", "token", "user", "output"} {
		root.PersistentFlags().Lookup(name).DefValue = ""
	}

	root.AddCommand(
		loginCmd(cfg, gf),
		logoutCmd(cfg),
		listCmd(cfg, gf),
		createCmd(cfg, gf),
		getCmd(cfg, gf),
		deleteCmd(cfg, gf),
		qrCmd(cfg, gf),
		statsCmd(cfg, gf),
		versionCmd(),
	)
	return root
}

// loginCmd authenticates and saves the token to config.
func loginCmd(cfg *config.CLIConfig, gf *GlobalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "login",
		Short: "Authenticate with the caslink server",
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			tok := gf.Token
			if gf.Prompt {
				tok = ""
			}
			if tok == "" {
				if _, err := fmt.Fprint(cmd.OutOrStdout(), "Token: "); err != nil {
					return fmt.Errorf("write token prompt: %w", err)
				}
				if term.IsTerminal(int(os.Stdin.Fd())) {
					data, err := term.ReadPassword(int(os.Stdin.Fd()))
					if _, writeErr := fmt.Fprintln(cmd.OutOrStdout()); writeErr != nil {
						return fmt.Errorf("write token prompt newline: %w", writeErr)
					}
					if err != nil {
						return fmt.Errorf("read token: %w", err)
					}
					tok = string(data)
				} else if _, err := fmt.Fscan(cmd.InOrStdin(), &tok); err != nil {
					return fmt.Errorf("read token: %w", err)
				}
			}
			tok = strings.TrimSpace(tok)
			if tok == "" {
				return fmt.Errorf("token cannot be empty")
			}
			// Verify the supplied credential before changing the saved login.
			loginFlags := *gf
			loginFlags.Token = tok
			c := newClient(cfg, loginFlags)
			if _, err := c.doWithFailover(http.MethodGet, "/server/auth/check", nil); err != nil {
				return fmt.Errorf("authenticate: %w", err)
			}
			cfg.Token = tok
			// Refresh the health response to populate the cluster list (PART 33).
			c.refreshCluster()
			if err := config.SaveCLIConfig(cfg); err != nil {
				return fmt.Errorf("save config: %w", err)
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), "Logged in. Token saved to config."); err != nil {
				return fmt.Errorf("write login confirmation: %w", err)
			}
			return nil
		},
	}
}

// logoutCmd clears the saved token from config.
func logoutCmd(cfg *config.CLIConfig) *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Clear saved credentials",
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg.Token = ""
			if err := config.SaveCLIConfig(cfg); err != nil {
				return fmt.Errorf("save config: %w", err)
			}
			// Also remove token file if present.
			tf, err := config.GetTokenFile()
			if err == nil {
				_ = os.Remove(tf)
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), "Logged out."); err != nil {
				return fmt.Errorf("write logout confirmation: %w", err)
			}
			return nil
		},
	}
}

// listCmd fetches and displays all links.
func listCmd(cfg *config.CLIConfig, gf *GlobalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all links",
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			c := newClient(cfg, *gf)
			path, err := c.urlResourcePath("")
			if err != nil {
				return err
			}
			ar, err := c.doWithFailover(http.MethodGet, path, nil)
			if err != nil {
				return err
			}
			var page urlListResponse
			if err := json.Unmarshal(ar.Data, &page); err != nil {
				return fmt.Errorf("parse links: %w", err)
			}
			links := make([]linkRecord, 0, len(page.URLs))
			for _, link := range page.URLs {
				if link != nil {
					link.ShortURL = c.base + "/" + link.Code
					links = append(links, *link)
				}
			}
			return renderLinks(cmd.OutOrStdout(), links, c.output, c.cfg.Lang)
		},
	}
}

// createCmd creates a new short link.
func createCmd(cfg *config.CLIConfig, gf *GlobalFlags) *cobra.Command {
	var code string
	cmd := &cobra.Command{
		Use:   "create <url>",
		Short: "Create a new short link",
		Args:  usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c := newClient(cfg, *gf)
			payload := fmt.Sprintf(`{"url":%q`, args[0])
			if code != "" {
				payload += fmt.Sprintf(`,"custom_code":%q`, code)
			}
			payload += "}"
			path, err := c.urlResourcePath("")
			if err != nil {
				return err
			}
			ar, err := c.doWithFailover(http.MethodPost, path, strings.NewReader(payload))
			if err != nil {
				return err
			}
			var link linkRecord
			if err := json.Unmarshal(ar.Data, &link); err != nil {
				return fmt.Errorf("parse link: %w", err)
			}
			link.ShortURL = c.base + "/" + link.Code
			return renderLinks(cmd.OutOrStdout(), []linkRecord{link}, c.output, c.cfg.Lang)
		},
	}
	cmd.Flags().StringVar(&code, "code", "", "custom short code (auto-generated if empty)")
	return cmd
}

// getCmd retrieves a single link by code.
func getCmd(cfg *config.CLIConfig, gf *GlobalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "get <code>",
		Short: "Get link details",
		Args:  usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c := newClient(cfg, *gf)
			path, err := c.urlResourcePath(args[0])
			if err != nil {
				return err
			}
			ar, err := c.doWithFailover(http.MethodGet, path, nil)
			if err != nil {
				return err
			}
			var link linkRecord
			if err := json.Unmarshal(ar.Data, &link); err != nil {
				return fmt.Errorf("parse link: %w", err)
			}
			link.ShortURL = c.base + "/" + link.Code
			return renderLinks(cmd.OutOrStdout(), []linkRecord{link}, c.output, c.cfg.Lang)
		},
	}
}

// deleteCmd removes a link by code.
func deleteCmd(cfg *config.CLIConfig, gf *GlobalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "delete <code>",
		Short: "Delete a link",
		Args:  usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c := newClient(cfg, *gf)
			path, err := c.urlResourcePath(args[0])
			if err != nil {
				return err
			}
			_, err = c.doWithFailover(http.MethodDelete, path, nil)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Deleted link %s\n", args[0]); err != nil {
				return fmt.Errorf("write link deletion confirmation: %w", err)
			}
			return nil
		},
	}
}

// qrCmd prints the QR code for a link to the terminal.
func qrCmd(cfg *config.CLIConfig, gf *GlobalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "qr <code>",
		Short: "Display QR code in terminal",
		Args:  usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c := newClient(cfg, *gf)
			data, err := c.getBytesWithFailover("/qr/" + url.PathEscape(args[0]))
			if err != nil {
				return err
			}
			return renderQR(cmd.OutOrStdout(), data)
		},
	}
}

// statsCmd shows click analytics for a link.
func statsCmd(cfg *config.CLIConfig, gf *GlobalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "stats <code>",
		Short: "Show analytics for a link",
		Args:  usageArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			c := newClient(cfg, *gf)
			path, err := c.urlResourcePath(args[0])
			if err != nil {
				return err
			}
			ar, err := c.doWithFailover(http.MethodGet, path+"/stats", nil)
			if err != nil {
				return err
			}
			var s statsRecord
			if err := json.Unmarshal(ar.Data, &s); err != nil {
				return fmt.Errorf("parse stats: %w", err)
			}
			return renderStats(cmd.OutOrStdout(), s, c.output, c.cfg.Lang)
		},
	}
}

// versionCmd prints version information.
func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Show version information",
		Args:  usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), versionString()); err != nil {
				return fmt.Errorf("write version: %w", err)
			}
			return nil
		},
	}
}

// versionString is filled by the main package via a package-level variable.
var versionString = func() string { return "caslink-cli dev" }

// SetVersionString allows main.go to inject the full version string.
func SetVersionString(fn func() string) { versionString = fn }

// renderLinks writes link records in the requested format.
func renderLinks(w io.Writer, links []linkRecord, format, lang string) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(links)
	case "csv":
		cw := csv.NewWriter(w)
		if err := cw.Write([]string{"code", "url", "short_url", "created_at"}); err != nil {
			return err
		}
		for _, l := range links {
			if err := cw.Write([]string{
				l.Code, l.URL, l.ShortURL,
				l.CreatedAt.Format(time.RFC3339),
			}); err != nil {
				return err
			}
		}
		cw.Flush()
		return cw.Error()
	default: // table
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		if _, err := fmt.Fprintln(tw, "CODE\tURL\tCREATED"); err != nil {
			return err
		}
		for _, l := range links {
			if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\n",
				l.Code, l.URL, commonformat.TimestampLocale(lang, l.CreatedAt)); err != nil {
				return err
			}
		}
		return tw.Flush()
	}
}

// renderStats writes analytics in the requested format.
func renderStats(w io.Writer, s statsRecord, format, lang string) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(s)
	case "csv":
		cw := csv.NewWriter(w)
		if err := cw.Write([]string{"short_code", "total_clicks", "unique_ips"}); err != nil {
			return err
		}
		if err := cw.Write([]string{s.Code, fmt.Sprintf("%d", s.TotalClicks), fmt.Sprintf("%d", s.UniqueClicks)}); err != nil {
			return err
		}
		cw.Flush()
		return cw.Error()
	default: // table
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		if _, err := fmt.Fprintf(tw, "Code:\t%s\n", s.Code); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(tw, "Total clicks:\t%s\n", commonformat.Count(lang, s.TotalClicks)); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(tw, "Unique IPs:\t%s\n", commonformat.Count(lang, s.UniqueClicks)); err != nil {
			return err
		}
		if len(s.Countries) > 0 {
			if _, err := fmt.Fprintln(tw, ""); err != nil {
				return err
			}
			if _, err := fmt.Fprintln(tw, "COUNTRY\tCLICKS"); err != nil {
				return err
			}
			for _, c := range s.Countries {
				if _, err := fmt.Fprintf(tw, "%s\t%s\n", c.Country, commonformat.Count(lang, c.Count)); err != nil {
					return err
				}
			}
		}
		if len(s.Referrers) > 0 {
			if _, err := fmt.Fprintln(tw, ""); err != nil {
				return err
			}
			if _, err := fmt.Fprintln(tw, "REFERRER\tCLICKS"); err != nil {
				return err
			}
			for _, r := range s.Referrers {
				if _, err := fmt.Fprintf(tw, "%s\t%s\n", r.Referrer, commonformat.Count(lang, r.Count)); err != nil {
					return err
				}
			}
		}
		return tw.Flush()
	}
}
