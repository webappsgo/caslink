//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	cdpFetch "github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/target"
	cdpwebauthn "github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

const testPassword = "E2E-Only-Password-2026!"

var testRegistrationIP atomic.Uint32

type testClientIPTransport struct {
	base http.RoundTripper
	ip   string
}

func (transport testClientIPTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	clone.Header = request.Header.Clone()
	clone.Header.Set("X-Forwarded-For", transport.ip)
	return transport.base.RoundTrip(clone)
}

func nextTestClientIP() string {
	sequence := testRegistrationIP.Add(1) - 1
	return testClientIPForSequence(sequence)
}

func testClientIPForSequence(sequence uint32) string {
	sequence %= 2 * 65536
	return fmt.Sprintf("198.%d.%d.%d", 18+sequence/65536, sequence/256%256, sequence%256)
}

func TestTestClientIPPoolExceedsPageMatrixSize(t *testing.T) {
	seen := make(map[string]struct{}, 4096)
	for sequence := uint32(0); sequence < 4096; sequence++ {
		ip := testClientIPForSequence(sequence)
		if _, exists := seen[ip]; exists {
			t.Fatalf("test client IP pool repeats at sequence %d: %s", sequence, ip)
		}
		seen[ip] = struct{}{}
	}
}

func capture[T any](action chromedp.Action[T], destination *T) chromedp.Action[chromedp.Void] {
	return func(ctx context.Context, target *chromedp.Target) (chromedp.Void, error) {
		value, err := action(ctx, target)
		if err == nil {
			*destination = value
		}
		return chromedp.Void{}, err
	}
}

func captureAttribute(selector, name string, value *string, exists *bool) chromedp.Action[chromedp.Void] {
	return func(ctx context.Context, target *chromedp.Target) (chromedp.Void, error) {
		result, err := chromedp.AttributeValue(selector, name)(ctx, target)
		if err == nil {
			*value, *exists = result.Value, result.Exists
		}
		return chromedp.Void{}, err
	}
}

type createdUser struct {
	client   *http.Client
	session  *http.Cookie
	csrf     *http.Cookie
	username string
}

func baseURL(t *testing.T) string {
	t.Helper()
	base := strings.TrimRight(os.Getenv("E2E_BASE_URL"), "/")
	if base == "" {
		t.Fatal("E2E_BASE_URL is required")
	}
	return base
}

func adminPath() string {
	path := strings.Trim(os.Getenv("E2E_ADMIN_PATH"), "/")
	if path == "" {
		return "admin"
	}
	return path
}

func csrfToken(t *testing.T, document string) string {
	t.Helper()
	match := regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`).FindStringSubmatch(document)
	if len(match) != 2 || match[1] == "" {
		t.Fatal("server-rendered page did not include a CSRF token")
	}
	return html.UnescapeString(match[1])
}

func hiddenInputValue(t *testing.T, document, name string) string {
	t.Helper()
	pattern := `<input[^>]*name="` + regexp.QuoteMeta(name) + `"[^>]*value="([^"]*)"`
	match := regexp.MustCompile(pattern).FindStringSubmatch(document)
	if len(match) != 2 || match[1] == "" {
		t.Fatalf("server-rendered page omitted hidden %q input", name)
	}
	return html.UnescapeString(match[1])
}

func registerTestUser(t *testing.T) createdUser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	clientIP := nextTestClientIP()
	client := &http.Client{
		Jar: jar, Timeout: 15 * time.Second,
		Transport: testClientIPTransport{base: http.DefaultTransport, ip: clientIP},
	}
	pageRequest, err := http.NewRequest(http.MethodGet, baseURL(t)+"/server/auth/register", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(pageRequest)
	if err != nil {
		t.Fatalf("load registration page: %v", err)
	}
	document, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("registration page status = %d, error = %v", response.StatusCode, readErr)
	}
	csrf := csrfToken(t, string(document))
	username := fmt.Sprintf("e2e-%d", time.Now().UnixNano())
	payload, _ := json.Marshal(map[string]string{"username": username, "email": username + "@example.test", "password": testPassword})
	req, err := http.NewRequest(http.MethodPost, baseURL(t)+"/api/v1/server/auth/register", strings.NewReader(string(payload)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	response, err = client.Do(req)
	if err != nil {
		t.Fatalf("register E2E user: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusCreated {
		t.Fatalf("user registration status = %d, error = %v, response = %s", response.StatusCode, readErr, body)
	}
	for _, cookie := range response.Cookies() {
		if cookie.Name == "user_session" {
			created := createdUser{client: client, session: cookie, username: username}
			cookieURL, _ := url.Parse(baseURL(t))
			for _, jarCookie := range jar.Cookies(cookieURL) {
				if jarCookie.Name == "csrf_token" {
					created.csrf = jarCookie
				}
			}
			return created
		}
	}
	t.Fatal("registration response did not set user_session")
	return createdUser{}
}

func dashboard(t *testing.T, user createdUser) (string, string) {
	t.Helper()
	response, err := user.client.Get(baseURL(t) + "/users/dashboard")
	if err != nil {
		t.Fatalf("load dashboard: %v", err)
	}
	document, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("dashboard status = %d, error = %v", response.StatusCode, readErr)
	}
	return string(document), csrfToken(t, string(document))
}

func createWithoutJavaScript(t *testing.T, user createdUser, destination string) string {
	t.Helper()
	document, csrf := dashboard(t, user)
	if !strings.Contains(document, `id="create-form"`) {
		t.Fatal("dashboard did not render its native short-link form")
	}
	client := *user.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := (&client).PostForm(baseURL(t)+"/urls", url.Values{"csrf_token": {csrf}, "long_url": {destination}})
	if err != nil {
		t.Fatalf("submit short-link form: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("native form response = %d, want 303", response.StatusCode)
	}
	location, err := response.Location()
	if err != nil || location.Query().Get("created") == "" {
		t.Fatalf("short-link redirect = %v, error = %v", location, err)
	}
	return location.Query().Get("created")
}

func TestTier1SSRNativeShortLinkFlow(t *testing.T) {
	client := &http.Client{Timeout: 15 * time.Second}
	for _, route := range []struct{ path, content string }{
		{"/server/about", "About"}, {"/server/help", "Help"}, {"/server/privacy", "Privacy"},
		{"/server/terms", "Terms"}, {"/server/auth/login", "Sign In"},
	} {
		response, err := client.Get(baseURL(t) + route.path)
		if err != nil {
			t.Fatalf("GET %s: %v", route.path, err)
		}
		document, readErr := io.ReadAll(response.Body)
		response.Body.Close()
		if readErr != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d, error = %v", route.path, response.StatusCode, readErr)
		}
		text := string(document)
		for _, expected := range []string{"<!DOCTYPE html>", "<title>", `name="viewport"`, `lang="en"`, route.content} {
			if !strings.Contains(text, expected) {
				t.Errorf("%s initial HTML missing %q", route.path, expected)
			}
		}
	}
	user := testUser(t)
	code := createWithoutJavaScript(t, user, "https://example.test/e2e-ssr")
	client = user.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Get(baseURL(t) + "/" + code)
	if err != nil {
		t.Fatalf("resolve created short link: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusFound && response.StatusCode != http.StatusMovedPermanently && response.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("short-link status = %d", response.StatusCode)
	}
	location, err := response.Location()
	if err != nil || location.String() != "https://example.test/e2e-ssr" {
		t.Fatalf("short-link target = %v, error = %v", location, err)
	}
	response, err = (&http.Client{Timeout: 10 * time.Second}).Get(baseURL(t) + "/unknown-e2e-code")
	if err != nil {
		t.Fatalf("GET unknown code: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown short-code status = %d, want 404", response.StatusCode)
	}
}

func TestTier1ServerPagesPreferencesAndI18n(t *testing.T) {
	client := &http.Client{Timeout: 15 * time.Second}
	seedRoutes := []string{
		"/", "/server/about", "/server/help", "/server/privacy", "/server/terms",
		"/server/security", "/server/security/policy", "/server/security/thanks", "/server/dpo",
		"/server/auth/login", "/server/auth/register", "/server/preferences", "/server/contact",
		"/server/docs/graphql", "/server/docs/swagger",
	}
	for _, route := range []string{
		"/", "/server/about", "/server/help", "/server/privacy", "/server/terms",
		"/server/security", "/server/security/policy", "/server/security/thanks", "/server/dpo",
		"/server/auth/login", "/server/auth/register", "/server/preferences", "/server/contact",
		"/server/docs/graphql", "/server/docs/swagger",
	} {
		response, err := client.Get(baseURL(t) + route)
		if err != nil {
			t.Errorf("GET %s: %v", route, err)
			continue
		}
		body, readErr := io.ReadAll(response.Body)
		response.Body.Close()
		if readErr != nil || response.StatusCode != http.StatusOK {
			t.Errorf("GET %s status=%d error=%v", route, response.StatusCode, readErr)
			continue
		}
		document := string(body)
		for _, required := range []string{"<!DOCTYPE html>", "<title>", `name="viewport"`, `lang="en"`} {
			if !strings.Contains(document, required) {
				t.Errorf("%s missing SSR document metadata %q", route, required)
			}
		}
		for _, asset := range regexp.MustCompile(`(?:href|src)="([^"]+)"`).FindAllStringSubmatch(document, -1) {
			assetURL, err := url.Parse(asset[1])
			if err != nil || assetURL.IsAbs() || !strings.HasPrefix(assetURL.Path, "/") {
				continue
			}
			switch strings.ToLower(path.Ext(assetURL.Path)) {
			case ".css", ".js", ".png", ".jpg", ".jpeg", ".svg", ".ico", ".json", ".woff", ".woff2", ".ttf", ".webmanifest", ".txt":
			default:
				continue
			}
			assetResponse, err := client.Get(baseURL(t) + assetURL.String())
			if err != nil {
				t.Errorf("asset %s referenced by %s: %v", asset[1], route, err)
				continue
			}
			assetResponse.Body.Close()
			if assetResponse.StatusCode != http.StatusOK {
				t.Errorf("asset %s referenced by %s returned %d", asset[1], route, assetResponse.StatusCode)
			}
		}
	}
	crawlInternalPages(t, client, seedRoutes)
	english, err := client.Get(baseURL(t) + "/server/preferences?lang=en")
	if err != nil {
		t.Fatal(err)
	}
	englishBody, _ := io.ReadAll(english.Body)
	english.Body.Close()
	french, err := client.Get(baseURL(t) + "/server/preferences?lang=fr")
	if err != nil {
		t.Fatal(err)
	}
	frenchBody, _ := io.ReadAll(french.Body)
	french.Body.Close()
	if string(englishBody) == string(frenchBody) || !strings.Contains(string(frenchBody), "Préférences") {
		t.Error("French language selection did not change the server-rendered preferences page")
	}
	for _, theme := range []string{`value="dark"`, `value="light"`, `value="auto"`} {
		if !strings.Contains(string(englishBody), theme) {
			t.Errorf("preferences page does not expose %s theme", theme)
		}
	}
	federationResponse, err := client.Get(baseURL(t) + "/.well-known/caslink")
	if err != nil {
		t.Errorf("GET enabled federation discovery: %v", err)
	} else {
		federationResponse.Body.Close()
		if federationResponse.StatusCode != http.StatusOK {
			t.Errorf("enabled federation discovery status = %d, want %d", federationResponse.StatusCode, http.StatusOK)
		}
	}
	billingResponse, err := client.Get(baseURL(t) + "/api/v1/billing/plans")
	if err != nil {
		t.Errorf("GET billing plans: %v", err)
	} else {
		billingResponse.Body.Close()
		if billingResponse.StatusCode != http.StatusUnauthorized {
			t.Errorf("unauthenticated billing plans status = %d, want %d", billingResponse.StatusCode, http.StatusUnauthorized)
		}
	}
}

func crawlInternalPages(t *testing.T, client *http.Client, seeds []string) {
	t.Helper()
	origin, err := url.Parse(baseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	queue := append([]string(nil), seeds...)
	visited := make(map[string]bool)
	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]
		parsed, err := url.Parse(path)
		if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") {
			continue
		}
		parsed.Fragment = ""
		key := parsed.RequestURI()
		if visited[key] {
			continue
		}
		visited[key] = true
		if len(visited) > 2000 {
			t.Fatal("public-page crawl exceeded the 2,000-page safety limit")
		}
		response, err := client.Get(origin.String() + key)
		if err != nil {
			t.Errorf("crawl GET %s: %v", key, err)
			continue
		}
		body, readErr := io.ReadAll(response.Body)
		response.Body.Close()
		if readErr != nil {
			t.Errorf("crawl read %s: %v", key, readErr)
			continue
		}
		if response.StatusCode >= http.StatusInternalServerError || response.StatusCode == http.StatusNotFound {
			t.Errorf("internal page link %s returned %d", key, response.StatusCode)
			continue
		}
		if !strings.Contains(response.Header.Get("Content-Type"), "text/html") {
			continue
		}
		for _, link := range regexp.MustCompile(`<a\b[^>]*href="([^"]+)"`).FindAllStringSubmatch(string(body), -1) {
			target, err := url.Parse(html.UnescapeString(link[1]))
			if err != nil || target.IsAbs() || target.Host != "" || !strings.HasPrefix(target.Path, "/") {
				continue
			}
			if strings.ContainsAny(target.Path, "{}") {
				continue
			}
			queue = append(queue, target.RequestURI())
		}
	}
}

func remoteBrowser(t *testing.T, noJavaScript bool) (context.Context, context.CancelFunc) {
	t.Helper()
	cdp := strings.TrimRight(os.Getenv("E2E_CDP_URL"), "/")
	if cdp == "" {
		t.Fatal("E2E_CDP_URL is required")
	}
	response, err := (&http.Client{Timeout: 10 * time.Second}).Get(cdp + "/json/version")
	if err != nil {
		t.Fatalf("query Chromium CDP: %v", err)
	}
	var version struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	err = json.NewDecoder(response.Body).Decode(&version)
	response.Body.Close()
	if err != nil || version.WebSocketDebuggerURL == "" {
		t.Fatalf("Chromium websocket URL is missing: %v", err)
	}
	allocator, cancelAllocator := remote.NewAllocator(context.Background(), version.WebSocketDebuggerURL)
	browserCtx, cancelBrowser := chromedp.NewContext(allocator)
	if _, err := chromedp.Run(browserCtx, chromedp.Navigate("about:blank")); err != nil {
		cancelBrowser()
		cancelAllocator()
		t.Fatalf("initialize remote Chromium: %v", err)
	}
	ctx, cancelTarget := chromedp.NewContext(browserCtx, chromedp.WithNewBrowserContext())
	ctx, cancelTimeout := context.WithTimeout(ctx, 2*time.Minute)
	clientIPHeaders := network.Headers{"X-Forwarded-For": nextTestClientIP()}
	if _, err := chromedp.Call(ctx, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: clientIPHeaders}); err != nil {
		cancelTimeout()
		cancelTarget()
		cancelBrowser()
		cancelAllocator()
		t.Fatalf("set E2E client IP: %v", err)
	}
	if err := stubGravatarRequests(ctx); err != nil {
		cancelTimeout()
		cancelTarget()
		cancelBrowser()
		cancelAllocator()
		t.Fatalf("stub external avatar requests: %v", err)
	}
	if noJavaScript {
		if _, err := chromedp.Call(ctx, emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: true}); err != nil {
			cancelTimeout()
			cancelTarget()
			cancelBrowser()
			cancelAllocator()
			t.Fatalf("disable JavaScript: %v", err)
		}
	}
	return ctx, func() {
		if t.Failed() {
			artifactDir := os.Getenv("E2E_ARTIFACT_DIR")
			if artifactDir != "" {
				if err := os.MkdirAll(artifactDir, 0700); err == nil {
					name := regexp.MustCompile(`[^a-zA-Z0-9_.-]+`).ReplaceAllString(t.Name(), "_")
					if screenshot, err := chromedp.Run(ctx, chromedp.CaptureScreenshot()); err == nil {
						_ = os.WriteFile(artifactDir+"/"+name+".png", screenshot, 0600)
					}
					if page, err := chromedp.Run(ctx, chromedp.OuterHTML("html")); err == nil {
						_ = os.WriteFile(artifactDir+"/"+name+".html", []byte(page), 0600)
					}
				}
			}
		}
		cancelTimeout()
		cancelTarget()
		cancelBrowser()
		cancelAllocator()
	}
}

func waitForPasskeyRegistrationOutcome(expression string) chromedp.Action[chromedp.Void] {
	return func(ctx context.Context, target *chromedp.Target) (chromedp.Void, error) {
		_, err := chromedp.Poll[bool](expression, chromedp.WithPollingTimeout(30*time.Second))(ctx, target)
		return chromedp.Void{}, err
	}
}

func setBrowserSession(t *testing.T, ctx context.Context, user createdUser) {
	t.Helper()
	if user.session == nil {
		t.Fatal("test user has no session cookie")
	}
	httpOnly := true
	if _, err := chromedp.Call(ctx, network.SetCookie, network.SetCookieParams{Name: user.session.Name, Value: user.session.Value, URL: baseURL(t), HTTPOnly: &httpOnly}); err != nil {
		t.Fatalf("set browser session cookie: %v", err)
	}
	if user.csrf != nil {
		if _, err := chromedp.Call(ctx, network.SetCookie, network.SetCookieParams{Name: user.csrf.Name, Value: user.csrf.Value, URL: baseURL(t)}); err != nil {
			t.Fatalf("set browser CSRF cookie: %v", err)
		}
	}
}

func acceptBrowserConsent(t *testing.T, ctx context.Context, path string) {
	t.Helper()
	if _, err := chromedp.Call(ctx, network.DeleteCookies, network.DeleteCookiesParams{Name: "cookie_consent", URL: baseURL(t)}); err != nil {
		t.Fatalf("clear stale browser consent: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+path),
		chromedp.WaitVisible(`#cookie-consent`),
		chromedp.Click(`#cookie-consent .cookie-buttons form:nth-of-type(2) button[type="submit"]`),
		chromedp.WaitNotPresent(`#cookie-consent`),
	); err != nil {
		t.Fatalf("accept browser consent on %s: %v", path, err)
	}
}

func TestTier2NoJavaScriptShortLinkForm(t *testing.T) {
	user := testUser(t)
	ctx, cancel := remoteBrowser(t, true)
	defer cancel()
	setBrowserSession(t, ctx, user)
	acceptBrowserConsent(t, ctx, "/users/dashboard")
	var currentURL, document string
	if err := chromedp.Do(ctx, chromedp.Navigate(baseURL(t)+"/users/dashboard"), capture(chromedp.Location(), &currentURL), capture(chromedp.OuterHTML("html"), &document)); err != nil {
		t.Fatalf("load no-JS dashboard: %v", err)
	}
	if !strings.Contains(currentURL, "/users/dashboard") || !strings.Contains(document, `id="create-form"`) {
		t.Fatal("no-JS dashboard did not render the native URL form")
	}
	if err := chromedp.Do(ctx,
		chromedp.SendKeys(`#long_url`, "https://example.test/e2e-nojs"),
		chromedp.Click(`#create-form button[type="submit"]`),
		chromedp.WaitVisible(`.alert-success`),
		capture(chromedp.Location(), &currentURL),
		capture(chromedp.OuterHTML("html"), &document),
	); err != nil {
		t.Fatalf("submit no-JS URL form: %v", err)
	}
	if !strings.Contains(currentURL, "/users/dashboard?created=") || !strings.Contains(document, "e2e-nojs") {
		t.Fatalf("no-JS short-link flow did not finish: %s", currentURL)
	}
}

func TestTier2AdminLoginRejectsBadCredentialsAndLogsOut(t *testing.T) {
	ctx, cancel := remoteBrowser(t, true)
	defer cancel()
	loginURL := baseURL(t) + "/server/auth/login"
	adminURL := baseURL(t) + "/server/" + adminPath()
	acceptBrowserConsent(t, ctx, "/server/auth/login")
	var currentURL, page string
	if err := chromedp.Do(ctx, chromedp.Navigate(loginURL), chromedp.WaitVisible(`#identifier`)); err != nil {
		t.Fatalf("load admin login page: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.SendKeys(`#identifier`, "unknown-e2e-admin"),
		chromedp.SendKeys(`#password`, "Wrong-E2E-Password-2026!"),
		chromedp.Submit(`form[action="/server/auth/login"]`),
		chromedp.WaitVisible(`.alert-error:not([hidden])`),
		capture(chromedp.OuterHTML("html"), &page),
	); err != nil {
		t.Fatalf("invalid admin login flow: %v", err)
	}
	if !strings.Contains(page, "Invalid credentials") || strings.Contains(page, "unknown-e2e-admin does not exist") {
		t.Fatal("invalid admin login did not render a generic credential error")
	}
	if err := chromedp.Do(ctx,
		chromedp.Clear(`#identifier`),
		chromedp.SendKeys(`#identifier`, testAdminUsername(t)),
		chromedp.SendKeys(`#password`, testAdminPassword),
		chromedp.Submit(`form[action="/server/auth/login"]`),
		chromedp.WaitVisible(`#quick-actions-title`),
		capture(chromedp.Location(), &currentURL),
		capture(chromedp.OuterHTML("html"), &page),
	); err != nil {
		t.Fatalf("valid admin login flow: %v", err)
	}
	if !strings.HasPrefix(currentURL, adminURL) || !strings.Contains(page, `id="quick-actions-title"`) {
		t.Fatalf("valid admin login did not reach the dashboard: %s", currentURL)
	}
	adminRoutes := []string{
		"settings", "branding", "ssl", "scheduler", "email", "logs", "logs/audit", "backup", "maintenance", "updates", "info", "metrics",
		"security/auth", "security/auth/oidc", "security/tokens", "security/ratelimit", "security/firewall", "security/allowlist", "security/reports",
		"network/tor", "network/geoip", "network/blocklists", "domains", "users", "users/invites",
		"moderation/users", "moderation/orgs/new", "nodes", "nodes/add",
	}
	for _, route := range adminRoutes {
		response, err := chromedp.Run(ctx, chromedp.NavigateResponse(adminURL+"/"+route))
		if err != nil {
			t.Errorf("admin page %s failed to render: %v", route, err)
			continue
		}
		if response.Status != http.StatusOK {
			t.Errorf("admin page %s returned HTTP %d", route, response.Status)
			continue
		}
		if err := chromedp.Do(ctx, capture(chromedp.OuterHTML("html"), &page)); err != nil {
			t.Errorf("admin page %s failed to capture: %v", route, err)
			continue
		}
		if !strings.Contains(page, "<title>") || !strings.Contains(page, "<main") && !strings.Contains(page, "<body") {
			t.Errorf("admin page %s did not render a server-side document", route)
		}
	}
	if err := chromedp.Do(ctx,
		chromedp.Click(`.admin-profile-menu > summary`),
		chromedp.WaitVisible(`.admin-profile-menu form[action="/server/auth/logout"] button[type="submit"]`),
		chromedp.Click(`form[action="/server/auth/logout"] button[type="submit"]`),
		chromedp.Sleep(500*time.Millisecond),
	); err != nil {
		t.Fatalf("submit admin logout form: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(adminURL),
		capture(chromedp.Location(), &currentURL),
		capture(chromedp.OuterHTML("html"), &page),
	); err != nil {
		t.Fatalf("admin logout flow: %v", err)
	}
	if strings.HasPrefix(currentURL, adminURL) {
		t.Fatalf("admin dashboard remained reachable after logout: %s", currentURL)
	}
	if !strings.HasPrefix(currentURL, loginURL) || !strings.Contains(page, `id="identifier"`) {
		t.Fatalf("admin logout did not redirect to the shared login page: url=%s", currentURL)
	}
}

func TestTier1FederationBrowseRendersServerContent(t *testing.T) {
	client := &http.Client{Timeout: 15 * time.Second}
	response, err := client.Get(baseURL(t) + "/server/federation")
	if err != nil {
		t.Fatalf("load public federation page: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil {
		t.Fatalf("read public federation page: %v", readErr)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "Imported link announcements") || !strings.Contains(string(body), "No imported announcements.") {
		t.Fatalf("public federation page status=%d omitted its server-rendered empty state: %s", response.StatusCode, body)
	}
}

func TestTier2FederationDisableWithoutJavaScript(t *testing.T) {
	ctx, cancel := remoteBrowser(t, true)
	defer cancel()
	adminURL := baseURL(t) + "/server/" + adminPath()
	acceptBrowserConsent(t, ctx, "/server/auth/login")
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/server/auth/login"),
		chromedp.WaitVisible(`#identifier`),
		chromedp.SendKeys(`#identifier`, testAdminUsername(t)),
		chromedp.SendKeys(`#password`, testAdminPassword),
		chromedp.Submit(`form[action="/server/auth/login"]`),
		chromedp.WaitVisible(`#quick-actions-title`),
	); err != nil {
		t.Fatalf("log in to disable federation without JavaScript: %v", err)
	}
	pageURL := adminURL + "/federation"
	settingsAction := "/server/" + adminPath() + "/federation/enabled"
	if err := chromedp.Do(ctx, chromedp.Navigate(pageURL), chromedp.WaitVisible(`#federation-enabled`)); err != nil {
		t.Fatalf("load federation settings without JavaScript: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.SetValue(`#federation-enabled`, "false"),
		chromedp.Submit(`form[action="`+settingsAction+`"]`),
		chromedp.WaitVisible(`#federation-enabled`),
	); err != nil {
		t.Fatalf("disable federation without JavaScript: %v", err)
	}
	response, err := chromedp.Run(ctx, chromedp.NavigateResponse(baseURL(t)+"/.well-known/caslink"))
	if err != nil {
		t.Fatalf("check disabled federation discovery: %v", err)
	}
	if response.Status != http.StatusNotFound {
		t.Fatalf("disabled federation discovery status = %d, want 404", response.Status)
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(pageURL),
		chromedp.WaitVisible(`#federation-enabled`),
		chromedp.SetValue(`#federation-enabled`, "true"),
		chromedp.Submit(`form[action="`+settingsAction+`"]`),
		chromedp.WaitVisible(`#federation-enabled`),
	); err != nil {
		t.Fatalf("restore federation setting without JavaScript: %v", err)
	}
}

func TestTier3FederationEnableFlowWithJavaScript(t *testing.T) {
	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	adminURL := baseURL(t) + "/server/" + adminPath()
	settingsAction := "/server/" + adminPath() + "/federation/enabled"
	acceptBrowserConsent(t, ctx, "/server/auth/login")
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/server/auth/login"),
		chromedp.WaitVisible(`#identifier`),
		chromedp.SendKeys(`#identifier`, testAdminUsername(t)),
		chromedp.SendKeys(`#password`, testAdminPassword),
		chromedp.Submit(`form[action="/server/auth/login"]`),
		chromedp.WaitVisible(`#quick-actions-title`),
		chromedp.Navigate(adminURL+"/federation"),
		chromedp.WaitVisible(`#federation-enabled`),
		chromedp.SetValue(`#federation-enabled`, "false"),
		chromedp.Submit(`form[action="`+settingsAction+`"]`),
		chromedp.WaitVisible(`#federation-enabled`),
	); err != nil {
		t.Fatalf("disable federation in the JavaScript-enabled browser: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.SetValue(`#federation-enabled`, "true"),
		chromedp.Submit(`form[action="`+settingsAction+`"]`),
		chromedp.WaitVisible(`#federation-enabled`),
	); err != nil {
		t.Fatalf("enable federation in the JavaScript-enabled browser: %v", err)
	}
	var discovery string
	response, err := chromedp.Run(ctx, chromedp.NavigateResponse(baseURL(t)+"/.well-known/caslink"))
	if err != nil || response.Status != http.StatusOK {
		t.Fatalf("enabled federation discovery status=%v error=%v", response, err)
	}
	if err := chromedp.Do(ctx, capture(chromedp.Text("body"), &discovery)); err != nil {
		t.Fatalf("read enabled federation discovery: %v", err)
	}
	if !strings.Contains(discovery, "key_id") || !strings.Contains(discovery, "public_key") || !strings.Contains(discovery, "feed_url") {
		t.Fatalf("enabled federation discovery omitted its identity fields: %s", discovery)
	}
}

func TestTier1SecurityDisclosureFormRendersServerFields(t *testing.T) {
	securityID := e2eSecurityID(t)
	response, err := (&http.Client{Timeout: 15 * time.Second}).Get(baseURL(t) + "/server/contact?security_id=" + url.QueryEscape(securityID))
	if err != nil {
		t.Fatalf("load security disclosure form: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("security disclosure form status=%d error=%v", response.StatusCode, readErr)
	}
	for _, field := range []string{`name="security_id"`, `name="component"`, `name="severity"`, `name="summary"`, `name="steps"`, `name="impact"`, `name="coordinated_disclosure"`} {
		if !strings.Contains(string(body), field) {
			t.Errorf("server-rendered security disclosure form omitted %s", field)
		}
	}
}

func TestTier2SecurityDisclosureIntakeAndAdminReviewWithoutJavaScript(t *testing.T) {
	runSecurityDisclosureBrowserFlow(t, true)
}

func TestTier3SecurityDisclosureIntakeAndAdminReviewWithJavaScript(t *testing.T) {
	runSecurityDisclosureBrowserFlow(t, false)
}

func e2eSecurityID(t *testing.T) string {
	t.Helper()
	response, err := (&http.Client{Timeout: 15 * time.Second}).Get(baseURL(t) + "/.well-known/security.txt")
	if err != nil {
		t.Fatalf("load security.txt: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("security.txt status=%d error=%v", response.StatusCode, readErr)
	}
	match := regexp.MustCompile(`security_id=([a-f0-9]{16})`).FindSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("security.txt did not publish a current security report contact: %s", body)
	}
	return string(match[1])
}

func runSecurityDisclosureBrowserFlow(t *testing.T, noJavaScript bool) {
	t.Helper()
	securityID := e2eSecurityID(t)
	contactPath := "/server/contact?security_id=" + url.QueryEscape(securityID)
	ctx, cancel := remoteBrowser(t, noJavaScript)
	defer cancel()
	acceptBrowserConsent(t, ctx, contactPath)
	var captchaLabel string
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+contactPath),
		chromedp.WaitVisible(`#component`),
		chromedp.SendKeys(`#name`, "E2E Security Researcher"),
		chromedp.SendKeys(`#email`, "researcher@example.test"),
		chromedp.SendKeys(`#component`, "authentication"),
		chromedp.SendKeys(`#endpoint`, "/server/auth/login"),
		chromedp.SetValue(`#severity`, "high"),
		chromedp.SendKeys(`#summary`, "E2E coordinated disclosure report"),
		chromedp.SendKeys(`#steps`, "Submit the documented request with an invalid authorization context."),
		chromedp.SendKeys(`#impact`, "An unauthorized request could expose protected metadata."),
		chromedp.SetValue(`#credit_preference`, "no"),
		chromedp.Click(`input[name="coordinated_disclosure"]`),
		capture(chromedp.Text(`label[for="captcha_answer"]`), &captchaLabel),
	); err != nil {
		t.Fatalf("fill security disclosure form: %v", err)
	}
	math := regexp.MustCompile(`([0-9]+)\s*([+-])\s*([0-9]+)`).FindStringSubmatch(captchaLabel)
	if len(math) != 4 {
		t.Fatalf("security disclosure captcha has an unknown question: %q", captchaLabel)
	}
	left, leftErr := strconv.Atoi(math[1])
	right, rightErr := strconv.Atoi(math[3])
	if leftErr != nil || rightErr != nil {
		t.Fatalf("parse security disclosure captcha %q", captchaLabel)
	}
	answer := left + right
	if math[2] == "-" {
		answer = left - right
	}
	var reviewText string
	if err := chromedp.Do(ctx,
		chromedp.Sleep(3100*time.Millisecond),
		chromedp.SendKeys(`#captcha_answer`, strconv.Itoa(answer)),
		chromedp.Submit(`form[action="/server/contact"]`),
		chromedp.Sleep(500*time.Millisecond),
		capture(chromedp.Text("body"), &reviewText),
	); err != nil {
		t.Fatalf("submit security disclosure for review without JavaScript=%t: %v", noJavaScript, err)
	}
	if !strings.Contains(reviewText, "Review your report") || !strings.Contains(reviewText, "E2E coordinated disclosure report") {
		t.Fatalf("security disclosure did not render its confirmation step: %s", reviewText)
	}
	var responseText string
	if err := chromedp.Do(ctx,
		chromedp.Sleep(2100*time.Millisecond),
		chromedp.Focus(`form[action="/server/contact"] input[name="confirmed"]`),
		chromedp.KeyEvent(" "),
		chromedp.Click(`button[name="step"][value="confirm"]`),
		chromedp.Sleep(500*time.Millisecond),
		capture(chromedp.Text("body"), &responseText),
	); err != nil {
		t.Fatalf("confirm security disclosure without JavaScript=%t: %v", noJavaScript, err)
	}
	tracking := regexp.MustCompile(`sec_[a-f0-9]{16}`).FindString(responseText)
	if tracking == "" || !strings.Contains(responseText, "Your security report has been received.") {
		t.Fatalf("security disclosure did not return its tracking receipt: %s", responseText)
	}
	adminURL := baseURL(t) + "/server/" + adminPath()
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/server/auth/login"),
		chromedp.WaitVisible(`#identifier`),
		chromedp.SendKeys(`#identifier`, testAdminUsername(t)),
		chromedp.SendKeys(`#password`, testAdminPassword),
		chromedp.Submit(`form[action="/server/auth/login"]`),
		chromedp.WaitVisible(`#quick-actions-title`),
		chromedp.Navigate(adminURL+"/security/reports"),
		chromedp.WaitVisible(`a[href="/server/`+adminPath()+`/security/reports/`+tracking+`"]`),
		chromedp.Navigate(adminURL+"/security/reports/"+tracking),
		chromedp.WaitVisible(`form[action="/server/`+adminPath()+`/security/reports/`+tracking+`"]`),
	); err != nil {
		t.Fatalf("review submitted security report in the admin panel: %v", err)
	}
	var detail string
	if err := chromedp.Do(ctx, capture(chromedp.Text("body"), &detail)); err != nil {
		t.Fatalf("read admin security report: %v", err)
	}
	if !strings.Contains(detail, tracking) || !strings.Contains(detail, "E2E coordinated disclosure report") || !strings.Contains(detail, "An unauthorized request could expose protected metadata.") {
		t.Fatalf("admin review omitted the submitted report content: %s", detail)
	}
	if err := chromedp.Do(ctx,
		chromedp.SetValue(`#status`, "triaged"),
		chromedp.SendKeys(`#researcher_comment`, "The report is under review."),
		chromedp.Submit(`form[action="/server/`+adminPath()+`/security/reports/`+tracking+`"]`),
		chromedp.WaitVisible(`#status`),
	); err != nil {
		t.Fatalf("advance security report to triaged: %v", err)
	}
	status, err := chromedp.Run(ctx, chromedp.Poll[string](`document.querySelector('#status')?.value`, chromedp.WithPollingTimeout(10*time.Second)))
	if err != nil || status != "triaged" {
		t.Fatalf("admin report review status=%q, error=%v", status, err)
	}
}

func TestTier2AdminModerationDisableWithoutJavaScript(t *testing.T) {
	user := registerTestUser(t)
	var userID int64
	if err := fixtureStore.UsersDB.QueryRowContext(t.Context(), `SELECT id FROM users WHERE username=?`, user.username).Scan(&userID); err != nil {
		t.Fatalf("load moderated E2E user ID: %v", err)
	}
	ctx, cancel := remoteBrowser(t, true)
	defer cancel()
	acceptBrowserConsent(t, ctx, "/server/auth/login")
	loginURL := baseURL(t) + "/server/auth/login"
	adminURL := baseURL(t) + "/server/" + adminPath()
	if err := chromedp.Do(ctx,
		chromedp.Navigate(loginURL),
		chromedp.WaitVisible(`#identifier`),
		chromedp.SendKeys(`#identifier`, testAdminUsername(t)),
		chromedp.SendKeys(`#password`, testAdminPassword),
		chromedp.Submit(`form[action="/server/auth/login"]`),
		chromedp.WaitVisible(`#quick-actions-title`),
	); err != nil {
		t.Fatalf("log in as a Server Admin without JavaScript: %v", err)
	}
	detailURL := adminURL + "/moderation/users/" + strconv.FormatInt(userID, 10)
	detailPath := "/server/" + adminPath() + "/moderation/users/" + strconv.FormatInt(userID, 10)
	var document, currentURL string
	if err := chromedp.Do(ctx,
		chromedp.Navigate(detailURL),
		capture(chromedp.Location(), &currentURL),
		capture(chromedp.OuterHTML("html"), &document),
	); err != nil {
		t.Fatalf("load moderated user detail without JavaScript: %v", err)
	}
	disableAction := detailPath + "/disable"
	if currentURL != detailURL || !strings.Contains(document, `method="post" action="`+disableAction+`"`) {
		t.Fatalf("moderation detail omitted its POST disable action; URL=%q", currentURL)
	}
	if token := hiddenInputValue(t, document, "csrf_token"); token == "" {
		t.Fatal("moderation disable form has an empty CSRF token")
	}
	if err := chromedp.Do(ctx,
		chromedp.Submit(`form[action="`+disableAction+`"]`),
		chromedp.WaitVisible(`form[action="`+detailPath+`/enable"] button[type="submit"]`),
		capture(chromedp.Location(), &currentURL),
		capture(chromedp.OuterHTML("html"), &document),
	); err != nil {
		t.Fatalf("submit moderation disable form without JavaScript: %v", err)
	}
	if currentURL != detailURL || !strings.Contains(document, `action="`+detailPath+`/enable"`) {
		t.Fatalf("moderation disable did not redirect to the updated detail page: %s", currentURL)
	}
	var suspended bool
	if err := fixtureStore.UsersDB.QueryRowContext(t.Context(), `SELECT suspended FROM users WHERE id=?`, userID).Scan(&suspended); err != nil || !suspended {
		t.Fatalf("moderated user suspended=%t, error=%v; want true", suspended, err)
	}
	var sessions int
	if err := fixtureStore.UsersDB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM user_sessions WHERE user_id=?`, userID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("moderated user has %d active sessions, error=%v; want zero", sessions, err)
	}
}

func TestTier2AdminReservedUsernameSettingsWithoutJavaScript(t *testing.T) {
	ctx, cancel := remoteBrowser(t, true)
	defer cancel()
	loginPath := "/server/auth/login"
	usersPath := "/server/" + adminPath() + "/users"
	reservedName := fmt.Sprintf("e2e-reserved-%d", time.Now().UnixNano())
	acceptBrowserConsent(t, ctx, loginPath)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+loginPath),
		chromedp.WaitVisible(`#identifier`),
		chromedp.SendKeys(`#identifier`, testAdminUsername(t)),
		chromedp.SendKeys(`#password`, testAdminPassword),
		chromedp.Submit(`form[action="/server/auth/login"]`),
		chromedp.WaitVisible(`#quick-actions-title`),
	); err != nil {
		t.Fatalf("log in as a Server Admin without JavaScript: %v", err)
	}
	var usersPage, currentURL string
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+usersPath),
		chromedp.WaitVisible(`#reserved-usernames`),
		capture(chromedp.OuterHTML("html"), &usersPage),
	); err != nil {
		t.Fatalf("load the admin Users page without JavaScript: %v", err)
	}
	if !strings.Contains(usersPage, `action="`+usersPath+`"`) || !strings.Contains(usersPage, `name="reserved_names"`) {
		t.Fatal("admin Users page omitted the native reserved usernames form")
	}
	if err := chromedp.Do(ctx,
		chromedp.SetValue(`#reserved-usernames`, reservedName),
		chromedp.Click(`section[aria-labelledby="reserved-usernames-title"] button[type="submit"]`),
		chromedp.WaitVisible(`section[aria-labelledby="reserved-usernames-title"] .alert-success`),
		capture(chromedp.Location(), &currentURL),
		capture(chromedp.OuterHTML("html"), &usersPage),
	); err != nil {
		t.Fatalf("save reserved usernames through the native admin form: %v", err)
	}
	if !strings.Contains(currentURL, usersPath+"?reserved_names_saved=1") {
		t.Fatalf("reserved-name save did not redirect to its server-rendered success state: %s", currentURL)
	}
	if !strings.Contains(usersPage, `role="status"`) || !strings.Contains(usersPage, reservedName) || !strings.Contains(usersPage, "server.yml") {
		t.Fatalf("admin Users page did not show saved status, value, and source: %s", usersPage)
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/server/auth/register"),
		chromedp.WaitVisible(`#username`),
		chromedp.SendKeys(`#username`, reservedName),
		chromedp.SendKeys(`#email`, reservedName+"@example.test"),
		chromedp.SendKeys(`#password`, testPassword),
		chromedp.SendKeys(`#confirm_password`, testPassword),
		chromedp.Submit(`form[action="/server/auth/register"]`),
		chromedp.WaitVisible(`.alert.alert-error`),
		capture(chromedp.Location(), &currentURL),
		capture(chromedp.OuterHTML("html"), &usersPage),
	); err != nil {
		t.Fatalf("attempt registration with the newly reserved username without JavaScript: %v", err)
	}
	if !strings.HasSuffix(currentURL, "/server/auth/register") || !strings.Contains(usersPage, "Unable to complete registration") {
		t.Fatalf("registration did not render a server-side rejection for reserved username %q: URL=%s", reservedName, currentURL)
	}
}

func TestTier2AdminLogFormatSampleWithoutJavaScript(t *testing.T) {
	ctx, cancel := remoteBrowser(t, true)
	defer cancel()
	loginURL := baseURL(t) + "/server/auth/login"
	adminURL := baseURL(t) + "/server/" + adminPath()
	acceptBrowserConsent(t, ctx, "/server/auth/login")
	var page, sample string
	if err := chromedp.Do(ctx,
		chromedp.Navigate(loginURL),
		chromedp.WaitVisible(`#identifier`),
		chromedp.SendKeys(`#identifier`, testAdminUsername(t)),
		chromedp.SendKeys(`#password`, testAdminPassword),
		chromedp.Submit(`form[action="/server/auth/login"]`),
		chromedp.WaitVisible(`#quick-actions-title`),
	); err != nil {
		t.Fatalf("log in as the test administrator: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(adminURL+"/logs"),
		chromedp.WaitVisible(`#log-test-kind`),
		chromedp.SetValue(`#log-test-kind`, "error"),
		chromedp.SetValue(`#log-test-type`, "json"),
		chromedp.Click(`form[action$="/logs/test-format"] button[type="submit"]`),
		chromedp.WaitVisible(`#log-sample-line-label`),
		capture(chromedp.Text(`.section-card pre code`), &sample),
		capture(chromedp.OuterHTML("html"), &page),
	); err != nil {
		t.Fatalf("render a log format sample without JavaScript: %v", err)
	}
	if !strings.Contains(sample, `"level":"ERROR"`) || !strings.Contains(sample, `"error":"timeout"`) {
		t.Fatalf("error JSON sample does not match the documented schema: %s", sample)
	}
	if !strings.Contains(page, `action="/server/`+adminPath()+`/logs/test-format"`) {
		t.Fatal("log format sample page lost its server-rendered form action")
	}
}

func TestTier2OrganizationCreationWithoutJavaScript(t *testing.T) {
	user := testUser(t)
	ctx, cancel := remoteBrowser(t, true)
	defer cancel()
	setBrowserSession(t, ctx, user)
	acceptBrowserConsent(t, ctx, "/orgs/new")
	var currentURL string
	slug := fmt.Sprintf("e2e-%d", time.Now().UnixNano())
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/orgs/new"),
		chromedp.WaitVisible(`input[name="name"]`),
		chromedp.SetValue(`input[name="name"]`, "E2E Browser Organization"),
		chromedp.SetValue(`input[name="slug"]`, slug),
		chromedp.Click(`#org-form button[type="submit"]`),
		chromedp.Sleep(time.Second),
		capture(chromedp.Location(), &currentURL),
	); err != nil {
		t.Fatalf("no-JS organization creation: %v", err)
	}
	if !strings.Contains(currentURL, "/orgs/"+slug) {
		t.Fatalf("no-JS organization form did not redirect to the new organization: %s", currentURL)
	}
}

func TestTier3OrganizationCreationWithJavaScript(t *testing.T) {
	user := testUser(t)
	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	setBrowserSession(t, ctx, user)
	acceptBrowserConsent(t, ctx, "/orgs/new")
	slug := fmt.Sprintf("e2e-js-%d", time.Now().UnixNano())
	var currentURL string
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/orgs/new"),
		chromedp.WaitVisible(`#name`),
		chromedp.SetValue(`#name`, "E2E JavaScript Organization"),
		chromedp.SetValue(`#slug`, slug),
		chromedp.Click(`#org-form button[type="submit"]`),
		chromedp.Sleep(time.Second),
		capture(chromedp.Location(), &currentURL),
	); err != nil {
		t.Fatalf("browser organization creation: %v", err)
	}
	if !strings.Contains(currentURL, "/orgs/"+slug) {
		t.Fatalf("browser organization form did not redirect to the created org: %s", currentURL)
	}
}

func createE2EBillingPlan(t *testing.T) string {
	t.Helper()
	planID := fmt.Sprintf("e2e-plan-%d", time.Now().UnixNano())
	planBody, err := json.Marshal(map[string]any{
		"id": planID, "name": "E2E Monthly", "description": "Browser billing flow",
		"currency": "USD", "monthly_minor": 1200, "yearly_minor": 12000,
		"grace_days": 7, "visibility": "public", "active": true,
	})
	if err != nil {
		t.Fatalf("encode E2E billing plan: %v", err)
	}
	request, err := http.NewRequest(http.MethodPost, baseURL(t)+"/api/v1/server/"+adminPath()+"/billing/plans", bytes.NewReader(planBody))
	if err != nil {
		t.Fatalf("build E2E billing plan request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+fixtureAdminToken)
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("create E2E billing plan: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("create E2E billing plan status=%d error=%v body=%s", response.StatusCode, readErr, body)
	}
	return planID
}

func TestTier1BillingPlansRenderFromServer(t *testing.T) {
	user := testUser(t)
	planID := createE2EBillingPlan(t)
	response, err := user.client.Get(baseURL(t) + "/users/billing")
	if err != nil {
		t.Fatalf("load server-rendered billing page: %v", err)
	}
	document, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK || !strings.Contains(string(document), planID) || !strings.Contains(string(document), `action="/users/billing/subscriptions"`) {
		t.Fatalf("billing page SSR status=%d error=%v missing plan or native subscription form: %s", response.StatusCode, readErr, document)
	}
}

func runE2EBillingSubscriptionBrowserFlow(t *testing.T, noJavaScript bool) {
	t.Helper()
	user := testUser(t)
	planID := createE2EBillingPlan(t)
	ctx, cancel := remoteBrowser(t, noJavaScript)
	defer cancel()
	setBrowserSession(t, ctx, user)
	acceptBrowserConsent(t, ctx, "/users/billing")
	var currentURL, page string
	subscriptionForm := `form[action="/users/billing/subscriptions"]:has(input[name="plan_id"][value="` + planID + `"])`
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/users/billing"),
		chromedp.WaitVisible(`form[action="/users/billing/account"]`),
		chromedp.SetValue(`#billing-legal-name`, "E2E Customer"),
		chromedp.SetValue(`#billing-email`, user.username+"@example.test"),
		chromedp.SetValue(`#billing-currency`, "USD"),
		chromedp.Submit(`form[action="/users/billing/account"]`),
		chromedp.WaitVisible(subscriptionForm+` select[name="cycle"]`),
	); err != nil {
		t.Fatalf("create a billing profile without external payment setup: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.SetValue(subscriptionForm+` select[name="cycle"]`, "monthly"),
		chromedp.Submit(subscriptionForm),
		chromedp.WaitVisible(`#billing-subscriptions-title`),
		capture(chromedp.Location(), &currentURL),
		capture(chromedp.OuterHTML("html"), &page),
	); err != nil {
		t.Fatalf("subscribe to an operator plan from the billing page: %v", err)
	}
	parsedURL, err := url.Parse(currentURL)
	if err != nil || parsedURL.Query().Get("subscription_created") != "1" || !strings.Contains(page, planID) || !strings.Contains(page, "PENDING_ACTIVATION") {
		t.Fatalf("billing subscription flow URL=%q missing pending subscription or plan %q", currentURL, planID)
	}
	var userID int64
	if err := fixtureStore.UsersDB.QueryRowContext(t.Context(), `SELECT id FROM users WHERE username=?`, user.username).Scan(&userID); err != nil {
		t.Fatalf("load E2E billing owner ID: %v", err)
	}
	var accountID, subscriptionID, subscriptionState string
	if err := fixtureStore.UsersDB.QueryRowContext(t.Context(), `SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?`, userID).Scan(&accountID); err != nil {
		t.Fatalf("billing account was not persisted: %v", err)
	}
	if err := fixtureStore.UsersDB.QueryRowContext(t.Context(), `SELECT id,state FROM billing_subscriptions WHERE account_id=? AND plan_id=?`, accountID, planID).Scan(&subscriptionID, &subscriptionState); err != nil || subscriptionState != "PENDING_ACTIVATION" {
		t.Fatalf("billing subscription state=%q error=%v, want PENDING_ACTIVATION", subscriptionState, err)
	}
	var invoices int
	if err := fixtureStore.UsersDB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM billing_invoices WHERE account_id=? AND subscription_id=?`, accountID, subscriptionID).Scan(&invoices); err != nil || invoices != 1 {
		t.Fatalf("billing subscription invoice count=%d error=%v, want one", invoices, err)
	}
}

func TestTier2UserBillingSubscriptionWithoutJavaScript(t *testing.T) {
	runE2EBillingSubscriptionBrowserFlow(t, true)
}

func TestTier3UserBillingSubscriptionWithJavaScript(t *testing.T) {
	runE2EBillingSubscriptionBrowserFlow(t, false)
}

func TestTier2CustomDomainCreationAndDNSProofFailureWithoutJavaScript(t *testing.T) {
	user := testUser(t)
	ctx, cancel := remoteBrowser(t, true)
	defer cancel()
	setBrowserSession(t, ctx, user)
	acceptBrowserConsent(t, ctx, "/users/domains/add")
	domain := fmt.Sprintf("e2e-nojs-%d.example.com", time.Now().UnixNano())
	detailURL := baseURL(t) + "/users/domains/" + domain
	var currentURL, page string
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/users/domains/add"),
		chromedp.WaitVisible(`form[action="/users/domains/add"]`),
		chromedp.SetValue(`#domain`, domain),
		chromedp.Submit(`form[action="/users/domains/add"]`),
		chromedp.WaitVisible(`form[action$="/verify"] button[type="submit"]`),
		capture(chromedp.Location(), &currentURL),
	); err != nil {
		t.Fatalf("no-JavaScript custom-domain add form: %v", err)
	}
	if currentURL != detailURL {
		t.Fatalf("no-JavaScript custom-domain add redirected to %q, want %q", currentURL, detailURL)
	}
	if err := chromedp.Do(ctx,
		chromedp.Submit(`form[action$="/verify"]`),
		chromedp.WaitVisible(`.alert.alert-error`),
		capture(chromedp.OuterHTML("html"), &page),
	); err != nil {
		t.Fatalf("no-JavaScript custom-domain ownership verification: %v", err)
	}
	if !strings.Contains(page, "The domain operation could not be completed.") {
		t.Fatalf("unconfigured DNS proof did not render the no-JavaScript failure page: %s", page)
	}
}

func TestTier2CustomDomainUseControlsWithoutJavaScript(t *testing.T) {
	user := testUser(t)
	ctx, cancel := remoteBrowser(t, true)
	defer cancel()
	setBrowserSession(t, ctx, user)
	acceptBrowserConsent(t, ctx, "/users/domains/add")
	domain := fmt.Sprintf("e2e-use-%d.example.com", time.Now().UnixNano())
	var currentURL, webValue, subdomainsValue string
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/users/domains/add"),
		chromedp.WaitVisible(`form[action="/users/domains/add"]`),
		chromedp.SetValue(`#domain`, domain),
		chromedp.Submit(`form[action="/users/domains/add"]`),
		chromedp.WaitVisible(`#domain-web-enabled`),
		chromedp.SetValue(`#domain-web-enabled`, "false"),
		chromedp.Submit(`form[action$="/web"]`),
		chromedp.WaitVisible(`#domain-web-enabled`),
		capture(chromedp.Location(), &currentURL),
		capture(chromedp.Evaluate[string](`document.querySelector("#domain-web-enabled").value`), &webValue),
	); err != nil {
		t.Fatalf("no-JavaScript custom-domain web-use form: %v", err)
	}
	if !strings.Contains(currentURL, "/users/domains/"+domain+"?updated=1") || webValue != "false" {
		t.Fatalf("web-use form redirected to %q with selected value %q", currentURL, webValue)
	}
	if err := chromedp.Do(ctx,
		chromedp.SetValue(`#domain-cover-subdomains`, "false"),
		chromedp.Submit(`form[action$="/subdomains"]`),
		chromedp.WaitVisible(`#domain-cover-subdomains`),
		capture(chromedp.Location(), &currentURL),
		capture(chromedp.Evaluate[string](`document.querySelector("#domain-cover-subdomains").value`), &subdomainsValue),
	); err != nil {
		t.Fatalf("no-JavaScript custom-domain subdomain-coverage form: %v", err)
	}
	if !strings.Contains(currentURL, "/users/domains/"+domain+"?updated=1") || subdomainsValue != "false" {
		t.Fatalf("subdomain-coverage form redirected to %q with selected value %q", currentURL, subdomainsValue)
	}
}

func TestTier3CustomDomainCreationAndDNSProofFailure(t *testing.T) {
	user := testUser(t)
	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	setBrowserSession(t, ctx, user)
	acceptBrowserConsent(t, ctx, "/users/domains/add")
	domain := fmt.Sprintf("e2e-browser-%d.com", time.Now().UnixNano())
	var currentURL, page string
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/users/domains/add"),
		chromedp.SetValue(`#domain`, domain),
		chromedp.Click(`form[action$="/domains/add"] button[type="submit"]`),
		chromedp.WaitVisible(`form[action$="/verify"] button[type="submit"]`),
		capture(chromedp.Location(), &currentURL),
	); err != nil {
		t.Fatalf("browser custom-domain add request: %v", err)
	}
	if !strings.Contains(currentURL, "/users/domains/"+domain) {
		t.Fatalf("browser custom-domain form did not reach its detail page: %s", currentURL)
	}
	if err := chromedp.Do(ctx,
		chromedp.Click(`form[action$="/verify"] button[type="submit"]`),
		chromedp.WaitVisible(`.alert.alert-error`),
		capture(chromedp.OuterHTML("html"), &page),
	); err != nil {
		t.Fatalf("browser custom-domain verification: %v", err)
	}
	if !strings.Contains(page, "The domain operation could not be completed.") {
		t.Fatalf("unconfigured DNS ownership proof did not render its failure: %s", page)
	}
}

func TestTier3ThemeChangesRenderedStyles(t *testing.T) {
	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	var dark, light, automaticDark, automaticLight string
	consent := fmt.Sprintf(`{"essential":true,"preferences":true,"analytics":false,"timestamp":%d}`, time.Now().Unix())
	if _, err := chromedp.Call(ctx, network.SetCookie, network.SetCookieParams{Name: "cookie_consent", Value: url.PathEscape(consent), URL: baseURL(t)}); err != nil {
		t.Fatalf("accept preferences cookie category for theme coverage: %v", err)
	}
	for _, theme := range []struct {
		name string
		out  *string
	}{{"dark", &dark}, {"light", &light}} {
		if _, err := chromedp.Call(ctx, network.SetCookie, network.SetCookieParams{Name: "theme", Value: theme.name, URL: baseURL(t)}); err != nil {
			t.Fatalf("set %s theme cookie: %v", theme.name, err)
		}
		if err := chromedp.Do(ctx,
			chromedp.Navigate(baseURL(t)+"/server/about"),
			capture(chromedp.Evaluate[string](`getComputedStyle(document.body).backgroundColor`), theme.out),
		); err != nil {
			t.Fatalf("render %s theme: %v", theme.name, err)
		}
	}
	if _, err := chromedp.Call(ctx, network.SetCookie, network.SetCookieParams{Name: "theme", Value: "auto", URL: baseURL(t)}); err != nil {
		t.Fatalf("set automatic theme cookie: %v", err)
	}
	for _, scheme := range []struct {
		name string
		out  *string
	}{{"dark", &automaticDark}, {"light", &automaticLight}} {
		if _, err := chromedp.Call(ctx, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{
			Media:    "screen",
			Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: scheme.name}},
		}); err != nil {
			t.Fatalf("emulate %s system color scheme: %v", scheme.name, err)
		}
		if err := chromedp.Do(ctx,
			chromedp.Navigate(baseURL(t)+"/server/about"),
			capture(chromedp.Evaluate[string](`getComputedStyle(document.body).backgroundColor`), scheme.out),
		); err != nil {
			t.Fatalf("render automatic theme with %s system color scheme: %v", scheme.name, err)
		}
	}
	if dark == light || dark == "" || light == "" || automaticDark != dark || automaticLight != light {
		t.Errorf("theme styles did not follow explicit and automatic schemes: dark=%q light=%q auto-dark=%q auto-light=%q", dark, light, automaticDark, automaticLight)
	}
}

func TestTier2PasswordProtectedLinkWithoutJavaScript(t *testing.T) {
	user := testUser(t)
	document, csrf := dashboard(t, user)
	if !strings.Contains(document, `id="create-form"`) {
		t.Fatal("dashboard does not render the native link form")
	}
	client := *user.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.PostForm(baseURL(t)+"/urls", url.Values{
		"csrf_token": {csrf}, "long_url": {baseURL(t) + "/server/about?e2e-nojs-password"}, "custom_code": {"e2enojslock"}, "password": {"no-js-password"},
	})
	if err != nil || response.StatusCode != http.StatusSeeOther {
		t.Fatalf("create protected link status=%v error=%v", response, err)
	}
	response.Body.Close()
	ctx, cancel := remoteBrowser(t, true)
	defer cancel()
	setBrowserSession(t, ctx, user)
	acceptBrowserConsent(t, ctx, "/e2enojslock")
	var currentURL, page string
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/e2enojslock"),
		chromedp.WaitVisible(`#password`),
		chromedp.SendKeys(`#password`, "no-js-password"),
		chromedp.Click(`form[action="/e2enojslock"] button[type="submit"]`),
		chromedp.Sleep(time.Second),
		capture(chromedp.Location(), &currentURL),
		capture(chromedp.OuterHTML("html"), &page),
	); err != nil {
		t.Fatalf("no-JS password unlock: %v", err)
	}
	if !strings.Contains(currentURL, "e2e-nojs-password") || strings.Contains(page, "Password Required") {
		t.Fatalf("no-JS password unlock did not redirect to destination: %s", currentURL)
	}
}

func TestTier2UserRegistrationAndLoginWithoutJavaScript(t *testing.T) {
	ctx, cancel := remoteBrowser(t, true)
	defer cancel()
	username := fmt.Sprintf("e2e-browser-%d", time.Now().UnixNano())
	var currentURL, registrationURL, registrationText string
	acceptBrowserConsent(t, ctx, "/server/auth/register")
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/server/auth/register"),
		chromedp.WaitVisible(`#username`),
		chromedp.SendKeys(`#username`, username),
		chromedp.SendKeys(`#email`, username+"@example.test"),
		chromedp.SendKeys(`#password`, testPassword),
		chromedp.SendKeys(`#confirm_password`, testPassword),
		chromedp.Click(`form[action="/server/auth/register"] button[type="submit"]`),
		chromedp.Sleep(time.Second),
		capture(chromedp.Location(), &registrationURL),
		capture(chromedp.Text("body"), &registrationText),
		chromedp.Navigate(baseURL(t)+"/users/dashboard"),
		capture(chromedp.Location(), &currentURL),
	); err != nil {
		t.Fatalf("no-JS registration and dashboard flow: %v", err)
	}
	if !strings.Contains(currentURL, "/users/dashboard") {
		registrationText = strings.TrimSpace(registrationText)
		if len(registrationText) > 240 {
			registrationText = registrationText[:240]
		}
		t.Fatalf("no-JS registration did not establish a user session: registration path=%s closed=%t rejected=%t response=%q final=%s", registrationURL, strings.Contains(registrationText, "Registration is currently closed"), strings.Contains(registrationText, "Unable to complete registration"), registrationText, currentURL)
	}
	var logoutURL string
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/users/dashboard"),
		chromedp.Click(`.site-header-actions > details.profile-menu > summary`),
	); err != nil {
		t.Fatalf("open user profile menu before logout: %v", err)
	}
	if _, err := chromedp.RunResponse(ctx,
		chromedp.Click(`.site-header-actions > details.profile-menu form[action="/server/auth/logout"] button[type="submit"]`),
	); err != nil {
		t.Fatalf("submit user logout form: %v", err)
	}
	if err := chromedp.Do(ctx,
		capture(chromedp.Location(), &logoutURL),
		chromedp.Navigate(baseURL(t)+"/users/dashboard"),
		chromedp.WaitVisible(`#identifier`),
		capture(chromedp.Location(), &currentURL),
	); err != nil {
		t.Fatalf("no-JS user logout: %v", err)
	}
	if !strings.HasPrefix(logoutURL, baseURL(t)+"/") {
		t.Fatalf("user logout redirected outside the site: %s", logoutURL)
	}
	if !strings.Contains(currentURL, "/server/auth/login") {
		t.Fatalf("user dashboard remained open after logout: %s", currentURL)
	}
	var loginPage string
	var loginFormReady bool
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/server/auth/login"),
		chromedp.WaitVisible(`#identifier`),
		chromedp.SendKeys(`#identifier`, username),
		chromedp.SendKeys(`#password`, testPassword),
		capture(chromedp.Evaluate[bool](`(() => { const form = document.querySelector('form[action="/server/auth/login"]'); return !!form && form.checkValidity() && !!form.querySelector('button[type="submit"]') && !form.querySelector('button[type="submit"]').disabled; })()`), &loginFormReady),
		chromedp.Submit(`form[action="/server/auth/login"]`),
		chromedp.Sleep(time.Second),
		capture(chromedp.OuterHTML("html"), &loginPage),
		chromedp.Navigate(baseURL(t)+"/users/dashboard"),
		capture(chromedp.Location(), &currentURL),
	); err != nil {
		t.Fatalf("no-JS user login: %v", err)
	}
	if !strings.Contains(currentURL, "/users/dashboard") {
		if len(loginPage) > 300 {
			loginPage = loginPage[:300]
		}
		t.Fatalf("no-JS login did not restore access to the dashboard (form ready=%t): %s; login response %q", loginFormReady, currentURL, loginPage)
	}
}

func TestTier3BuildStampIsPresentOnPublicHealthAPI(t *testing.T) {
	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	if _, err := chromedp.Run(ctx, chromedp.Navigate(baseURL(t)+"/server/about")); err != nil {
		t.Fatalf("navigate to public page: %v", err)
	}
	var resultJSON string
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[string](`(async () => {
		const response = await fetch('/api/v1/server/healthz', { headers: { Accept: 'application/json' } });
		return JSON.stringify({ status: response.status, build: response.headers.get('X-Build'), page: document.querySelector('meta[name="build-stamp"]').content });
	})()`, chromedp.EvalAwaitPromise), &resultJSON)); err != nil {
		t.Fatalf("read public health API build stamp: %v", err)
	}
	var result struct {
		Status int    `json:"status"`
		Build  string `json:"build"`
		Page   string `json:"page"`
	}
	if err := json.Unmarshal([]byte(resultJSON), &result); err != nil {
		t.Fatalf("decode health API result %q: %v", resultJSON, err)
	}
	if result.Status != http.StatusOK || result.Build == "" || result.Build != result.Page {
		t.Fatalf("health API status=%d build=%q page=%q", result.Status, result.Build, result.Page)
	}
}

func TestTier3BuildChangeWaitsForMutationAndStreamConsumption(t *testing.T) {
	t.Run("completed mutation reloads after its body is consumed", func(t *testing.T) {
		ctx, cancel := remoteBrowser(t, false)
		defer cancel()
		base := baseURL(t)
		key := "caslink-build-mutation-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		installBuildReloadCounter(t, ctx, key)
		endpoint := base + "/api/v1/server/healthz?build_mutation_e2e=1"
		installBuildMutationFetch(t, ctx, endpoint)
		if _, err := chromedp.Run(ctx, chromedp.Navigate(base+"/server/about")); err != nil {
			t.Fatalf("load page for build-change mutation: %v", err)
		}
		var result string
		script := `(async () => {
			const response = await fetch(` + strconv.Quote(endpoint) + `, { method: 'POST' });
			const body = await response.text();
			return JSON.stringify({ status: response.status, body });
		})()`
		if err := chromedp.Do(ctx, capture(chromedp.Evaluate[string](script, chromedp.EvalAwaitPromise), &result)); err != nil {
			t.Fatalf("consume completed mutation response: %v", err)
		}
		waitForBuildReloadCount(t, ctx, key, 2)
		time.Sleep(200 * time.Millisecond)
		assertBuildReloadCount(t, ctx, key, 2)
	})

	t.Run("stream waits until EOF", func(t *testing.T) {
		ctx, cancel := remoteBrowser(t, false)
		defer cancel()
		base := baseURL(t)
		key := "caslink-build-stream-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		installBuildReloadCounter(t, ctx, key)
		endpoint := base + "/api/v1/server/healthz?build_stream_e2e=1"
		installBuildBodyStreamFetch(t, ctx, endpoint)
		if _, err := chromedp.Run(ctx, chromedp.Navigate(base+"/server/about")); err != nil {
			t.Fatalf("load page for build-change stream: %v", err)
		}
		var result string
		script := `(async () => {
			const response = await fetch(` + strconv.Quote(endpoint) + `);
			const reader = response.body.getReader();
			const first = await reader.read();
			await new Promise(resolve => setTimeout(resolve, 150));
			const loadsBeforeEOF = Number(sessionStorage.getItem(` + strconv.Quote(key) + `));
			window.__caslinkBuildStreamController.close();
			const final = await reader.read();
			return JSON.stringify({ firstDone: first.done, loadsBeforeEOF, finalDone: final.done });
		})()`
		if err := chromedp.Do(ctx, capture(chromedp.Evaluate[string](script, chromedp.EvalAwaitPromise), &result)); err != nil {
			t.Fatalf("consume streamed response: %v", err)
		}
		var streamState struct {
			FirstDone      bool `json:"firstDone"`
			LoadsBeforeEOF int  `json:"loadsBeforeEOF"`
			FinalDone      bool `json:"finalDone"`
		}
		if err := json.Unmarshal([]byte(result), &streamState); err != nil {
			t.Fatalf("decode stream state %q: %v", result, err)
		}
		if streamState.FirstDone || streamState.LoadsBeforeEOF != 1 || !streamState.FinalDone {
			t.Fatalf("stream state=%+v; expected no reload before EOF", streamState)
		}
		waitForBuildReloadCount(t, ctx, key, 2)
	})

	t.Run("SSE waits until a complete data event", func(t *testing.T) {
		ctx, cancel := remoteBrowser(t, false)
		defer cancel()
		base := baseURL(t)
		key := "caslink-build-sse-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		installBuildReloadCounter(t, ctx, key)
		endpoint := base + "/api/v1/server/healthz?build_sse_e2e=1"
		installBuildEventStreamFetch(t, ctx, endpoint)
		if _, err := chromedp.Run(ctx, chromedp.Navigate(base+"/server/about")); err != nil {
			t.Fatalf("load page for build-change event stream: %v", err)
		}
		startStream := `(function () {
		void fetch(` + strconv.Quote(endpoint) + `).then(async function (response) {
			const reader = response.body.getReader();
			window.__caslinkBuildEventReader = reader;
			await reader.read();
			window.__caslinkBuildEventFirstRead = true;
			await reader.read();
		});
		return true;
	})()`
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](startStream)); err != nil {
			t.Fatalf("start build-change event stream: %v", err)
		}
		deadline := time.Now().Add(10 * time.Second)
		var firstRead bool
		for time.Now().Before(deadline) {
			if err := chromedp.Do(ctx, capture(chromedp.Evaluate[bool](`window.__caslinkBuildEventFirstRead === true`), &firstRead)); err == nil && firstRead {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !firstRead {
			t.Fatal("first event-stream chunk was not read")
		}
		time.Sleep(150 * time.Millisecond)
		assertBuildReloadCount(t, ctx, key, 1)
		completeEvent := `window.__caslinkBuildEventController.enqueue(new TextEncoder().encode(String.fromCharCode(10, 10))); true`
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](completeEvent)); err != nil {
			t.Fatalf("complete build-change data event: %v", err)
		}
		waitForBuildReloadCount(t, ctx, key, 2)
	})

	t.Run("SSE response does not reload before the body is consumed", func(t *testing.T) {
		ctx, cancel := remoteBrowser(t, false)
		defer cancel()
		base := baseURL(t)
		key := "caslink-build-sse-unread-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		installBuildReloadCounter(t, ctx, key)
		endpoint := base + "/api/v1/server/healthz?build_sse_unread_e2e=1"
		installBuildEventStreamFetch(t, ctx, endpoint)
		if _, err := chromedp.Run(ctx, chromedp.Navigate(base+"/server/about")); err != nil {
			t.Fatalf("load page for unread build-change event stream: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(function () { void fetch(`+strconv.Quote(endpoint)+`).then(function (response) { window.__caslinkUnreadBuildResponse = response; }); return true; })()`)); err != nil {
			t.Fatalf("start unread build-change event stream: %v", err)
		}
		deadline := time.Now().Add(10 * time.Second)
		var responseReady bool
		for time.Now().Before(deadline) {
			if err := chromedp.Do(ctx, capture(chromedp.Evaluate[bool](`Boolean(window.__caslinkUnreadBuildResponse)`), &responseReady)); err == nil && responseReady {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !responseReady {
			t.Fatal("event-stream response was not returned")
		}
		time.Sleep(150 * time.Millisecond)
		assertBuildReloadCount(t, ctx, key, 1)
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(function () { window.__caslinkUnreadBuildResponse.body.getReader().cancel(); return true; })()`)); err != nil {
			t.Fatalf("cancel unread build-change event stream: %v", err)
		}
		waitForBuildReloadCount(t, ctx, key, 2)
	})
}

func installBuildReloadCounter(t *testing.T, ctx context.Context, key string) {
	t.Helper()
	source := `const key = ` + strconv.Quote(key) + `; const count = Number(sessionStorage.getItem(key) || '0'); sessionStorage.setItem(key, String(count + 1));`
	if _, err := chromedp.Call(ctx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: source}); err != nil {
		t.Fatalf("install build reload counter: %v", err)
	}
}

func installBuildEventStreamFetch(t *testing.T, ctx context.Context, endpoint string) {
	t.Helper()
	source := `(function () {
		const nativeFetch = window.fetch.bind(window);
		window.fetch = function (input, init) {
			const requestURL = new URL(input && typeof input === 'object' && 'url' in input ? input.url : input, window.location.href);
			if (requestURL.href !== ` + strconv.Quote(endpoint) + `) return nativeFetch(input, init);
			const stream = new ReadableStream({ start(controller) {
				window.__caslinkBuildEventController = controller;
				controller.enqueue(new TextEncoder().encode('data: partial'));
			} });
			const response = new Response(stream, { headers: { 'Content-Type': 'text/event-stream', 'X-Build': 'new-e2e-build' } });
			Object.defineProperty(response, 'url', { value: requestURL.href });
			return Promise.resolve(response);
		};
	})();`
	if _, err := chromedp.Call(ctx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: source}); err != nil {
		t.Fatalf("install build event stream response: %v", err)
	}
}

func installBuildBodyStreamFetch(t *testing.T, ctx context.Context, endpoint string) {
	t.Helper()
	source := `(function () {
		const nativeFetch = window.fetch.bind(window);
		window.fetch = function (input, init) {
			const requestURL = new URL(input && typeof input === 'object' && 'url' in input ? input.url : input, window.location.href);
			if (requestURL.href !== ` + strconv.Quote(endpoint) + `) return nativeFetch(input, init);
			const stream = new ReadableStream({ start(controller) {
				window.__caslinkBuildStreamController = controller;
				controller.enqueue(new TextEncoder().encode('stream-body'));
			} });
			const response = new Response(stream, { headers: { 'Content-Type': 'application/octet-stream', 'X-Build': 'new-e2e-build' } });
			Object.defineProperty(response, 'url', { value: requestURL.href });
			return Promise.resolve(response);
		};
	})();`
	if _, err := chromedp.Call(ctx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: source}); err != nil {
		t.Fatalf("install build body stream response: %v", err)
	}
}

func installBuildMutationFetch(t *testing.T, ctx context.Context, endpoint string) {
	t.Helper()
	source := `(function () {
		const nativeFetch = window.fetch.bind(window);
		window.fetch = function (input, init) {
			const requestURL = new URL(input && typeof input === 'object' && 'url' in input ? input.url : input, window.location.href);
			const method = String(init && init.method || input && input.method || 'GET').toUpperCase();
			if (requestURL.href !== ` + strconv.Quote(endpoint) + ` || method !== 'POST') return nativeFetch(input, init);
			const response = new Response('{"ok":true}', { status: 200, headers: { 'Content-Type': 'application/json', 'X-Build': 'new-e2e-build' } });
			Object.defineProperty(response, 'url', { value: requestURL.href });
			return Promise.resolve(response);
		};
	})();`
	if _, err := chromedp.Call(ctx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: source}); err != nil {
		t.Fatalf("install build mutation response: %v", err)
	}
}

func waitForBuildReloadCount(t *testing.T, ctx context.Context, key string, expected int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var count int
		if err := chromedp.Do(ctx, capture(chromedp.Evaluate[int](`Number(sessionStorage.getItem(`+strconv.Quote(key)+`) || '0')`), &count)); err == nil && count >= expected {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	assertBuildReloadCount(t, ctx, key, expected)
}

func assertBuildReloadCount(t *testing.T, ctx context.Context, key string, expected int) {
	t.Helper()
	var count int
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[int](`Number(sessionStorage.getItem(`+strconv.Quote(key)+`) || '0')`), &count)); err != nil {
		t.Fatalf("read build reload count: %v", err)
	}
	if count != expected {
		t.Fatalf("build reload count=%d, want %d", count, expected)
	}
}

func TestTier3FullBrowserShortLinkResponsiveAndNoConsoleErrors(t *testing.T) {
	user := testUser(t)
	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	setBrowserSession(t, ctx, user)
	acceptBrowserConsent(t, ctx, "/users/dashboard")
	var mu sync.Mutex
	var browserErrors []string
	if err := chromedp.Listen(ctx, func(event any) {
		mu.Lock()
		defer mu.Unlock()
		switch value := event.(type) {
		case *runtime.EventExceptionThrown:
			browserErrors = append(browserErrors, value.ExceptionDetails.Text)
		case *runtime.EventConsoleAPICalled:
			if fmt.Sprint(value.Type) == "error" {
				browserErrors = append(browserErrors, "console.error was called")
			}
		case *network.EventLoadingFailed:
			browserErrors = append(browserErrors, value.ErrorText)
		case *network.EventResponseReceived:
			if value.Response.Status >= http.StatusBadRequest {
				browserErrors = append(browserErrors, fmt.Sprintf("HTTP %d %s", value.Response.Status, value.Response.URL))
			}
		}
	}); err != nil {
		t.Fatalf("listen for browser errors: %v", err)
	}
	var result, document, shortLink string
	var shortLinkExists bool
	customCode := strings.ReplaceAll(user.username, "-", "")
	if err := chromedp.Do(ctx,
		chromedp.EmulateViewport(375, 812),
		chromedp.Navigate(baseURL(t)+"/users/dashboard"),
		chromedp.WaitVisible(`#create-form`),
		chromedp.SetValue(`#long_url`, "https://example.test/e2e-js"),
		chromedp.SetValue(`#custom_code`, customCode),
		chromedp.Click(`#create-form button[type="submit"]`),
		chromedp.WaitVisible(`.alert-success`),
		capture(chromedp.Text(`.alert-success`), &result),
		captureAttribute(`tbody tr:first-child td:first-child a`, `href`, &shortLink, &shortLinkExists),
		capture(chromedp.OuterHTML("html"), &document),
	); err != nil {
		t.Fatalf("full-JS create flow: %v", err)
	}
	if !strings.Contains(result, customCode) || !strings.Contains(document, "e2e-js") {
		t.Fatalf("full-JS create flow did not render its result: %q", result)
	}
	shortURL, err := url.Parse(shortLink)
	if !shortLinkExists || err != nil || shortURL.Path == "/" {
		t.Fatalf("full-JS create flow did not expose a usable short-link URL: %q", shortLink)
	}
	code := strings.Trim(shortURL.Path, "/")
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/users/urls/"+code),
		chromedp.WaitVisible(`#title`),
		chromedp.SetValue(`#title`, "E2E edited in browser"),
		chromedp.Click(`form[action="/users/urls/`+code+`"] button[type="submit"]`),
		chromedp.WaitVisible(`.alert-success`),
		capture(chromedp.OuterHTML("html"), &document),
	); err != nil {
		t.Fatalf("full-JS link management flow: %v", err)
	}
	if !strings.Contains(document, "E2E edited in browser") {
		t.Error("full-JS link edit did not persist its title")
	}
	var overflow int
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[int](`document.documentElement.scrollWidth - window.innerWidth`), &overflow)); err != nil {
		t.Fatalf("measure mobile overflow: %v", err)
	}
	if overflow > 0 {
		t.Errorf("375px viewport has %dpx horizontal overflow", overflow)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, browserError := range browserErrors {
		if browserError != "" {
			t.Errorf("browser console or request error: %s", browserError)
		}
	}
}

func TestTier1HealthContentNegotiation(t *testing.T) {
	cases := []struct{ path, accept, contentType string }{
		{"/server/healthz", "text/html", "text/html"},
		{"/server/healthz", "text/plain", "text/plain"},
		{"/api/v1/server/healthz", "application/json", "application/json"},
		{"/api/v1/server/healthz.txt", "*/*", "text/plain"},
	}
	for _, tc := range cases {
		req, err := http.NewRequest(http.MethodGet, baseURL(t)+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", tc.accept)
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || !strings.Contains(response.Header.Get("Content-Type"), tc.contentType) || len(body) == 0 {
			t.Errorf("GET %s Accept %s: status=%d content-type=%q empty=%t", tc.path, tc.accept, response.StatusCode, response.Header.Get("Content-Type"), len(body) == 0)
		}
	}
}

func TestTier1ThemedNotFoundAndDebugServerErrorPages(t *testing.T) {
	client := &http.Client{Timeout: 15 * time.Second}
	for _, tc := range []struct {
		path string
		code int
	}{
		{path: "/unknown-e2e-route", code: http.StatusNotFound},
		{path: "/debug/error500", code: http.StatusInternalServerError},
	} {
		request, err := http.NewRequest(http.MethodGet, baseURL(t)+tc.path, nil)
		if err != nil {
			t.Fatalf("build GET %s: %v", tc.path, err)
		}
		if tc.path == "/debug/error500" {
			request.Header.Set("Authorization", "Bearer "+conformanceOperatorToken(t))
		}
		response, err := client.Do(request)
		if err != nil {
			t.Errorf("GET %s: %v", tc.path, err)
			continue
		}
		body, readErr := io.ReadAll(response.Body)
		response.Body.Close()
		if readErr != nil || response.StatusCode != tc.code {
			t.Errorf("GET %s status=%d want=%d error=%v", tc.path, response.StatusCode, tc.code, readErr)
			continue
		}
		document := string(body)
		for _, required := range []string{"<!DOCTYPE html>", "<title>", `name="viewport"`, `lang="en"`} {
			if !strings.Contains(document, required) {
				t.Errorf("error page %s missing %q", tc.path, required)
			}
		}
		if strings.Contains(strings.ToLower(document), "goroutine ") || strings.Contains(document, "runtime/debug.Stack") {
			t.Errorf("error page %s leaked a Go stack trace", tc.path)
		}
	}
}

func TestTier1AuthenticatedDebugComponentGalleryCoversThemesDirectionsAndCatalog(t *testing.T) {
	endpoint := baseURL(t) + "/debug/components"
	client := &http.Client{Timeout: 15 * time.Second}
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		t.Fatalf("build unauthenticated gallery request: %v", err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("request gallery without operator token: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated gallery status = %d, want %d", response.StatusCode, http.StatusUnauthorized)
	}

	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	headers := network.Headers{
		"Authorization":   "Bearer " + conformanceOperatorToken(t),
		"X-Forwarded-For": nextTestClientIP(),
	}
	if _, err := chromedp.Call(ctx, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: headers}); err != nil {
		t.Fatalf("set operator authorization for component gallery: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Navigate(endpoint)); err != nil {
		t.Fatalf("navigate to authenticated component gallery: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.WaitVisible(".page-debug-components h1")); err != nil {
		t.Fatalf("open authenticated component gallery: %v", err)
	}

	const inspectGallery = `(() => {
		const frames = Array.from(document.querySelectorAll('.page-debug-components > div[data-theme]'));
		const expectedComponents = [
			'button', 'link', 'input', 'select', 'textarea', 'toggle', 'checkbox', 'radio', 'tile', 'badge',
			'status', 'alert', 'toast', 'table', 'modal', 'popover', 'hub-entry', 'hub-list', 'form-group',
			'navigation', 'header-footer', 'info-list', 'empty-state', 'site-banner', 'icon', 'cookie-banner',
			'code-copy', 'stats-list', 'admin-shell', 'theme-toggle', 'skip-link', 'search-form',
			'url-shortener-form', 'filter-bar', 'result-list', 'result-item', 'pagination', 'tag', 'stat', 'progress'
		];
		const requiredStates = {
			button: ['default', 'hover', 'active', 'focus-visible', 'disabled', 'loading'],
			'search-form': ['default', 'invalid', 'no-results'],
			'url-shortener-form': ['default', 'invalid', 'created'],
			progress: ['determinate', 'indeterminate']
		};
		const componentNames = frame => Array.from(frame.querySelectorAll('section[aria-labelledby^="debug-component-"] h2'))
			.map(heading => heading.id.slice('debug-component-'.length));
		const framesHaveCatalog = frames.every(frame => {
			const names = componentNames(frame);
			return expectedComponents.every(name => names.includes(name));
		});
		const framesHaveStates = frames.every(frame => Object.entries(requiredStates).every(([component, states]) =>
			states.every(state => frame.querySelector('[data-component="' + component + '"][data-state="' + state + '"]'))
		));
		return JSON.stringify({
			wrapperCount: frames.length,
			themes: Array.from(new Set(frames.map(frame => frame.dataset.theme))).sort(),
			directions: Array.from(new Set(frames.map(frame => frame.getAttribute('dir')))).sort(),
			componentCount: frames.length ? componentNames(frames[0]).length : 0,
			framesHaveCatalog,
			framesHaveStates
		});
	})()`
	var snapshotJSON string
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[string](inspectGallery, chromedp.EvalAwaitPromise), &snapshotJSON)); err != nil {
		t.Fatalf("inspect rendered component gallery: %v", err)
	}
	var snapshot struct {
		WrapperCount      int      `json:"wrapperCount"`
		Themes            []string `json:"themes"`
		Directions        []string `json:"directions"`
		ComponentCount    int      `json:"componentCount"`
		FramesHaveCatalog bool     `json:"framesHaveCatalog"`
		FramesHaveStates  bool     `json:"framesHaveStates"`
	}
	if err := json.Unmarshal([]byte(snapshotJSON), &snapshot); err != nil {
		t.Fatalf("decode rendered component gallery snapshot %q: %v", snapshotJSON, err)
	}
	if snapshot.WrapperCount != 4 || strings.Join(snapshot.Themes, ",") != "dark,light" || strings.Join(snapshot.Directions, ",") != "ltr,rtl" {
		t.Errorf("gallery wrappers = %d, themes=%v, directions=%v; want all four dark/light and LTR/RTL combinations", snapshot.WrapperCount, snapshot.Themes, snapshot.Directions)
	}
	if snapshot.ComponentCount < 40 || !snapshot.FramesHaveCatalog {
		t.Errorf("gallery catalog has %d components and complete=%t; want all 40 catalog entries in every wrapper", snapshot.ComponentCount, snapshot.FramesHaveCatalog)
	}
	if !snapshot.FramesHaveStates {
		t.Error("gallery is missing required button, search, URL shortener, or progress states in one or more theme/direction wrappers")
	}
}

func TestTier1DebugEndpointsRequireOperatorTokenAndSanitizeResponses(t *testing.T) {
	operatorToken := conformanceOperatorToken(t)
	client := &http.Client{Timeout: 10 * time.Second}
	endpoints := []struct {
		path            string
		authenticatedOK int
	}{
		{path: "/debug/vars", authenticatedOK: http.StatusOK},
		{path: "/debug/config", authenticatedOK: http.StatusOK},
		{path: "/debug/routes", authenticatedOK: http.StatusOK},
		{path: "/debug/cache", authenticatedOK: http.StatusOK},
		{path: "/debug/db", authenticatedOK: http.StatusOK},
		{path: "/debug/scheduler", authenticatedOK: http.StatusOK},
		{path: "/debug/memory", authenticatedOK: http.StatusOK},
		{path: "/debug/goroutines", authenticatedOK: http.StatusOK},
		{path: "/debug/error500", authenticatedOK: http.StatusInternalServerError},
		{path: "/debug/components", authenticatedOK: http.StatusOK},
	}
	for _, endpoint := range endpoints {
		t.Run(strings.TrimPrefix(endpoint.path, "/debug/"), func(t *testing.T) {
			unauthenticated, err := http.NewRequest(http.MethodGet, baseURL(t)+endpoint.path, nil)
			if err != nil {
				t.Fatalf("build unauthenticated GET %s: %v", endpoint.path, err)
			}
			response, err := client.Do(unauthenticated)
			if err != nil {
				t.Fatalf("unauthenticated GET %s: %v", endpoint.path, err)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusUnauthorized {
				t.Fatalf("unauthenticated GET %s status = %d, want %d", endpoint.path, response.StatusCode, http.StatusUnauthorized)
			}

			authenticated, err := http.NewRequest(http.MethodGet, baseURL(t)+endpoint.path, nil)
			if err != nil {
				t.Fatalf("build authenticated GET %s: %v", endpoint.path, err)
			}
			authenticated.Header.Set("Authorization", "Bearer "+operatorToken)
			response, err = client.Do(authenticated)
			if err != nil {
				t.Fatalf("authenticated GET %s: %v", endpoint.path, err)
			}
			body, readErr := io.ReadAll(response.Body)
			response.Body.Close()
			if readErr != nil {
				t.Fatalf("read authenticated GET %s: %v", endpoint.path, readErr)
			}
			if response.StatusCode != endpoint.authenticatedOK {
				t.Fatalf("authenticated GET %s status = %d, want %d", endpoint.path, response.StatusCode, endpoint.authenticatedOK)
			}
			if endpoint.path == "/debug/vars" {
				var values map[string]json.RawMessage
				if err := json.Unmarshal(body, &values); err != nil {
					t.Fatalf("decode authenticated GET %s response: %v", endpoint.path, err)
				}
				if _, exists := values["cmdline"]; exists {
					t.Error("/debug/vars response includes the forbidden cmdline entry")
				}
			}
			if endpoint.path == "/debug/config" && bytes.Contains(body, []byte(operatorToken)) {
				t.Error("/debug/config response contains the raw operator token")
			}
		})
	}
}

func TestTier1PprofGETEndpointsRequireOperatorToken(t *testing.T) {
	operatorToken := conformanceOperatorToken(t)
	client := &http.Client{Timeout: 15 * time.Second}
	endpoints := []struct {
		name string
		path string
	}{
		{name: "index", path: "/debug/pprof"},
		{name: "cmdline", path: "/debug/pprof/cmdline"},
		{name: "profile", path: "/debug/pprof/profile?seconds=1"},
		{name: "symbol", path: "/debug/pprof/symbol?0x0"},
		{name: "trace", path: "/debug/pprof/trace?seconds=1"},
		{name: "heap", path: "/debug/pprof/heap"},
		{name: "goroutine", path: "/debug/pprof/goroutine"},
		{name: "allocs", path: "/debug/pprof/allocs"},
		{name: "block", path: "/debug/pprof/block"},
		{name: "mutex", path: "/debug/pprof/mutex"},
		{name: "threadcreate", path: "/debug/pprof/threadcreate"},
	}
	for _, endpoint := range endpoints {
		t.Run(endpoint.name, func(t *testing.T) {
			url := baseURL(t) + endpoint.path
			unauthenticated, err := http.NewRequest(http.MethodGet, url, nil)
			if err != nil {
				t.Fatalf("build unauthenticated GET %s: %v", endpoint.path, err)
			}
			response, err := client.Do(unauthenticated)
			if err != nil {
				t.Fatalf("unauthenticated GET %s: %v", endpoint.path, err)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusUnauthorized {
				t.Fatalf("unauthenticated GET %s status = %d, want %d", endpoint.path, response.StatusCode, http.StatusUnauthorized)
			}

			authenticated, err := http.NewRequest(http.MethodGet, url, nil)
			if err != nil {
				t.Fatalf("build authenticated GET %s: %v", endpoint.path, err)
			}
			authenticated.Header.Set("Authorization", "Bearer "+operatorToken)
			response, err = client.Do(authenticated)
			if err != nil {
				t.Fatalf("authenticated GET %s: %v", endpoint.path, err)
			}
			body, readErr := io.ReadAll(response.Body)
			response.Body.Close()
			if readErr != nil {
				t.Fatalf("read authenticated GET %s: %v", endpoint.path, readErr)
			}
			if response.StatusCode != http.StatusOK {
				t.Fatalf("authenticated GET %s status = %d, want %d", endpoint.path, response.StatusCode, http.StatusOK)
			}
			if len(body) == 0 {
				t.Errorf("authenticated GET %s returned an empty body", endpoint.path)
			}
		})
	}
}

func TestTier1UserLoginLogoutAndAuthenticatedRouteInventory(t *testing.T) {
	user := testUser(t)
	for _, route := range []string{
		"/users/dashboard", "/users/profile", "/users/settings", "/users/tokens", "/users/security",
		"/users/security/password", "/users/security/sessions", "/users/security/2fa", "/users/security/passkeys",
		"/users/security/recovery", "/users/urls/bulk", "/users/urls/export?format=csv", "/users/urls/export?format=json",
		"/users/domains", "/orgs", "/orgs/new",
	} {
		response, err := user.client.Get(baseURL(t) + route)
		if err != nil {
			t.Errorf("authenticated GET %s: %v", route, err)
			continue
		}
		if response.StatusCode >= http.StatusInternalServerError || response.StatusCode == http.StatusNotFound {
			t.Errorf("authenticated GET %s returned %d", route, response.StatusCode)
		}
		response.Body.Close()
	}
	logoutPage, err := user.client.Get(baseURL(t) + "/server/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	logoutHTML, _ := io.ReadAll(logoutPage.Body)
	logoutPage.Body.Close()
	followRedirect := user.client.CheckRedirect
	user.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	logout, err := postSameOriginForm(t, user.client, "/server/auth/logout", url.Values{"csrf_token": {csrfToken(t, string(logoutHTML))}})
	user.client.CheckRedirect = followRedirect
	if err != nil {
		t.Fatal(err)
	}
	if got := logout.Header.Get("Clear-Site-Data"); got != `"cache", "storage"` {
		t.Fatalf("logout Clear-Site-Data = %q, want cache and storage", got)
	}
	logout.Body.Close()
	response, err := user.client.Get(baseURL(t) + "/users/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if !strings.Contains(response.Request.URL.Path, "/server/auth/login") {
		t.Fatalf("user dashboard remained reachable after logout: %s", response.Request.URL)
	}
	loginPage, err := user.client.Get(baseURL(t) + "/server/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	loginHTML, _ := io.ReadAll(loginPage.Body)
	loginPage.Body.Close()
	csrf := csrfToken(t, string(loginHTML))
	login, err := postSameOriginForm(t, user.client, "/server/auth/login", url.Values{
		"csrf_token": {csrf}, "identifier": {user.username}, "password": {"Wrong-E2E-Password-2026!"},
	})
	if err != nil {
		t.Fatal(err)
	}
	login.Body.Close()
	if login.StatusCode != http.StatusUnauthorized {
		t.Errorf("invalid user login status = %d", login.StatusCode)
	}
	user.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	loginPage, err = user.client.Get(baseURL(t) + "/server/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	loginHTML, _ = io.ReadAll(loginPage.Body)
	loginPage.Body.Close()
	csrf = csrfToken(t, string(loginHTML))
	login, err = postSameOriginForm(t, user.client, "/server/auth/login", url.Values{
		"csrf_token": {csrf}, "identifier": {user.username}, "password": {testPassword},
	})
	if err != nil {
		t.Fatal(err)
	}
	login.Body.Close()
	if login.StatusCode != http.StatusSeeOther {
		t.Errorf("valid user login status = %d", login.StatusCode)
	}
}

func TestTier1LinkManagementAnalyticsQRAndBulkPages(t *testing.T) {
	user := testUser(t)
	shortCode := fmt.Sprintf("e2em%d", time.Now().UnixNano())
	bulkCode := fmt.Sprintf("e2eb%d", time.Now().UnixNano())
	jsonCode := fmt.Sprintf("e2ej%d", time.Now().UnixNano())
	apiCode := fmt.Sprintf("e2ea%d", time.Now().UnixNano())
	dashboardHTML, csrf := dashboard(t, user)
	if !strings.Contains(dashboardHTML, `id="create-form"`) {
		t.Fatal("dashboard is missing the server-rendered create form")
	}
	client := *user.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.PostForm(baseURL(t)+"/urls", url.Values{
		"csrf_token": {csrf}, "long_url": {"https://example.test/e2e-management"}, "custom_code": {shortCode},
	})
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("create custom code status = %d", response.StatusCode)
	}
	response, err = client.Get(baseURL(t) + "/" + shortCode)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusFound {
		t.Fatalf("short link redirect status = %d", response.StatusCode)
	}
	location, err := response.Location()
	if err != nil || location.String() != "https://example.test/e2e-management" {
		t.Fatalf("short link destination = %v, error = %v", location, err)
	}
	response, err = user.client.Get(baseURL(t) + "/users/urls/" + shortCode)
	if err != nil {
		t.Fatal(err)
	}
	manage, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("link management page status=%d error=%v", response.StatusCode, readErr)
	}
	for _, content := range []string{shortCode, "Stats", "QR code", "Edit link", "Delete link"} {
		if !strings.Contains(string(manage), content) {
			t.Errorf("link management page missing %q", content)
		}
	}
	for _, field := range []string{`name="password"`, `name="expires_at"`, `name="visibility"`, `name="utm_source"`, `name="geo_mode"`, `name="mobile_url"`, `name="tablet_url"`, `name="desktop_url"`} {
		if !strings.Contains(string(manage), field) {
			t.Errorf("link management page does not expose %s", field)
		}
	}
	statsResponse, err := user.client.Get(baseURL(t) + "/api/v1/urls/" + shortCode + "/stats")
	if err != nil {
		t.Fatal(err)
	}
	statsBody, _ := io.ReadAll(statsResponse.Body)
	statsResponse.Body.Close()
	if statsResponse.StatusCode != http.StatusOK || !strings.Contains(string(statsBody), "total_clicks") {
		t.Errorf("click analytics response status=%d body=%s", statsResponse.StatusCode, statsBody)
	}
	for _, route := range []string{"/users/urls/bulk", "/users/urls/export?format=csv", "/users/urls/export?format=json"} {
		response, err = user.client.Get(baseURL(t) + route)
		if err != nil {
			t.Errorf("GET %s: %v", route, err)
			continue
		}
		if response.StatusCode != http.StatusOK {
			t.Errorf("GET %s status = %d", route, response.StatusCode)
		}
		response.Body.Close()
	}
	bulkPage, err := user.client.Get(baseURL(t) + "/users/urls/bulk")
	if err != nil {
		t.Fatal(err)
	}
	bulkHTML, _ := io.ReadAll(bulkPage.Body)
	bulkPage.Body.Close()
	bulkCSRF := csrfToken(t, string(bulkHTML))
	var upload bytes.Buffer
	writer := multipart.NewWriter(&upload)
	_ = writer.WriteField("csrf_token", bulkCSRF)
	file, err := writer.CreateFormFile("file", "e2e-import.csv")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = file.Write([]byte("url,custom_code,title\nhttps://example.test/e2e-bulk," + bulkCode + ",E2E bulk import\n"))
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	importRequest, err := http.NewRequest(http.MethodPost, baseURL(t)+"/users/urls/import", &upload)
	if err != nil {
		t.Fatal(err)
	}
	importRequest.Header.Set("Content-Type", writer.FormDataContentType())
	importResponse, err := user.client.Do(importRequest)
	if err != nil {
		t.Fatal(err)
	}
	importHTML, _ := io.ReadAll(importResponse.Body)
	importResponse.Body.Close()
	if importResponse.StatusCode != http.StatusOK || !strings.Contains(string(importHTML), "Imported 1 link") {
		t.Errorf("CSV form import status=%d body includes success=%t", importResponse.StatusCode, strings.Contains(string(importHTML), "Imported 1 link"))
	}
	export, err := user.client.Get(baseURL(t) + "/users/urls/export?format=json")
	if err != nil {
		t.Fatal(err)
	}
	exportBody, _ := io.ReadAll(export.Body)
	export.Body.Close()
	if export.StatusCode != http.StatusOK || !strings.Contains(string(exportBody), bulkCode) {
		t.Errorf("JSON export status=%d did not include imported link", export.StatusCode)
	}
	apiToken := createUserAPIToken(t, user, "E2E QR generation")
	jsonImportBody := fmt.Sprintf(`[{"url":"https://example.test/e2e-json-import","custom_code":%q,"title":"E2E JSON import"}]`, jsonCode)
	jsonBulkPage, err := user.client.Get(baseURL(t) + "/users/urls/bulk")
	if err != nil {
		t.Fatal(err)
	}
	jsonBulkHTML, _ := io.ReadAll(jsonBulkPage.Body)
	jsonBulkPage.Body.Close()
	var jsonUpload bytes.Buffer
	jsonWriter := multipart.NewWriter(&jsonUpload)
	_ = jsonWriter.WriteField("csrf_token", csrfToken(t, string(jsonBulkHTML)))
	jsonFile, err := jsonWriter.CreateFormFile("file", "e2e-import.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = jsonFile.Write([]byte(jsonImportBody))
	if err := jsonWriter.Close(); err != nil {
		t.Fatal(err)
	}
	jsonImportRequest, err := http.NewRequest(http.MethodPost, baseURL(t)+"/users/urls/import", &jsonUpload)
	if err != nil {
		t.Fatal(err)
	}
	jsonImportRequest.Header.Set("Content-Type", jsonWriter.FormDataContentType())
	jsonImportResponse, err := user.client.Do(jsonImportRequest)
	if err != nil {
		t.Fatal(err)
	}
	jsonImportResult, _ := io.ReadAll(jsonImportResponse.Body)
	jsonImportResponse.Body.Close()
	if jsonImportResponse.StatusCode != http.StatusOK || !strings.Contains(string(jsonImportResult), "Imported 1 link") {
		t.Errorf("JSON form import status=%d imported=%t", jsonImportResponse.StatusCode, strings.Contains(string(jsonImportResult), "Imported 1 link"))
	}
	apiImportBody := fmt.Sprintf(`[{"url":"https://example.test/e2e-api-import","custom_code":%q,"title":"E2E API JSON import"}]`, apiCode)
	apiImportRequest, err := http.NewRequest(http.MethodPost, baseURL(t)+"/api/v1/users/urls/import", strings.NewReader(apiImportBody))
	if err != nil {
		t.Fatal(err)
	}
	apiImportRequest.Header.Set("Content-Type", "application/json")
	apiImportRequest.Header.Set("Authorization", "Bearer "+apiToken)
	apiImportResponse, err := user.client.Do(apiImportRequest)
	if err != nil {
		t.Fatal(err)
	}
	apiImportResult, _ := io.ReadAll(apiImportResponse.Body)
	apiImportResponse.Body.Close()
	var apiImportEnvelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Success int `json:"success"`
		} `json:"data"`
	}
	decodeErr := json.Unmarshal(apiImportResult, &apiImportEnvelope)
	if decodeErr != nil || apiImportResponse.StatusCode != http.StatusOK || !apiImportEnvelope.OK || apiImportEnvelope.Data.Success != 1 {
		t.Errorf("JSON API import status=%d success=%d decode-error=%v", apiImportResponse.StatusCode, apiImportEnvelope.Data.Success, decodeErr)
	}
	jsonExport, err := user.client.Get(baseURL(t) + "/users/urls/export?format=json")
	if err != nil {
		t.Fatal(err)
	}
	jsonExportBody, _ := io.ReadAll(jsonExport.Body)
	jsonExport.Body.Close()
	if jsonExport.StatusCode != http.StatusOK || !strings.Contains(string(jsonExportBody), jsonCode) || !strings.Contains(string(jsonExportBody), apiCode) {
		t.Errorf("JSON export status=%d did not include all JSON-imported links", jsonExport.StatusCode)
	}
	csvExport, err := user.client.Get(baseURL(t) + "/users/urls/export?format=csv")
	if err != nil {
		t.Fatal(err)
	}
	csvExportBody, _ := io.ReadAll(csvExport.Body)
	csvExport.Body.Close()
	if csvExport.StatusCode != http.StatusOK || !strings.Contains(csvExport.Header.Get("Content-Type"), "text/csv") || !strings.Contains(string(csvExportBody), jsonCode) || !strings.Contains(string(csvExportBody), apiCode) {
		t.Errorf("CSV export status=%d content-type=%q did not include all JSON-imported links", csvExport.StatusCode, csvExport.Header.Get("Content-Type"))
	}
	pngRequest, _ := http.NewRequest(http.MethodGet, baseURL(t)+"/api/v1/qr/"+shortCode+"?format=png&size=256", nil)
	pngRequest.Header.Set("Authorization", "Bearer "+apiToken)
	pngResponse, err := user.client.Do(pngRequest)
	if err != nil {
		t.Fatal(err)
	}
	png, readErr := io.ReadAll(pngResponse.Body)
	pngResponse.Body.Close()
	if readErr != nil || pngResponse.StatusCode != http.StatusOK || !strings.Contains(pngResponse.Header.Get("Content-Type"), "image/png") || len(png) < 8 || !bytes.Equal(png[:8], []byte{137, 80, 78, 71, 13, 10, 26, 10}) {
		t.Errorf("PNG QR response status=%d content-type=%q error=%v", pngResponse.StatusCode, pngResponse.Header.Get("Content-Type"), readErr)
	}
	qrRequest, _ := http.NewRequest(http.MethodGet, baseURL(t)+"/api/v1/qr/"+shortCode+"?format=svg", nil)
	qrRequest.Header.Set("Authorization", "Bearer "+apiToken)
	response, err = user.client.Do(qrRequest)
	if err != nil {
		t.Fatal(err)
	}
	qr, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK || !strings.Contains(response.Header.Get("Content-Type"), "image/svg+xml") || !strings.Contains(string(qr), "<svg") {
		t.Errorf("SVG QR response status=%d content-type=%q error=%v", response.StatusCode, response.Header.Get("Content-Type"), readErr)
	}
}

func TestTier1ProtectedExpiredAndTargetedShortLinks(t *testing.T) {
	user := testUser(t)
	document, csrf := dashboard(t, user)
	if !strings.Contains(document, `id="create-form"`) {
		t.Fatal("dashboard does not render the native link form")
	}
	client := *user.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.PostForm(baseURL(t)+"/urls", url.Values{
		"csrf_token": {csrf}, "long_url": {"https://example.test/e2e-protected"}, "custom_code": {"e2eprotect"}, "password": {"short-link-secret"},
	})
	if err != nil || response.StatusCode != http.StatusSeeOther {
		t.Fatalf("create password link status=%v error=%v", response, err)
	}
	response.Body.Close()
	response, err = client.Get(baseURL(t) + "/e2eprotect")
	if err != nil {
		t.Fatal(err)
	}
	locked, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(locked), "Password Required") {
		location, _ := response.Location()
		t.Fatalf("protected link was not gated: status=%d location=%v", response.StatusCode, location)
	}
	response, err = client.PostForm(baseURL(t)+"/e2eprotect", url.Values{"password": {"wrong-password"}})
	if err != nil {
		t.Fatal(err)
	}
	wrongPassword, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(wrongPassword), "Incorrect password") {
		t.Error("wrong link password did not render the generic unlock error")
	}
	response, err = client.PostForm(baseURL(t)+"/e2eprotect", url.Values{"password": {"short-link-secret"}})
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	location, _ := response.Location()
	if response.StatusCode != http.StatusFound || location == nil || location.String() != "https://example.test/e2e-protected" {
		t.Errorf("correct link password response=%d location=%v", response.StatusCode, location)
	}
	optionsCode := createWithoutJavaScript(t, user, "https://example.test/e2e-options")
	manageURL := baseURL(t) + "/users/urls/" + optionsCode
	management, err := user.client.Get(manageURL)
	if err != nil {
		t.Fatal(err)
	}
	manageHTML, _ := io.ReadAll(management.Body)
	management.Body.Close()
	manageCSRF := csrfToken(t, string(manageHTML))
	updated, err := user.client.PostForm(manageURL, url.Values{
		"csrf_token": {manageCSRF}, "action": {"update"}, "long_url": {"https://example.test/e2e-options"}, "title": {"E2E targeted link"},
		"visibility": {"private"}, "utm_source": {"e2e"}, "geo_mode": {"allow"}, "geo_countries": {"US"},
		"mobile_url": {"https://mobile.example.test/"}, "tablet_url": {"https://tablet.example.test/"}, "desktop_url": {"https://desktop.example.test/"},
	})
	if err != nil {
		t.Fatal(err)
	}
	updatedHTML, _ := io.ReadAll(updated.Body)
	updated.Body.Close()
	if updated.StatusCode != http.StatusOK {
		t.Fatalf("update link options status = %d", updated.StatusCode)
	}
	for _, expected := range []string{"E2E targeted link", "private", "e2e", "US", "mobile.example.test", "tablet.example.test", "desktop.example.test"} {
		if !strings.Contains(string(updatedHTML), expected) {
			t.Errorf("updated management page missing %q", expected)
		}
	}
	request, _ := http.NewRequest(http.MethodGet, baseURL(t)+"/"+optionsCode, nil)
	request.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148")
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	location, _ = response.Location()
	if response.StatusCode != http.StatusFound || location == nil || location.Host != "mobile.example.test" || location.Query().Get("utm_source") != "e2e" {
		t.Errorf("mobile and UTM targeting status=%d destination=%v", response.StatusCode, location)
	}
	expiredCode := createWithoutJavaScript(t, user, "https://example.test/e2e-expired")
	manageURL = baseURL(t) + "/users/urls/" + expiredCode
	management, err = user.client.Get(manageURL)
	if err != nil {
		t.Fatal(err)
	}
	manageHTML, _ = io.ReadAll(management.Body)
	management.Body.Close()
	manageCSRF = csrfToken(t, string(manageHTML))
	response, err = user.client.PostForm(manageURL, url.Values{
		"csrf_token": {manageCSRF}, "action": {"update"}, "expires_at": {"2000-01-01T00:00"},
	})
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	request, _ = http.NewRequest(http.MethodGet, baseURL(t)+"/"+expiredCode, nil)
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Errorf("expired short-link status = %d, want 404", response.StatusCode)
	}
}

func TestTier1OrganizationAndCustomDomainVerification(t *testing.T) {
	user := testUser(t)
	newOrg, err := user.client.Get(baseURL(t) + "/orgs/new")
	if err != nil {
		t.Fatal(err)
	}
	newOrgHTML, _ := io.ReadAll(newOrg.Body)
	newOrg.Body.Close()
	if newOrg.StatusCode != http.StatusOK || !strings.Contains(string(newOrgHTML), `name="slug"`) {
		t.Fatalf("organization create page status=%d", newOrg.StatusCode)
	}
	csrf := csrfToken(t, string(newOrgHTML))
	orgResponse, err := user.client.PostForm(baseURL(t)+"/orgs/", url.Values{
		"csrf_token": {csrf}, "name": {"E2E Organization"}, "slug": {fmt.Sprintf("e2e-%d", time.Now().UnixNano())},
	})
	if err != nil {
		t.Fatal(err)
	}
	orgHTML, _ := io.ReadAll(orgResponse.Body)
	orgResponse.Body.Close()
	if orgResponse.StatusCode != http.StatusOK || !strings.Contains(string(orgHTML), "Organization") {
		t.Fatalf("organization create flow status=%d url=%s", orgResponse.StatusCode, orgResponse.Request.URL)
	}
	for _, path := range []string{"/orgs", "/users/domains"} {
		response, err := user.client.Get(baseURL(t) + path)
		if err != nil {
			t.Errorf("GET %s: %v", path, err)
			continue
		}
		if response.StatusCode != http.StatusOK {
			t.Errorf("GET %s status = %d", path, response.StatusCode)
		}
		response.Body.Close()
	}
	csrf = csrfToken(t, string(newOrgHTML))
	domain := fmt.Sprintf("e2e-domain-%d.com", time.Now().UnixNano())
	requestBody, _ := json.Marshal(map[string]string{"domain": domain})
	apiToken := createUserAPIToken(t, user, "E2E domain verification")
	request, _ := http.NewRequest(http.MethodPost, baseURL(t)+"/api/v1/users/domains", strings.NewReader(string(requestBody)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+apiToken)
	domainResponse, err := user.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	domainBody, _ := io.ReadAll(domainResponse.Body)
	domainResponse.Body.Close()
	var domainEnvelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Domain struct {
				VerificationToken string `json:"verification_token"`
			} `json:"domain"`
		} `json:"data"`
	}
	decodeErr := json.Unmarshal(domainBody, &domainEnvelope)
	if domainResponse.StatusCode != http.StatusCreated || decodeErr != nil || !domainEnvelope.OK || domainEnvelope.Data.Domain.VerificationToken == "" {
		t.Fatalf("domain add response status=%d body=%s", domainResponse.StatusCode, domainBody)
	}
	verifyRequest, _ := http.NewRequest(http.MethodPost, baseURL(t)+"/api/v1/users/domains/"+url.PathEscape(domain)+"/verify", nil)
	verifyRequest.Header.Set("X-CSRF-Token", csrf)
	verifyRequest.Header.Set("Authorization", "Bearer "+apiToken)
	verifyResponse, err := user.client.Do(verifyRequest)
	if err != nil {
		t.Fatal(err)
	}
	verifyBody, _ := io.ReadAll(verifyResponse.Body)
	verifyResponse.Body.Close()
	if verifyResponse.StatusCode == http.StatusOK {
		t.Error("unconfigured .test DNS TXT record was unexpectedly accepted as domain ownership proof")
	}
	if len(verifyBody) == 0 {
		t.Error("domain verification failure did not explain the missing DNS proof")
	}
	sslRequest, _ := http.NewRequest(http.MethodGet, baseURL(t)+"/api/v1/users/domains/"+url.PathEscape(domain)+"/ssl", nil)
	sslRequest.Header.Set("Authorization", "Bearer "+apiToken)
	sslResponse, err := user.client.Do(sslRequest)
	if err != nil {
		t.Fatal(err)
	}
	sslBody, _ := io.ReadAll(sslResponse.Body)
	sslResponse.Body.Close()
	if sslResponse.StatusCode != http.StatusOK || !strings.Contains(string(sslBody), `"ssl"`) {
		t.Fatalf("domain SSL status response status=%d body=%s", sslResponse.StatusCode, sslBody)
	}
	sslConfigure, _ := http.NewRequest(http.MethodPost, baseURL(t)+"/api/v1/users/domains/"+url.PathEscape(domain)+"/ssl", strings.NewReader(`{"challenge":"auto"}`))
	sslConfigure.Header.Set("Content-Type", "application/json")
	sslConfigure.Header.Set("Authorization", "Bearer "+apiToken)
	sslConfigured, err := user.client.Do(sslConfigure)
	if err != nil {
		t.Fatal(err)
	}
	sslConfiguredBody, _ := io.ReadAll(sslConfigured.Body)
	sslConfigured.Body.Close()
	if sslConfigured.StatusCode != http.StatusOK || !strings.Contains(string(sslConfiguredBody), "automatic") {
		t.Fatalf("automatic domain SSL configuration status=%d body=%s", sslConfigured.StatusCode, sslConfiguredBody)
	}
}

func totpCode(secret string, at time.Time) (string, error) {
	secret = strings.ToUpper(strings.TrimRight(strings.TrimSpace(secret), "="))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		return "", err
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(at.Unix()/30))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	digest := mac.Sum(nil)
	index := digest[len(digest)-1] & 0x0f
	value := binary.BigEndian.Uint32(digest[index:index+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1000000), nil
}

func TestTier1TOTPEnrollmentLoginAndSingleUseRecovery(t *testing.T) {
	user := testUser(t)
	securityPage, err := user.client.Get(baseURL(t) + "/users/security/2fa")
	if err != nil {
		t.Fatal(err)
	}
	securityHTML, _ := io.ReadAll(securityPage.Body)
	securityPage.Body.Close()
	if securityPage.StatusCode != http.StatusOK {
		t.Fatalf("2FA page status=%d", securityPage.StatusCode)
	}
	csrf := csrfToken(t, string(securityHTML))
	enroll, err := user.client.PostForm(baseURL(t)+"/users/security/2fa/start", url.Values{
		"csrf_token": {csrf}, "current_password": {testPassword},
	})
	if err != nil {
		t.Fatal(err)
	}
	enrollHTML, _ := io.ReadAll(enroll.Body)
	enroll.Body.Close()
	secretMatch := regexp.MustCompile(`<code id="totp-secret"[^>]*>([^<]+)</code>`).FindStringSubmatch(string(enrollHTML))
	if enroll.StatusCode != http.StatusOK || len(secretMatch) != 2 {
		t.Fatalf("TOTP enrollment did not render the manual secret (status %d)", enroll.StatusCode)
	}
	if !strings.Contains(string(enrollHTML), `id="totp-secret" class="copy-value`) || !strings.Contains(string(enrollHTML), `data-js-copy aria-controls="totp-secret"`) || strings.Contains(string(enrollHTML), `data-copy="totp-secret"`) {
		t.Fatal("TOTP secret copy control does not read the credential from its visible copy-value")
	}
	code, err := totpCode(secretMatch[1], time.Now())
	if err != nil {
		t.Fatalf("decode generated TOTP secret: %v", err)
	}
	verify, err := user.client.PostForm(baseURL(t)+"/users/security/2fa/verify", url.Values{
		"csrf_token": {csrf}, "code": {code},
	})
	if err != nil {
		t.Fatal(err)
	}
	recoveryHTML, _ := io.ReadAll(verify.Body)
	verify.Body.Close()
	keys := regexp.MustCompile(`<code id="key-[0-9]+"[^>]*>[0-9]+\. ([a-f0-9]{8}-[a-f0-9]{4})</code>`).FindAllStringSubmatch(string(recoveryHTML), -1)
	if verify.StatusCode != http.StatusOK || len(keys) != 10 || !strings.Contains(string(recoveryHTML), "will not be shown again") {
		t.Fatalf("TOTP activation did not display ten one-time recovery keys (status %d, count %d)", verify.StatusCode, len(keys))
	}
	if !strings.Contains(string(recoveryHTML), `id="copy-keys-btn" data-js-copy aria-controls="recovery-keys-list"`) || !strings.Contains(string(recoveryHTML), `data-js-download-text aria-controls="recovery-keys-list"`) || strings.Contains(string(recoveryHTML), `id="recovery-keys-data"`) {
		t.Fatal("recovery-key page must expose Copy All and Download controls over visible keys without a hidden credential copy")
	}
	acknowledgement := regexp.MustCompile(`<input type="hidden" name="acknowledgement_id" value="([^"]+)"`).FindStringSubmatch(string(recoveryHTML))
	if len(acknowledgement) != 2 {
		t.Fatal("TOTP recovery page omitted its one-time acknowledgement ID")
	}
	acknowledged, err := user.client.PostForm(baseURL(t)+"/users/security/recovery-keys/ack", url.Values{
		"csrf_token": {csrf}, "acknowledged": {"true"}, "acknowledgement_id": {acknowledgement[1]},
	})
	if err != nil {
		t.Fatal(err)
	}
	acknowledged.Body.Close()
	if acknowledged.StatusCode != http.StatusOK || acknowledged.Request.URL.Path != "/users/security" {
		t.Fatalf("TOTP recovery-key acknowledgment status=%d final path=%q", acknowledged.StatusCode, acknowledged.Request.URL.Path)
	}
	status, err := user.client.Get(baseURL(t) + "/users/security/2fa")
	if err != nil {
		t.Fatal(err)
	}
	statusHTML, _ := io.ReadAll(status.Body)
	status.Body.Close()
	if !strings.Contains(string(statusHTML), `id="totp-status-title"`) || !strings.Contains(string(statusHTML), `class="status status-ok"`) {
		t.Fatal("TOTP settings page did not show the enabled state")
	}

	loginJar, _ := cookiejar.New(nil)
	loginClient := &http.Client{Jar: loginJar, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	loginPage, err := loginClient.Get(baseURL(t) + "/server/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	loginPageBody, _ := io.ReadAll(loginPage.Body)
	loginPage.Body.Close()
	loginCSRF := csrfToken(t, string(loginPageBody))
	loginResponse, err := postSameOriginForm(t, loginClient, "/server/auth/login", url.Values{"csrf_token": {loginCSRF}, "identifier": {user.username}, "password": {testPassword}})
	if err != nil {
		t.Fatal(err)
	}
	loginResponse.Body.Close()
	if loginResponse.StatusCode != http.StatusSeeOther || loginResponse.Header.Get("Location") != "/server/auth/2fa" {
		t.Fatalf("TOTP login challenge status=%d location=%q", loginResponse.StatusCode, loginResponse.Header.Get("Location"))
	}
	challengePage, err := loginClient.Get(baseURL(t) + "/server/auth/2fa")
	if err != nil {
		t.Fatal(err)
	}
	challengeBody, err := io.ReadAll(challengePage.Body)
	challengePage.Body.Close()
	if err != nil || challengePage.StatusCode != http.StatusOK {
		t.Fatalf("2FA challenge page status=%d, error=%v", challengePage.StatusCode, err)
	}
	challengeCSRF := csrfToken(t, string(challengeBody))
	challengePartial := hiddenInputValue(t, string(challengeBody), "partial_token")
	totpLoginCode, err := totpCode(secretMatch[1], time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verifyLogin, err := postSameOriginForm(t, loginClient, "/server/auth/2fa", url.Values{"csrf_token": {challengeCSRF}, "partial_token": {challengePartial}, "code": {totpLoginCode}})
	if err != nil {
		t.Fatal(err)
	}
	verifyLogin.Body.Close()
	if verifyLogin.StatusCode != http.StatusSeeOther || verifyLogin.Header.Get("Location") != "/users/dashboard" {
		t.Fatalf("valid TOTP login status=%d location=%q", verifyLogin.StatusCode, verifyLogin.Header.Get("Location"))
	}
	profile, err := loginClient.Get(baseURL(t) + "/users/profile")
	if err != nil {
		t.Fatal(err)
	}
	profile.Body.Close()
	if profile.StatusCode != http.StatusOK {
		t.Fatalf("profile after TOTP login status=%d", profile.StatusCode)
	}

	recoveryJar, _ := cookiejar.New(nil)
	recoveryClient := &http.Client{Jar: recoveryJar, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	recoveryLoginPage, err := recoveryClient.Get(baseURL(t) + "/server/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	recoveryLoginPageBody, _ := io.ReadAll(recoveryLoginPage.Body)
	recoveryLoginPage.Body.Close()
	recoveryCSRF := csrfToken(t, string(recoveryLoginPageBody))
	pending, err := postSameOriginForm(t, recoveryClient, "/server/auth/login", url.Values{"csrf_token": {recoveryCSRF}, "identifier": {user.username}, "password": {testPassword}})
	if err != nil {
		t.Fatal(err)
	}
	pending.Body.Close()
	recoveryPage, err := recoveryClient.Get(baseURL(t) + "/server/auth/2fa")
	if err != nil {
		t.Fatal(err)
	}
	recoveryPageBody, err := io.ReadAll(recoveryPage.Body)
	recoveryPage.Body.Close()
	if err != nil || recoveryPage.StatusCode != http.StatusOK {
		t.Fatalf("recovery 2FA page status=%d, error=%v", recoveryPage.StatusCode, err)
	}
	recoveryCSRF = csrfToken(t, string(recoveryPageBody))
	recoveryPartial := hiddenInputValue(t, string(recoveryPageBody), "partial_token")
	getRecovery, err := recoveryClient.Get(baseURL(t) + "/server/auth/recovery/use")
	if err != nil {
		t.Fatal(err)
	}
	getRecovery.Body.Close()
	if getRecovery.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET recovery submission returned %d, want 405", getRecovery.StatusCode)
	}
	recoveryResponse, err := postSameOriginForm(t, recoveryClient, "/server/auth/recovery/use", url.Values{"csrf_token": {recoveryCSRF}, "partial_token": {recoveryPartial}, "recovery_key": {keys[0][1]}})
	if err != nil {
		t.Fatal(err)
	}
	recoveryResponse.Body.Close()
	if recoveryResponse.StatusCode != http.StatusSeeOther || recoveryResponse.Header.Get("Location") != "/users/security?recovery=1" {
		t.Fatalf("valid recovery key did not complete sign-in (status %d, location %q)", recoveryResponse.StatusCode, recoveryResponse.Header.Get("Location"))
	}
	replay, err := postSameOriginForm(t, recoveryClient, "/server/auth/recovery/use", url.Values{"csrf_token": {recoveryCSRF}, "partial_token": {recoveryPartial}, "recovery_key": {keys[0][1]}})
	if err != nil {
		t.Fatal(err)
	}
	replay.Body.Close()
	if replay.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed recovery key status=%d, want unauthorized", replay.StatusCode)
	}
}

func TestTier2NoJavaScriptTOTPEnrollment(t *testing.T) {
	user := testUser(t)
	ctx, cancel := remoteBrowser(t, true)
	defer cancel()
	setBrowserSession(t, ctx, user)
	acceptBrowserConsent(t, ctx, "/users/security/2fa")
	var secret, page string
	var codeFormValid bool
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/users/security/2fa"),
		chromedp.SendKeys(`#password`, testPassword),
		chromedp.Click(`form[action="/users/security/2fa/start"] button[type="submit"]`),
		chromedp.WaitVisible(`#totp-secret`),
		capture(chromedp.Text(`#totp-secret`), &secret),
	); err != nil {
		t.Fatalf("no-JS TOTP setup step: %v", err)
	}
	code, err := totpCode(secret, time.Now())
	if err != nil {
		t.Fatalf("compute no-JS TOTP verification code: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.SendKeys(`#code`, code),
		capture(chromedp.Evaluate[bool](`(() => { const input = document.querySelector("#code"); return !!input && input.value.length === 6 && input.checkValidity(); })()`), &codeFormValid),
	); err != nil {
		t.Fatalf("enter no-JS TOTP verification code: %v", err)
	}
	if !codeFormValid {
		t.Fatal("no-JS TOTP code form failed native browser validation before submit")
	}
	verificationCtx, cancelVerification := context.WithTimeout(ctx, 20*time.Second)
	defer cancelVerification()
	if err := chromedp.Do(verificationCtx,
		chromedp.KeyEvent("\r"),
		chromedp.WaitVisible(`#recovery-keys-list`),
		capture(chromedp.OuterHTML("html"), &page),
	); err != nil {
		var document string
		_ = chromedp.Do(ctx, capture(chromedp.OuterHTML("html"), &document))
		var ids, actions []string
		for _, match := range regexp.MustCompile(`\bid="([^"]+)"`).FindAllStringSubmatch(document, -1) {
			ids = append(ids, match[1])
		}
		for _, match := range regexp.MustCompile(`<form\b[^>]*\baction="([^"]*)"`).FindAllStringSubmatch(document, -1) {
			actions = append(actions, match[1])
		}
		t.Fatalf("no-JS TOTP verification form: %v (page ids: %s; form actions: %s)", err, strings.Join(ids, ","), strings.Join(actions, ","))
	}
	if !strings.Contains(page, "Save your recovery keys") || len(regexp.MustCompile(`id="key-[0-9]+"`).FindAllString(page, -1)) != 10 {
		t.Fatal("no-JS TOTP activation did not render ten one-time recovery keys")
	}
	if regexp.MustCompile(`id="continue-btn"[^>]*disabled`).MatchString(page) {
		t.Error("no-JS recovery confirmation button is disabled before confirmation")
	}
	if err := chromedp.Do(ctx,
		chromedp.Click(`#confirmed`),
		chromedp.Click(`#continue-btn`),
		chromedp.WaitVisible(`#security-totp-title`),
	); err != nil {
		t.Fatalf("no-JS recovery-key acknowledgment: %v", err)
	}
	location, err := chromedp.Run(ctx, chromedp.Location())
	if err != nil {
		t.Fatalf("read no-JS recovery-key acknowledgment location: %v", err)
	}
	if !strings.HasPrefix(location, baseURL(t)+"/users/security") {
		t.Errorf("native recovery-key confirmation location=%q", location)
	}
}

func TestTier2RecoveryKeyCopyAndDownloadUseVisibleValues(t *testing.T) {
	user := testUser(t)
	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	setBrowserSession(t, ctx, user)
	acceptBrowserConsent(t, ctx, "/users/security/2fa")
	var secret string
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/users/security/2fa"),
		chromedp.SendKeys(`#password`, testPassword),
		chromedp.Click(`form[action="/users/security/2fa/start"] button[type="submit"]`),
		chromedp.WaitVisible(`#totp-secret`),
		capture(chromedp.Text(`#totp-secret`), &secret),
	); err != nil {
		t.Fatalf("open TOTP enrollment: %v", err)
	}
	code, err := totpCode(secret, time.Now())
	if err != nil {
		t.Fatalf("compute TOTP enrollment code: %v", err)
	}
	var codeValid bool
	if err := chromedp.Do(ctx,
		chromedp.WaitVisible(`#code`),
		chromedp.SendKeys(`#code`, code),
		capture(chromedp.Evaluate[bool](`document.querySelector('#code').validity.valid`), &codeValid),
		chromedp.KeyEvent("\r"),
	); err != nil {
		t.Fatalf("submit TOTP verification: %v", err)
	}
	if !codeValid {
		t.Fatal("TOTP verification form was not valid before keyboard submission")
	}
	showKeysCtx, cancelShowKeys := context.WithTimeout(ctx, 15*time.Second)
	_, err = chromedp.Run(showKeysCtx, chromedp.WaitVisible(`#recovery-keys-list .copy-value`))
	cancelShowKeys()
	if err != nil {
		var pageState string
		_, diagnosticErr := chromedp.Run(ctx, capture(chromedp.Evaluate[string](`(() => { const code = document.querySelector('#code'); const form = code && code.form; return JSON.stringify({path:location.pathname,title:document.title,hasRecoveryList:!!document.querySelector("#recovery-keys-list"),recoveryValueCount:document.querySelectorAll("#recovery-keys-list .copy-value").length,hasVerifyForm:!!document.querySelector("#verify-totp-title"),hasEnabledStatus:!!document.querySelector("#totp-status-title"),hasError:!!document.querySelector("main .alert-error"),codeLength:code ? code.value.length : 0,codeValid:code ? code.validity.valid : false,formValid:form ? form.checkValidity() : false,formSubmitting:form ? Boolean(form.dataset.submitting) : false}) })()`), &pageState))
		if diagnosticErr != nil {
			pageState = "unavailable"
		}
		t.Fatalf("show one-time recovery keys: %v (page state: %s)", err, pageState)
	}
	var selectable bool
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[bool](`getComputedStyle(document.querySelector("#recovery-keys-list .copy-value")).userSelect === "all"`), &selectable)); err != nil || !selectable {
		t.Fatal("recovery-key values must be selectable as a whole")
	}
	var expected string
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[string](`Array.from(document.querySelectorAll("#recovery-keys-list .copy-value")).map(el => el.textContent.trim()).join("\n")`), &expected)); err != nil || expected == "" {
		t.Fatalf("read visible recovery keys: %v", err)
	}
	stubBrowserClipboard := `(() => { Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: value => { window.__copiedRecoveryKeys = value; return Promise.resolve(); } } }); URL.createObjectURL = blob => { blob.text().then(value => { window.__downloadedRecoveryKeys = value; }); return "blob:recovery-test"; }; URL.revokeObjectURL = () => {}; return true; })()`
	var clipboardReady bool
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[bool](stubBrowserClipboard), &clipboardReady)); err != nil || !clipboardReady {
		t.Fatalf("prepare browser clipboard and download capture: %v", err)
	}
	var copied, downloaded string
	var copiedReady, copyFeedbackReady, copyFeedbackValid bool
	if err := chromedp.Do(ctx,
		chromedp.Click(`#copy-keys-btn`),
		capture(chromedp.Poll[bool](`window.__copiedRecoveryKeys !== undefined`), &copiedReady),
		capture(chromedp.Evaluate[string](`window.__copiedRecoveryKeys`), &copied),
		capture(chromedp.Poll[bool](`document.querySelector("#copy-keys-btn").classList.contains("is-copied")`), &copyFeedbackReady),
		capture(chromedp.Evaluate[bool](`(() => { const button = document.querySelector("#copy-keys-btn"); return button.querySelector(".copy-icon").textContent === "✓" && button.querySelector(".copy-text").textContent === button.dataset.copiedLabel; })()`), &copyFeedbackValid),
	); err != nil {
		t.Fatalf("copy visible recovery keys: %v", err)
	}
	if !copiedReady || copied != expected {
		t.Fatal("Copy All did not copy exactly the visible recovery-key text")
	}
	if !copyFeedbackReady || !copyFeedbackValid {
		t.Fatal("Copy All must show the translated success label and checkmark with the .is-copied state")
	}
	var downloadedReady bool
	if err := chromedp.Do(ctx,
		chromedp.Click(`#download-keys-btn`),
		capture(chromedp.Poll[bool](`window.__downloadedRecoveryKeys !== undefined`), &downloadedReady),
		capture(chromedp.Evaluate[string](`window.__downloadedRecoveryKeys`), &downloaded),
	); err != nil {
		t.Fatalf("download visible recovery keys: %v", err)
	}
	if !downloadedReady || downloaded != expected+"\n" {
		t.Fatal("Download as TXT did not contain exactly the visible recovery-key text")
	}
}

func TestTier2UserTOTPAPIEnrollmentRequiresRecoveryAcknowledgment(t *testing.T) {
	user := testUser(t)
	token := createUserAPIToken(t, user, "E2E TOTP enrollment")
	start, payload := sessionJSON(t, user, token, http.MethodPost, "/api/v1/users/security/2fa/start", `{"current_password":"`+testPassword+`"}`)
	if start.StatusCode != http.StatusOK {
		t.Fatalf("TOTP API start status=%d body=%s", start.StatusCode, payload)
	}
	var setup struct {
		Data struct {
			Secret string `json:"secret"`
			QRCode string `json:"qr_code"`
		} `json:"data"`
	}
	if err := json.Unmarshal(payload, &setup); err != nil {
		t.Fatal(err)
	}
	if setup.Data.Secret == "" || setup.Data.QRCode == "" {
		t.Fatal("TOTP API start omitted the secret or QR image")
	}
	code, err := totpCode(setup.Data.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verify, payload := sessionJSON(t, user, token, http.MethodPost, "/api/v1/users/security/2fa/verify", `{"code":"`+code+`"}`)
	if verify.StatusCode != http.StatusOK {
		t.Fatalf("TOTP API verify status=%d body=%s", verify.StatusCode, payload)
	}
	var recovery struct {
		Data struct {
			TOTPEnabled       bool     `json:"totp_enabled"`
			RecoveryKeys      []string `json:"recovery_keys"`
			AcknowledgementID string   `json:"acknowledgement_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(payload, &recovery); err != nil {
		t.Fatal(err)
	}
	if recovery.Data.TOTPEnabled || len(recovery.Data.RecoveryKeys) != 10 || recovery.Data.AcknowledgementID == "" {
		t.Fatalf("before acknowledgment: totp_enabled=%t recovery_keys=%d acknowledgement_id=%t", recovery.Data.TOTPEnabled, len(recovery.Data.RecoveryKeys), recovery.Data.AcknowledgementID != "")
	}
	ackBody, err := json.Marshal(map[string]any{"acknowledgement_id": recovery.Data.AcknowledgementID, "acknowledged": true})
	if err != nil {
		t.Fatal(err)
	}
	ack, payload := sessionJSON(t, user, token, http.MethodPost, "/api/v1/users/security/recovery-keys/ack", string(ackBody))
	if ack.StatusCode != http.StatusOK {
		t.Fatalf("TOTP API acknowledgment status=%d body=%s", ack.StatusCode, payload)
	}
}

func createUserAPIToken(t *testing.T, user createdUser, name string) string {
	t.Helper()
	page, err := user.client.Get(baseURL(t) + "/users/tokens")
	if err != nil {
		t.Fatal(err)
	}
	document, _ := io.ReadAll(page.Body)
	page.Body.Close()
	if page.StatusCode != http.StatusOK {
		t.Fatalf("API token management page status=%d", page.StatusCode)
	}
	tokenPageCSRF := csrfToken(t, string(document))
	created, err := user.client.PostForm(baseURL(t)+"/users/tokens", url.Values{
		"csrf_token": {tokenPageCSRF}, "action": {"create"}, "token_name": {name}, "expires_in": {"0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	createdHTML, _ := io.ReadAll(created.Body)
	created.Body.Close()
	match := regexp.MustCompile(`<code[^>]*id="new-token"[^>]*>([^<]+)</code>`).FindStringSubmatch(string(createdHTML))
	if created.StatusCode != http.StatusOK || len(match) != 2 || !strings.HasPrefix(match[1], "usr_") {
		t.Fatalf("creating user API token did not render a one-time usr_ token (status %d)", created.StatusCode)
	}
	return html.UnescapeString(match[1])
}

func sessionJSON(t *testing.T, user createdUser, token, method, route, payload string) (*http.Response, []byte) {
	t.Helper()
	request, err := http.NewRequest(method, baseURL(t)+route, strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := user.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatalf("read %s response: %v", route, err)
	}
	return response, body
}

func TestTier1OrganizationInvitePrivacyRoleAndOwnershipTransfer(t *testing.T) {
	owner := testUser(t)
	member := testUser(t)
	ownerToken := createUserAPIToken(t, owner, "E2E organization owner")
	memberToken := createUserAPIToken(t, member, "E2E organization member")
	slug := fmt.Sprintf("e2e-%d", time.Now().UnixNano())
	created, body := sessionJSON(t, owner, ownerToken, http.MethodPost, "/api/v1/orgs", fmt.Sprintf(`{"name":"E2E Team","slug":%q}`, slug))
	if created.StatusCode != http.StatusCreated {
		t.Fatalf("create organization status=%d body=%s", created.StatusCode, body)
	}
	var createEnvelope struct {
		Data struct {
			Organization struct {
				ID int64 `json:"ID"`
			} `json:"organization"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &createEnvelope); err != nil || createEnvelope.Data.Organization.ID == 0 {
		t.Fatalf("created organization response lacked its ID: decode_error=%v body=%s", err, body)
	}

	inviteResponse, inviteBody := sessionJSON(t, owner, ownerToken, http.MethodPost, "/api/v1/orgs/"+slug+"/invites", fmt.Sprintf(`{"email":%q,"role":"admin"}`, member.username+"@example.test"))
	if inviteResponse.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(inviteBody), "INVITE_DELIVERY_UNAVAILABLE") {
		t.Fatalf("undelivered organization invite status=%d body=%s", inviteResponse.StatusCode, inviteBody)
	}
	if strings.Contains(string(inviteBody), `"token"`) || strings.Contains(string(inviteBody), `"accept_url"`) {
		t.Fatalf("organization invite response exposed its one-time token: %s", inviteBody)
	}
	var undeliveredInviteCount int
	if err := fixtureStore.UsersDB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM invites WHERE org_id = ? AND email = ?`, createEnvelope.Data.Organization.ID, member.username+"@example.test").Scan(&undeliveredInviteCount); err != nil || undeliveredInviteCount != 0 {
		t.Fatalf("undelivered organization invite count=%d err=%v, want zero", undeliveredInviteCount, err)
	}
	var memberID int64
	if err := fixtureStore.UsersDB.QueryRowContext(context.Background(), `SELECT id FROM users WHERE username=?`, member.username).Scan(&memberID); err != nil {
		t.Fatalf("lookup direct-add member ID: %v", err)
	}
	directAdd, directAddBody := sessionJSON(t, owner, ownerToken, http.MethodPost, "/api/v1/orgs/"+slug+"/members", fmt.Sprintf(`{"user_id":%d,"role":"admin"}`, memberID))
	if directAdd.StatusCode != http.StatusCreated {
		t.Fatalf("add organization member status=%d body=%s", directAdd.StatusCode, directAddBody)
	}

	membersResponse, membersBody := sessionJSON(t, owner, ownerToken, http.MethodGet, "/api/v1/orgs/"+slug+"/members", "")
	if membersResponse.StatusCode != http.StatusOK {
		t.Fatalf("organization member list status=%d body=%s", membersResponse.StatusCode, membersBody)
	}
	var membersEnvelope struct {
		Data struct {
			Members []struct {
				UserID int64  `json:"user_id"`
				Role   string `json:"role"`
			} `json:"members"`
		} `json:"data"`
	}
	if err := json.Unmarshal(membersBody, &membersEnvelope); err != nil {
		t.Fatalf("decode organization members: %v", err)
	}
	var foundMemberID int64
	for _, entry := range membersEnvelope.Data.Members {
		if entry.Role == "admin" && entry.UserID == memberID {
			foundMemberID = entry.UserID
		}
	}
	if foundMemberID == 0 {
		t.Fatalf("directly added user is not an admin member: %s", membersBody)
	}
	for _, role := range []string{"member", "admin"} {
		membersPage, err := owner.client.Get(baseURL(t) + "/orgs/" + slug + "/members")
		if err != nil {
			t.Fatal(err)
		}
		membersHTML, _ := io.ReadAll(membersPage.Body)
		membersPage.Body.Close()
		if membersPage.StatusCode != http.StatusOK {
			t.Fatalf("organization members page status=%d", membersPage.StatusCode)
		}
		roleChange, err := owner.client.PostForm(baseURL(t)+"/orgs/"+slug+"/members", url.Values{
			"csrf_token": {csrfToken(t, string(membersHTML))}, "action": {"change_role"}, "user_id": {strconv.FormatInt(memberID, 10)}, "role": {role},
		})
		if err != nil {
			t.Fatal(err)
		}
		roleHTML, _ := io.ReadAll(roleChange.Body)
		roleChange.Body.Close()
		if roleChange.StatusCode != http.StatusOK || !strings.Contains(string(roleHTML), "Role updated") {
			t.Fatalf("change organization member role to %s status=%d", role, roleChange.StatusCode)
		}
	}

	transfer, transferBody := sessionJSON(t, owner, ownerToken, http.MethodPost, "/api/v1/orgs/"+slug+"/transfer", fmt.Sprintf(`{"new_owner_id":%d}`, memberID))
	if transfer.StatusCode != http.StatusOK || !strings.Contains(string(transferBody), "Ownership transferred") {
		t.Fatalf("transfer organization ownership status=%d body=%s", transfer.StatusCode, transferBody)
	}
	orgResponse, orgBody := sessionJSON(t, member, memberToken, http.MethodGet, "/api/v1/orgs/"+slug, "")
	var transferredOrg struct {
		Data struct {
			OwnerID int64 `json:"owner_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(orgBody, &transferredOrg); orgResponse.StatusCode != http.StatusOK || err != nil || transferredOrg.Data.OwnerID != memberID {
		t.Fatalf("transferred owner could not read its organization (status %d): %s", orgResponse.StatusCode, orgBody)
	}
	auditPage, err := member.client.Get(baseURL(t) + "/orgs/" + slug + "/security/audit")
	if err != nil {
		t.Fatal(err)
	}
	auditHTML, _ := io.ReadAll(auditPage.Body)
	auditPage.Body.Close()
	if auditPage.StatusCode != http.StatusOK || !strings.Contains(string(auditHTML), "Audit") {
		t.Errorf("organization audit page contract status=%d", auditPage.StatusCode)
	}
	auditExportRequest, _ := http.NewRequest(http.MethodPost, baseURL(t)+"/api/v1/orgs/"+slug+"/security/audit/export", strings.NewReader(`{"format":"json"}`))
	auditExportRequest.Header.Set("Content-Type", "application/json")
	auditExportRequest.Header.Set("Authorization", "Bearer "+memberToken)
	auditExport, err := member.client.Do(auditExportRequest)
	if err != nil {
		t.Fatal(err)
	}
	auditExportBody, _ := io.ReadAll(auditExport.Body)
	auditExport.Body.Close()
	var exportEnvelope struct {
		Data struct {
			ExportID    string `json:"export_id"`
			DownloadURL string `json:"download_url"`
		} `json:"data"`
	}
	if auditExport.StatusCode != http.StatusAccepted || json.Unmarshal(auditExportBody, &exportEnvelope) != nil || exportEnvelope.Data.ExportID == "" || exportEnvelope.Data.DownloadURL == "" {
		t.Errorf("organization audit export request status=%d body=%s", auditExport.StatusCode, auditExportBody)
	} else {
		download, downloadBody := sessionJSON(t, member, memberToken, http.MethodGet, exportEnvelope.Data.DownloadURL, "")
		if download.StatusCode != http.StatusOK || !strings.Contains(download.Header.Get("Content-Disposition"), "attachment") || len(downloadBody) == 0 {
			t.Errorf("organization audit export download status=%d disposition=%q", download.StatusCode, download.Header.Get("Content-Disposition"))
		}
	}
}

func TestTier1PasskeyRegistrationCeremonyStarts(t *testing.T) {
	user := testUser(t)
	page, err := user.client.Get(baseURL(t) + "/users/security/passkeys")
	if err != nil {
		t.Fatal(err)
	}
	pageBody, _ := io.ReadAll(page.Body)
	page.Body.Close()
	if page.StatusCode != http.StatusOK || !strings.Contains(string(pageBody), `id="register-btn"`) || !strings.Contains(string(pageBody), `id="passkey-current-password"`) || !strings.Contains(string(pageBody), `data-js-download-text aria-controls="passkey-recovery-values"`) || !strings.Contains(string(pageBody), `data-js-copy aria-controls="passkey-recovery-values"`) {
		t.Fatalf("passkey management page status=%d", page.StatusCode)
	}
	beginRequest, _ := http.NewRequest(http.MethodPost, baseURL(t)+"/users/security/passkeys/registration/start", strings.NewReader(fmt.Sprintf(`{"current_password":%q}`, testPassword)))
	beginRequest.Header.Set("Content-Type", "application/json")
	beginRequest.Header.Set("X-CSRF-Token", user.csrf.Value)
	response, err := user.client.Do(beginRequest)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	var ceremony struct {
		Data struct {
			Options struct {
				Challenge string `json:"challenge"`
			} `json:"options"`
			ChallengeID string `json:"challenge_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &ceremony); err != nil {
		t.Fatalf("decode passkey registration response: %v: %s", err, body)
	}
	if response.StatusCode != http.StatusOK || ceremony.Data.Options.Challenge == "" || ceremony.Data.ChallengeID == "" {
		t.Fatalf("passkey registration ceremony did not return WebAuthn creation options (status %d): %s", response.StatusCode, body)
	}
	finishRequest, _ := http.NewRequest(http.MethodPost, baseURL(t)+"/users/security/passkeys/registration/complete", strings.NewReader(`{"challenge_id":"`+ceremony.Data.ChallengeID+`"}`))
	finishRequest.Header.Set("Content-Type", "application/json")
	finishRequest.Header.Set("X-CSRF-Token", user.csrf.Value)
	finish, err := user.client.Do(finishRequest)
	if err != nil {
		t.Fatal(err)
	}
	finishBody, _ := io.ReadAll(finish.Body)
	finish.Body.Close()
	if finish.StatusCode != http.StatusBadRequest {
		t.Fatalf("incomplete passkey assertion status=%d body=%s", finish.StatusCode, finishBody)
	}
}

func TestTier1PasskeyRegistrationAndAcknowledgement(t *testing.T) {
	user := testUser(t)
	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	setBrowserSession(t, ctx, user)
	if _, err := chromedp.Call(ctx, cdpwebauthn.Enable, cdpwebauthn.EnableParams{}); err != nil {
		t.Fatalf("enable virtual WebAuthn: %v", err)
	}
	authenticator, err := chromedp.Call(ctx, cdpwebauthn.AddVirtualAuthenticator, cdpwebauthn.AddVirtualAuthenticatorParams{
		Options: &cdpwebauthn.VirtualAuthenticatorOptions{
			Protocol: cdpwebauthn.AuthenticatorProtocolCtap2, Transport: cdpwebauthn.AuthenticatorTransportInternal,
			HasResidentKey: true, HasUserVerification: true, IsUserVerified: true,
			AutomaticPresenceSimulation: true,
		},
	})
	if err != nil {
		t.Fatalf("add virtual WebAuthn authenticator: %v", err)
	}
	defer func() {
		_, _ = chromedp.Call(ctx, cdpwebauthn.RemoveVirtualAuthenticator, cdpwebauthn.RemoveVirtualAuthenticatorParams{AuthenticatorID: authenticator.AuthenticatorID})
		_, _ = chromedp.Call(ctx, cdpwebauthn.Disable, cdp.Empty{})
	}()
	acceptBrowserConsent(t, ctx, "/users/security/passkeys")
	var registrationState string
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/users/security/passkeys"),
		chromedp.WaitVisible(`#passkey-current-password`),
		chromedp.SendKeys(`#passkey-current-password`, testPassword),
		chromedp.Click(`#register-btn`),
		waitForPasskeyRegistrationOutcome(`(() => { const recovery=document.querySelector('#passkey-recovery-keys h3'); const status=document.querySelector('#register-status'); return !!(recovery && !document.querySelector('#passkey-recovery-keys')?.hidden) || !!(status && !status.hidden && status.textContent.trim()); })()`),
		capture(chromedp.Evaluate[string](`JSON.stringify({status:document.querySelector('#register-status')?.textContent, recoveryHidden:document.querySelector('#passkey-recovery-keys')?.hidden, buttonDisabled:document.querySelector('#register-btn')?.disabled})`), &registrationState),
	); err != nil {
		var status string
		_, _ = chromedp.Run(ctx, capture(chromedp.TextContent(`#register-status`), &status))
		t.Fatalf("complete passkey registration: %v (page status %q)", err, status)
	}
	if strings.Contains(registrationState, `"recoveryHidden":true`) {
		t.Fatalf("passkey registration did not complete: %s", registrationState)
	}
	var recoveryKeys string
	if _, err := chromedp.Run(ctx, capture(chromedp.TextContent(`#passkey-recovery-values`), &recoveryKeys)); err != nil {
		t.Fatalf("read passkey recovery keys: %v", err)
	}
	if keyCount := len(regexp.MustCompile(`[a-f0-9]{8}-[a-f0-9]{4}`).FindAllString(recoveryKeys, -1)); keyCount != 10 {
		t.Fatalf("passkey registration recovery keys = %d, want 10", keyCount)
	}
	if err := chromedp.Do(ctx,
		chromedp.Click(`#passkey-recovery-confirm`),
		chromedp.WaitEnabled(`#passkey-activate`),
		chromedp.Click(`#passkey-activate`),
	); err != nil {
		t.Fatalf("acknowledge passkey recovery keys: %v", err)
	}
	var activePasskeys int
	activationDeadline := time.Now().Add(5 * time.Second)
	for {
		if err := fixtureStore.UsersDB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM passkeys p JOIN users u ON u.id=p.user_id WHERE u.username=? AND p.user_type='user' AND p.state='active'`, user.username).Scan(&activePasskeys); err != nil {
			t.Fatalf("check acknowledged passkey: %v", err)
		}
		if activePasskeys > 0 || time.Now().After(activationDeadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if activePasskeys != 1 {
		t.Fatalf("active acknowledged passkeys = %d, want 1", activePasskeys)
	}
	logout, err := user.client.PostForm(baseURL(t)+"/server/auth/logout", url.Values{"csrf_token": {user.csrf.Value}})
	if err != nil {
		t.Fatalf("log out before passkey sign-in: %v", err)
	}
	logout.Body.Close()
	mainFrameNavigation := make(chan string, 16)
	var signedInURL string
	chromedp.Listen(ctx, func(event any) {
		navigation, ok := event.(*page.EventFrameNavigated)
		if !ok || navigation.Frame == nil || navigation.Frame.ParentID != "" {
			return
		}
		select {
		case mainFrameNavigation <- navigation.Frame.URL:
		default:
		}
	})
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/server/auth/login"),
		chromedp.WaitVisible(`#identifier`),
		chromedp.SendKeys(`#identifier`, user.username),
		chromedp.Click(`[data-passkey-login]`),
	); err != nil {
		t.Fatalf("start browser passkey sign-in: %v", err)
	}
	var navigated []string
	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()
	for signedInURL == "" {
		select {
		case location := <-mainFrameNavigation:
			parsedLocation, parseErr := url.Parse(location)
			if parseErr != nil {
				navigated = append(navigated, "<invalid URL>")
				continue
			}
			navigated = append(navigated, parsedLocation.Path)
			if strings.HasSuffix(parsedLocation.Path, "/users/dashboard") {
				signedInURL = location
			}
		case <-deadline.C:
			t.Fatalf("passkey sign-in did not navigate to the user dashboard; main-frame paths: %v", navigated)
		}
	}
	if !strings.HasSuffix(signedInURL, "/users/dashboard") {
		t.Fatalf("passkey sign-in destination = %q, want user dashboard", signedInURL)
	}
}

func TestTier3AdminPasskeyOperatorTokenRegeneration(t *testing.T) {
	adminUsername := testAdminUsername(t)
	adminClient := conformanceAdminClient(t)
	oldToken := conformanceOperatorToken(t)
	var priorAuditCount int
	if err := fixtureStore.ServerDB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit_log WHERE action=? AND target_id=?`, "security.operator_token_regenerated", "server.operator_token").Scan(&priorAuditCount); err != nil {
		t.Fatalf("query existing operator-token audit events: %v", err)
	}
	securityPath := "/server/" + adminPath() + "/" + adminUsername + "/profile/security"
	securityHTML := conformanceFetchPage(t, adminClient, securityPath)
	adminURL, err := url.Parse(baseURL(t))
	if err != nil {
		t.Fatalf("parse E2E server URL: %v", err)
	}
	var sessionCookie, csrfCookie *http.Cookie
	for _, cookie := range adminClient.Jar.Cookies(adminURL) {
		switch cookie.Name {
		case "admin_session":
			sessionCookie = cookie
		case "csrf_token":
			csrfCookie = cookie
		}
	}
	if sessionCookie == nil || csrfCookie == nil {
		t.Fatal("password-authenticated admin browser cookies are missing")
	}

	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	setBrowserSession(t, ctx, createdUser{session: sessionCookie, csrf: csrfCookie, username: adminUsername})
	if _, err := chromedp.Call(ctx, cdpwebauthn.Enable, cdpwebauthn.EnableParams{}); err != nil {
		t.Fatalf("enable virtual WebAuthn: %v", err)
	}
	authenticator, err := chromedp.Call(ctx, cdpwebauthn.AddVirtualAuthenticator, cdpwebauthn.AddVirtualAuthenticatorParams{
		Options: &cdpwebauthn.VirtualAuthenticatorOptions{
			Protocol: cdpwebauthn.AuthenticatorProtocolCtap2, Transport: cdpwebauthn.AuthenticatorTransportInternal,
			HasResidentKey: true, HasUserVerification: true, IsUserVerified: true,
			AutomaticPresenceSimulation: true,
		},
	})
	if err != nil {
		t.Fatalf("add virtual WebAuthn authenticator: %v", err)
	}
	defer func() {
		_, _ = chromedp.Call(ctx, cdpwebauthn.RemoveVirtualAuthenticator, cdpwebauthn.RemoveVirtualAuthenticatorParams{AuthenticatorID: authenticator.AuthenticatorID})
		_, _ = chromedp.Call(ctx, cdpwebauthn.Disable, cdp.Empty{})
	}()
	acceptBrowserConsent(t, ctx, securityPath)
	var recoveryState string
	if err := chromedp.Do(ctx,
		chromedp.WaitVisible(`#current-password`),
		chromedp.SendKeys(`#current-password`, testAdminPassword),
		chromedp.Click(`#admin-passkey-register`),
		waitForPasskeyRegistrationOutcome(`(() => { const recovery=document.querySelector('#admin-recovery-keys'); const status=document.querySelector('#admin-passkey-status'); return !!(recovery && !recovery.hidden) || !!(status && status.textContent.trim()); })()`),
		capture(chromedp.Evaluate[string](`JSON.stringify({status:document.querySelector('#admin-passkey-status')?.textContent, recoveryHidden:document.querySelector('#admin-recovery-keys')?.hidden})`), &recoveryState),
	); err != nil {
		var status string
		_, _ = chromedp.Run(ctx, capture(chromedp.TextContent(`#admin-passkey-status`), &status))
		t.Fatalf("register admin passkey: %v (page status %q)", err, status)
	}
	if strings.Contains(recoveryState, `"recoveryHidden":true`) {
		t.Fatalf("admin passkey registration did not complete: %s", recoveryState)
	}
	if err := chromedp.Do(ctx,
		chromedp.Click(`#admin-recovery-confirm + .check-box`),
	); err != nil {
		t.Fatalf("acknowledge admin passkey recovery keys: %v", err)
	}
	var activePasskeys int
	activationDeadline := time.Now().Add(5 * time.Second)
	for {
		if err := fixtureStore.UsersDB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM passkeys p JOIN admins a ON a.id=p.user_id WHERE a.username=? AND p.user_type='admin' AND p.state='active'`, adminUsername).Scan(&activePasskeys); err != nil {
			t.Fatalf("check acknowledged admin passkey: %v", err)
		}
		if activePasskeys > 0 || time.Now().After(activationDeadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if activePasskeys != 1 {
		t.Fatalf("active acknowledged admin passkeys = %d, want 1", activePasskeys)
	}

	logout, err := postSameOriginForm(t, adminClient, "/server/auth/logout", url.Values{"csrf_token": {csrfToken(t, securityHTML)}})
	if err != nil {
		t.Fatalf("log out password-authenticated admin: %v", err)
	}
	logout.Body.Close()
	if logout.StatusCode != http.StatusOK {
		t.Fatalf("admin logout status = %d, want redirected login page", logout.StatusCode)
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/server/auth/login"),
		chromedp.WaitVisible(`#identifier`),
		chromedp.SendKeys(`#identifier`, adminUsername),
		chromedp.Click(`[data-passkey-login]`),
		chromedp.WaitVisible(`header.topbar form[action="/server/auth/logout"]`),
		chromedp.Navigate(baseURL(t)+"/server/"+adminPath()+"/security"),
		chromedp.WaitVisible(`#operator-token-reauth`),
	); err != nil {
		t.Fatalf("sign in as admin with passkey and open security page: %v", err)
	}

	var mu sync.Mutex
	var regenerateStatus int
	var cacheControl string
	if err := chromedp.Listen(ctx, func(event any) {
		response, ok := event.(*network.EventResponseReceived)
		if !ok || !strings.HasSuffix(response.Response.URL, "/security/token/regenerate") {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		regenerateStatus = int(response.Response.Status)
		for name, value := range response.Response.Headers {
			if strings.EqualFold(name, "Cache-Control") {
				cacheControl = fmt.Sprint(value)
			}
		}
	}); err != nil {
		t.Fatalf("listen for operator-token regeneration response: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.WaitVisible(`[data-operator-token-passkey]`),
		chromedp.Click(`[data-operator-token-passkey]`),
		chromedp.WaitVisible(`pre code`),
	); err != nil {
		t.Fatalf("regenerate operator token with passkey assertion: %v", err)
	}
	var newToken, resultHTML string
	if err := chromedp.Do(ctx,
		capture(chromedp.TextContent(`pre code`), &newToken),
		capture(chromedp.OuterHTML("html"), &resultHTML),
	); err != nil {
		t.Fatalf("read replacement operator token page: %v", err)
	}
	if !strings.HasPrefix(newToken, "adm_") || newToken == oldToken || strings.Count(resultHTML, newToken) != 1 {
		t.Fatalf("replacement token display is invalid or repeated: prefix=%q old=%t occurrences=%d", newToken[:min(len(newToken), 4)], newToken == oldToken, strings.Count(resultHTML, newToken))
	}
	mu.Lock()
	status, cache := regenerateStatus, cacheControl
	mu.Unlock()
	if status != http.StatusOK || !strings.Contains(strings.ToLower(cache), "no-store") {
		t.Fatalf("operator-token regeneration response status/cache-control = %d/%q", status, cache)
	}

	operatorRequest := func(token string) int {
		request, err := http.NewRequest(http.MethodGet, baseURL(t)+"/api/v1/server/"+adminPath()+"/security/auth", nil)
		if err != nil {
			t.Fatalf("create operator-token API request: %v", err)
		}
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
		if err != nil {
			t.Fatalf("send operator-token API request: %v", err)
		}
		response.Body.Close()
		return response.StatusCode
	}
	if status := operatorRequest(oldToken); status != http.StatusUnauthorized {
		t.Fatalf("previous operator token status = %d, want 401", status)
	}
	if status := operatorRequest(newToken); status != http.StatusOK {
		t.Fatalf("replacement operator token status = %d, want 200", status)
	}
	var auditCount int
	if err := fixtureStore.ServerDB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit_log WHERE action=? AND target_id=?`, "security.operator_token_regenerated", "server.operator_token").Scan(&auditCount); err != nil {
		t.Fatalf("query operator-token audit event: %v", err)
	}
	if auditCount <= priorAuditCount {
		t.Fatalf("operator-token audit event count = %d, want an increase from %d", auditCount, priorAuditCount)
	}
}

func TestTier1AdminManualIPBlockDurationForm(t *testing.T) {
	client := conformanceAdminClient(t)
	route := "/server/" + adminPath() + "/security/blocked-ips"
	page := conformanceFetchPage(t, client, route)
	token := csrfToken(t, page)
	ip := fmt.Sprintf("203.0.113.%d", time.Now().UnixNano()%254+1)
	response, err := postSameOriginForm(t, client, route, url.Values{
		"csrf_token": {token}, "ip": {ip}, "reason": {"E2E temporary block"}, "duration": {"1h"},
	})
	if err != nil {
		t.Fatalf("submit manual temporary IP block: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Request.URL.Path != route {
		t.Fatalf("manual IP block form ended at %s with status %d, want %s with status 200", response.Request.URL.Path, response.StatusCode, route)
	}
	detail := conformanceFetchPage(t, client, route+"/"+url.PathEscape(ip))
	for _, want := range []string{ip, "Temporary", "E2E temporary block", "Expires"} {
		if !strings.Contains(detail, want) {
			t.Errorf("IP block detail page does not contain %q", want)
		}
	}
}

func TestTier1AdminDatabaseConnectionTestDoesNotSave(t *testing.T) {
	client := conformanceAdminClient(t)
	route := "/server/" + adminPath() + "/database"
	initialPage := conformanceFetchPage(t, client, route)
	if strings.Contains(initialPage, `name="password"`) {
		t.Fatal("SQLite database page rendered an irrelevant password field")
	}
	configDir := os.Getenv("E2E_CONFIG_DIR")
	if configDir == "" {
		t.Fatal("E2E_CONFIG_DIR is required to verify database test persistence")
	}
	readOptional := func(name string) ([]byte, bool) {
		t.Helper()
		data, err := os.ReadFile(path.Join(configDir, name))
		if err != nil {
			if os.IsNotExist(err) {
				return nil, false
			}
			t.Fatalf("read %s before database test: %v", name, err)
		}
		return data, true
	}
	serverBefore, serverExists := readOptional("server.yml")
	secretsBefore, secretsExist := readOptional("secrets.yml")
	page := conformanceFetchPage(t, client, route+"?driver=postgres")
	if !strings.Contains(page, `type="password"`) || !strings.Contains(page, `name="password"`) {
		t.Fatal("selected PostgreSQL database page does not render the write-only password field")
	}
	token := csrfToken(t, page)
	secret := "E2E-Database-Probe-Secret"
	response, err := postSameOriginForm(t, client, route+"/test", url.Values{
		"csrf_token": {token}, "driver": {"postgres"}, "url": {""}, "host": {"127.0.0.1"},
		"port": {"1"}, "name": {"caslink"}, "username": {"caslink"}, "password": {secret}, "sslmode": {"require"},
	})
	if err != nil {
		t.Fatalf("submit database connection test: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil {
		t.Fatalf("read database connection test response: %v", readErr)
	}
	if response.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(body), "connection could not be verified") {
		t.Fatalf("failed database connection test status=%d generic_message=%t", response.StatusCode, strings.Contains(string(body), "connection could not be verified"))
	}
	if strings.Contains(string(body), secret) {
		t.Fatal("database connection test response exposed the submitted password")
	}
	serverAfter, serverExistsAfter := readOptional("server.yml")
	secretsAfter, secretsExistsAfter := readOptional("secrets.yml")
	if serverExistsAfter != serverExists || !bytes.Equal(serverAfter, serverBefore) {
		t.Fatal("database connection test changed server.yml")
	}
	if secretsExistsAfter != secretsExist || !bytes.Equal(secretsAfter, secretsBefore) {
		t.Fatal("database connection test changed secrets.yml")
	}
}

func TestTier2AdminDatabaseConnectionTestWithoutJavaScript(t *testing.T) {
	testAdminDatabaseConnectionTestInBrowser(t, true)
}

func TestTier3AdminDatabaseConnectionTestWithJavaScript(t *testing.T) {
	testAdminDatabaseConnectionTestInBrowser(t, false)
}

func testAdminDatabaseConnectionTestInBrowser(t *testing.T, noJavaScript bool) {
	t.Helper()
	ctx, cancel := remoteBrowser(t, noJavaScript)
	defer cancel()
	loginPath := "/server/auth/login"
	adminPath := "/server/" + adminPath()
	adminDatabasePath := adminPath + "/database"
	acceptBrowserConsent(t, ctx, loginPath)
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+loginPath),
		chromedp.WaitVisible(`#identifier`),
		chromedp.SendKeys(`#identifier`, testAdminUsername(t)),
		chromedp.SendKeys(`#password`, testAdminPassword),
		chromedp.Submit(`form[action="/server/auth/login"]`),
		chromedp.WaitVisible(`#quick-actions-title`),
	); err != nil {
		t.Fatalf("log in as the test administrator: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+adminDatabasePath),
		chromedp.WaitVisible(`#database-driver-selection`),
		chromedp.SetValue(`#database-driver-selection`, "postgres"),
		chromedp.Click(`form[method="get"] button[type="submit"]`),
		chromedp.WaitVisible(`#database-password`),
	); err != nil {
		t.Fatalf("select PostgreSQL database settings without JavaScript: %v", err)
	}
	configDir := os.Getenv("E2E_CONFIG_DIR")
	if configDir == "" {
		t.Fatal("E2E_CONFIG_DIR is required to verify database test persistence")
	}
	readOptional := func(name string) ([]byte, bool) {
		t.Helper()
		data, err := os.ReadFile(path.Join(configDir, name))
		if err != nil {
			if os.IsNotExist(err) {
				return nil, false
			}
			t.Fatalf("read %s before database test: %v", name, err)
		}
		return data, true
	}
	serverBefore, serverExists := readOptional("server.yml")
	secretsBefore, secretsExist := readOptional("secrets.yml")
	secret := "E2E-Database-Probe-Secret"
	if err := chromedp.Do(ctx,
		chromedp.Clear(`#database-host`),
		chromedp.SendKeys(`#database-host`, "127.0.0.1"),
		chromedp.Clear(`#database-port`),
		chromedp.SendKeys(`#database-port`, "1"),
		chromedp.Clear(`#database-name`),
		chromedp.SendKeys(`#database-name`, "caslink"),
		chromedp.Clear(`#database-user`),
		chromedp.SendKeys(`#database-user`, "caslink"),
		chromedp.SendKeys(`#database-password`, secret),
		chromedp.SetValue(`#database-ssl-mode`, "require"),
		chromedp.Click(`button[formaction="`+adminDatabasePath+`/test"]`),
		chromedp.WaitVisible(`.alert-info`),
	); err != nil {
		t.Fatalf("submit the database connection test in the browser: %v", err)
	}
	var page string
	if err := chromedp.Do(ctx, capture(chromedp.OuterHTML("html"), &page)); err != nil {
		t.Fatalf("read database connection test result: %v", err)
	}
	messageVisible := strings.Contains(page, "connection could not be verified")
	if !messageVisible || strings.Contains(page, secret) {
		t.Fatalf("database connection test result was not generic and credential-free: generic_message=%t", messageVisible)
	}
	serverAfter, serverExistsAfter := readOptional("server.yml")
	secretsAfter, secretsExistsAfter := readOptional("secrets.yml")
	if serverExistsAfter != serverExists || !bytes.Equal(serverAfter, serverBefore) {
		t.Fatal("database connection test changed server.yml")
	}
	if secretsExistsAfter != secretsExist || !bytes.Equal(secretsAfter, secretsBefore) {
		t.Fatal("database connection test changed secrets.yml")
	}
}

func TestTier1E2ERequestLimitsAreLoaded(t *testing.T) {
	client := conformanceAdminClient(t)
	username := testAdminUsername(t)
	profileRoute := "/server/" + adminPath() + "/" + username + "/profile"
	profilePage := conformanceFetchPage(t, client, profileRoute)
	tokenResponse, err := postSameOriginForm(t, client, profileRoute+"/token", url.Values{
		"csrf_token": {csrfToken(t, profilePage)}, "current_password": {testAdminPassword},
	})
	if err != nil {
		t.Fatalf("create an admin API token to read rate limits: %v", err)
	}
	tokenBody, err := io.ReadAll(tokenResponse.Body)
	tokenResponse.Body.Close()
	if err != nil || tokenResponse.StatusCode != http.StatusOK {
		t.Fatalf("admin profile token creation status=%d read_error=%v", tokenResponse.StatusCode, err)
	}
	apiToken := string(regexp.MustCompile(`adm_[A-Za-z0-9]{32}`).Find(tokenBody))
	if apiToken == "" {
		t.Fatal("admin profile token form did not return its one-time API token")
	}
	endpoint := baseURL(t) + "/api/v1/server/" + adminPath() + "/security/ratelimit"
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		t.Fatalf("build rate-limit API request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+apiToken)
	response, err := (&http.Client{Timeout: 10 * time.Second}).Do(request)
	if err != nil {
		t.Fatalf("read effective E2E rate limits: %v", err)
	}
	defer response.Body.Close()
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Limit struct {
				Read struct {
					Requests int `json:"requests"`
				} `json:"read"`
				AuthFailures struct {
					Requests       int `json:"requests"`
					PrefixRequests int `json:"prefix_requests"`
					GlobalRequests int `json:"global_requests"`
				} `json:"auth_failures"`
				GlobalBurst int `json:"global_burst"`
			} `json:"limit"`
		} `json:"data"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&result) != nil || !result.OK {
		t.Fatalf("effective E2E rate-limit response status=%d", response.StatusCode)
	}
	limits := result.Data.Limit
	if limits.Read.Requests != 1000000 || limits.AuthFailures.Requests != 1000000 || limits.AuthFailures.PrefixRequests != 1000000 || limits.AuthFailures.GlobalRequests != 1000000 || limits.GlobalBurst != 1000000 {
		t.Fatalf("E2E rate limits were not loaded: read=%d auth=%+v global_burst=%d", limits.Read.Requests, limits.AuthFailures, limits.GlobalBurst)
	}
}

func TestTier1TorBandwidthWarningUsesServerRenderedCard(t *testing.T) {
	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	acceptBrowserConsent(t, ctx, "/server/auth/login")
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/server/auth/login"),
		chromedp.WaitVisible(`#identifier`),
		chromedp.SendKeys(`#identifier`, testAdminUsername(t)),
		chromedp.SendKeys(`#password`, testAdminPassword),
		chromedp.Submit(`form[action="/server/auth/login"]`),
		chromedp.WaitVisible(`#quick-actions-title`),
	); err != nil {
		t.Fatalf("log in as the test administrator: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(baseURL(t)+"/server/"+adminPath()+"/network/tor")); err != nil {
		t.Fatalf("open Tor settings: %v", err)
	}
	var scriptSource, refresh string
	var labelled bool
	if err := chromedp.Do(ctx,
		capture(chromedp.Evaluate[string](`document.querySelector('script[src*="tor.js"]')?.src || ""`), &scriptSource),
		capture(chromedp.Evaluate[string](`document.querySelector('meta[http-equiv="refresh"]')?.content || ""`), &refresh),
		capture(chromedp.Evaluate[bool](`(() => { const card = document.querySelector("[data-tor-bandwidth-warning-card]"); return !!card && card.getAttribute("aria-labelledby") === "tor-bandwidth-warning-title" && card.querySelector("[data-tor-bandwidth-warning]") !== null; })()`), &labelled),
	); err != nil {
		t.Fatalf("read the server-rendered Tor page: %v", err)
	}
	if scriptSource != "" {
		t.Fatalf("Tor page loaded a polling script: %s", scriptSource)
	}
	if refresh != "" {
		t.Fatalf("idle Tor page unexpectedly refreshes: %q", refresh)
	}
	if !labelled {
		t.Fatal("server-rendered Tor warning is missing its labelled card")
	}
}

func TestTier1AdminIPBlockAPILifecycle(t *testing.T) {
	adminClient := conformanceAdminClient(t)
	profileRoute := "/server/" + adminPath() + "/" + testAdminUsername(t) + "/profile"
	profilePage := conformanceFetchPage(t, adminClient, profileRoute)
	profileTokenResponse, err := postSameOriginForm(t, adminClient, profileRoute+"/token", url.Values{
		"csrf_token": {csrfToken(t, profilePage)}, "current_password": {testAdminPassword},
	})
	if err != nil {
		t.Fatalf("create an admin API token for the IP-block lifecycle: %v", err)
	}
	profileTokenBody, err := io.ReadAll(profileTokenResponse.Body)
	profileTokenResponse.Body.Close()
	if err != nil || profileTokenResponse.StatusCode != http.StatusOK {
		t.Fatalf("admin profile token creation status=%d read_error=%v", profileTokenResponse.StatusCode, err)
	}
	adminToken := string(regexp.MustCompile(`adm_[A-Za-z0-9]{32}`).Find(profileTokenBody))
	if adminToken == "" {
		t.Fatal("admin profile token form did not return its one-time API token")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	base := baseURL(t) + "/api/v1/server/" + adminPath() + "/security/blocked-ips"
	apiRequest := func(method, route, body string) (int, []byte) {
		t.Helper()
		request, err := http.NewRequest(method, base+route, strings.NewReader(body))
		if err != nil {
			t.Fatalf("build IP block %s request: %v", method, err)
		}
		request.Header.Set("Authorization", "Bearer "+adminToken)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("send IP block %s request: %v", method, err)
		}
		defer response.Body.Close()
		responseBody, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatalf("read IP block %s response: %v", method, err)
		}
		return response.StatusCode, responseBody
	}
	decodeBlock := func(body []byte) map[string]any {
		t.Helper()
		var result struct {
			OK   bool           `json:"ok"`
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal(body, &result); err != nil || !result.OK || result.Data == nil {
			t.Fatalf("decode IP block response %s: %v", body, err)
		}
		return result.Data
	}
	ip := fmt.Sprintf("203.0.113.%d", time.Now().UnixNano()%254+1)
	status, body := apiRequest(http.MethodPost, "", fmt.Sprintf(`{"ip":%q,"reason":"E2E lifecycle","duration":"1m"}`, ip))
	if status != http.StatusCreated {
		t.Fatalf("create temporary block status=%d body=%s", status, body)
	}
	block := decodeBlock(body)
	if block["ip"] != ip || block["type"] != "temporary" || block["reason"] != "E2E lifecycle" || block["auto_blocked"] != false || block["expires_at"] == nil {
		t.Fatalf("created temporary block = %v", block)
	}
	status, body = apiRequest(http.MethodPost, "", fmt.Sprintf(`{"ip":%q,"duration":"1m"}`, ip))
	if status != http.StatusConflict {
		t.Fatalf("duplicate active block status=%d body=%s, want 409", status, body)
	}
	encodedIP := url.PathEscape(ip)
	status, body = apiRequest(http.MethodGet, "/"+encodedIP, "")
	if status != http.StatusOK || decodeBlock(body)["type"] != "temporary" {
		t.Fatalf("get temporary block status=%d body=%s", status, body)
	}
	status, body = apiRequest(http.MethodPatch, "/"+encodedIP, `{"extend":"10m"}`)
	if status != http.StatusOK {
		t.Fatalf("extend temporary block status=%d body=%s", status, body)
	}
	block = decodeBlock(body)
	if block["type"] != "extended" || block["expires_at"] == nil {
		t.Fatalf("extended block = %v", block)
	}
	status, body = apiRequest(http.MethodPatch, "/"+encodedIP, `{"permanent":true}`)
	if status != http.StatusOK {
		t.Fatalf("make block permanent status=%d body=%s", status, body)
	}
	block = decodeBlock(body)
	if block["type"] != "permanent" || block["expires_at"] != nil {
		t.Fatalf("permanent block = %v", block)
	}
	status, body = apiRequest(http.MethodPost, "/bulk", fmt.Sprintf(`{"action":"unblock","ips":[%q,"192.0.2.254"]}`, ip))
	if status != http.StatusOK {
		t.Fatalf("bulk unblock status=%d body=%s", status, body)
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Unblocked int      `json:"unblocked"`
			NotFound  []string `json:"not_found"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil || !result.OK || result.Data.Unblocked != 1 || len(result.Data.NotFound) != 1 || result.Data.NotFound[0] != "192.0.2.254" {
		t.Fatalf("bulk unblock response=%s error=%v", body, err)
	}
	status, body = apiRequest(http.MethodGet, "/"+encodedIP, "")
	block = decodeBlock(body)
	if status != http.StatusOK || block["released_at"] == nil {
		t.Fatalf("released block history status=%d body=%s", status, body)
	}
}

func installPreviousBuildWorker(t *testing.T, ctx context.Context, base string) (string, string) {
	t.Helper()
	response, err := (&http.Client{Timeout: 10 * time.Second}).Get(base + "/sw.js")
	if err != nil {
		t.Fatalf("fetch current worker fixture: %v", err)
	}
	worker, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("current worker fixture status=%d error=%v", response.StatusCode, readErr)
	}
	stampMatch := regexp.MustCompile(`const BUILD_STAMP = "([^"]+)";`).FindSubmatch(worker)
	prefixMatch := regexp.MustCompile(`const CACHE_PREFIX = "([^"]+)";`).FindSubmatch(worker)
	if len(stampMatch) != 2 || len(prefixMatch) != 2 {
		t.Fatal("worker fixture omitted its generated build stamp or cache prefix")
	}
	oldStamp := "previous-e2e-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	previousWorker := bytes.ReplaceAll(worker, stampMatch[1], []byte(oldStamp))
	if _, err := chromedp.CallBrowser(ctx, cdpFetch.Enable, cdpFetch.EnableParams{Patterns: []*cdpFetch.RequestPattern{{
		URLPattern: base + "/sw.js*", RequestStage: cdpFetch.RequestStageRequest,
	}}}); err != nil {
		t.Fatalf("enable previous-worker response fixture: %v", err)
	}
	served := make(chan error, 1)
	var signalOnce sync.Once
	chromedp.ListenBrowser(ctx, func(event any) {
		paused, ok := event.(*cdpFetch.EventRequestPaused)
		if !ok || paused.Request == nil || !strings.HasPrefix(paused.Request.URL, base+"/sw.js") {
			return
		}
		go func() {
			_, fulfillErr := chromedp.CallBrowser(ctx, cdpFetch.FulfillRequest, cdpFetch.FulfillRequestParams{
				RequestID: paused.RequestID, ResponseCode: http.StatusOK,
				ResponseHeaders: []*cdpFetch.HeaderEntry{{Name: "Content-Type", Value: "application/javascript; charset=utf-8"}, {Name: "Cache-Control", Value: "no-cache"}, {Name: "Service-Worker-Allowed", Value: "/"}},
				Body:            previousWorker,
			})
			signalOnce.Do(func() { served <- fulfillErr })
		}()
	})
	if _, err := chromedp.Run(ctx, chromedp.Navigate(base+"/server/about")); err != nil {
		t.Fatalf("load page while installing previous-build worker: %v", err)
	}
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("serve previous-build worker: %v", err)
		}
	case <-time.After(10 * time.Second):
		var browserState string
		diagnosticErr := chromedp.Do(ctx, capture(chromedp.Evaluate[string](`(async () => JSON.stringify({secure:window.isSecureContext,standalone:window.matchMedia('(display-mode: standalone)').matches,navigatorStandalone:navigator.standalone===true,serviceWorker:!!navigator.serviceWorker,registrations:(await navigator.serviceWorker.getRegistrations()).map(registration=>registration.scope),scripts:Array.from(document.scripts).map(script=>script.src)}))()`, chromedp.EvalAwaitPromise), &browserState))
		t.Fatalf("browser did not request the previous-build worker fixture: state=%s diagnostic=%v", browserState, diagnosticErr)
	}
	if _, err := chromedp.CallBrowser(ctx, cdpFetch.Disable, struct{}{}); err != nil {
		t.Fatalf("disable previous-worker response fixture: %v", err)
	}
	var ready bool
	readyScript := `(async () => {
		await navigator.serviceWorker.ready;
		if (!navigator.serviceWorker.controller) {
			await new Promise(resolve => {
				const timer = setTimeout(resolve, 5000);
				navigator.serviceWorker.addEventListener('controllerchange', () => { clearTimeout(timer); resolve(); }, {once: true});
			});
		}
		return !!navigator.serviceWorker.controller;
	})()`
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[bool](readyScript, chromedp.EvalAwaitPromise), &ready)); err != nil || !ready {
		t.Fatalf("previous-build worker did not take control: ready=%t error=%v", ready, err)
	}
	return oldStamp, string(prefixMatch[1])
}

func emulateInstalledApp(t *testing.T, ctx context.Context) {
	t.Helper()
	if _, err := chromedp.Call(ctx, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{
		Media:    "screen",
		Features: []*emulation.MediaFeature{{Name: "display-mode", Value: "standalone"}},
	}); err != nil {
		t.Fatalf("emulate installed-app display mode: %v", err)
	}
	if _, err := chromedp.Call(ctx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{
		Source: `Object.defineProperty(navigator, 'standalone', {configurable: true, value: true})`,
	}); err != nil {
		t.Fatalf("emulate the installed-app navigator flag: %v", err)
	}
}

func TestTier1StaleServiceWorkerRefreshAndOrdinaryTabCleanup(t *testing.T) {
	base := baseURL(t)
	manifestResponse, err := http.Get(base + "/manifest.json")
	if err != nil {
		t.Fatalf("fetch PWA manifest: %v", err)
	}
	var manifest struct {
		Name string `json:"name"`
	}
	manifestErr := json.NewDecoder(manifestResponse.Body).Decode(&manifest)
	manifestResponse.Body.Close()
	if manifestErr != nil || manifest.Name == "" || manifestResponse.StatusCode != http.StatusOK {
		t.Fatalf("PWA manifest status=%d name=%q error=%v", manifestResponse.StatusCode, manifest.Name, manifestErr)
	}

	t.Run("installed app refreshes old worker", func(t *testing.T) {
		ctx, cancel := remoteBrowser(t, false)
		defer cancel()
		var errorMu sync.Mutex
		var browserErrors []string
		chromedp.Listen(ctx, func(event any) {
			errorMu.Lock()
			defer errorMu.Unlock()
			switch value := event.(type) {
			case *runtime.EventExceptionThrown:
				browserErrors = append(browserErrors, value.ExceptionDetails.Text)
			case *runtime.EventConsoleAPICalled:
				if fmt.Sprint(value.Type) == "error" {
					browserErrors = append(browserErrors, "console.error was called")
				}
			}
		})
		emulateInstalledApp(t, ctx)
		oldStamp, cachePrefix := installPreviousBuildWorker(t, ctx, base)
		var currentStamp string
		if err := chromedp.Do(ctx, capture(chromedp.Evaluate[string](`document.querySelector('meta[name="build-stamp"]')?.content || ''`), &currentStamp)); err != nil || currentStamp == "" {
			var pageState string
			diagnosticErr := chromedp.Do(ctx, capture(chromedp.Evaluate[string](`JSON.stringify({url:location.href,title:document.title,body:document.body?.innerText,html:document.documentElement?.outerHTML.slice(0,1000),controlled:!!navigator.serviceWorker.controller})`), &pageState))
			t.Fatalf("read current HTML build stamp=%q error=%v state=%s diagnostic=%v", currentStamp, err, pageState, diagnosticErr)
		}
		oldCacheName := cachePrefix + oldStamp
		deadline := time.Now().Add(5 * time.Second)
		var oldCachePresent bool
		for time.Now().Before(deadline) && !oldCachePresent {
			if err := chromedp.Do(ctx, capture(chromedp.Evaluate[bool](`caches.keys().then(names => names.includes(`+strconv.Quote(oldCacheName)+`))`, chromedp.EvalAwaitPromise), &oldCachePresent)); err != nil {
				t.Fatalf("inspect previous-build cache: %v", err)
			}
			if !oldCachePresent {
				time.Sleep(50 * time.Millisecond)
			}
		}
		if !oldCachePresent {
			t.Fatalf("previous-build worker cache %q was not installed", oldCacheName)
		}
		var updated bool
		updateScript := `(async () => {
			const registration = await navigator.serviceWorker.getRegistration('/');
			if (!registration) return false;
			await registration.update();
			for (let attempt = 0; attempt < 100; attempt++) {
				if (registration.waiting) return true;
				await new Promise(resolve => setTimeout(resolve, 50));
			}
			return false;
		})()`
		if err := chromedp.Do(ctx, capture(chromedp.Evaluate[bool](updateScript, chromedp.EvalAwaitPromise), &updated)); err != nil || !updated {
			t.Fatalf("current worker did not finish updating over the previous worker: updated=%t error=%v", updated, err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Navigate(base+"/server/about?e2e-worker-refresh=1")); err != nil {
			t.Fatalf("load current build over previous worker: %v", err)
		}
		oldCacheRemoved := false
		cacheDeadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(cacheDeadline) && !oldCacheRemoved {
			if err := chromedp.Do(ctx, capture(chromedp.Evaluate[bool](`caches.keys().then(names => !names.includes(`+strconv.Quote(oldCacheName)+`))`, chromedp.EvalAwaitPromise), &oldCacheRemoved)); err != nil {
				t.Fatalf("wait for previous-build cache cleanup: %v", err)
			}
			if !oldCacheRemoved {
				time.Sleep(50 * time.Millisecond)
			}
		}
		var state struct {
			Stamp      string   `json:"stamp"`
			AppScript  string   `json:"appScript"`
			Title      string   `json:"title"`
			Text       string   `json:"text"`
			Caches     []string `json:"caches"`
			Controlled bool     `json:"controlled"`
		}
		stateScript := `JSON.stringify({stamp: document.querySelector('meta[name="build-stamp"]')?.content || '', appScript: document.querySelector('script[src*="/static/js/app.js"]')?.src || '', title: document.title, text: document.body?.innerText || '', caches: await caches.keys(), controlled: !!navigator.serviceWorker.controller})`
		var stateJSON string
		if err := chromedp.Do(ctx, capture(chromedp.Evaluate[string](`(async () => `+stateScript+`)()`, chromedp.EvalAwaitPromise), &stateJSON)); err != nil {
			t.Fatalf("read current-build page state: %v", err)
		}
		if err := json.Unmarshal([]byte(stateJSON), &state); err != nil {
			t.Fatalf("decode current-build page state %q: %v", stateJSON, err)
		}
		if state.Stamp != currentStamp || !strings.Contains(state.AppScript, "?v="+currentStamp) || state.Title == "" || !strings.Contains(state.Text, "About") || !state.Controlled {
			t.Fatalf("current build did not take over cleanly: %+v", state)
		}
		if !oldCacheRemoved || strings.Contains(strings.Join(state.Caches, "\n"), oldStamp) || !strings.Contains(strings.Join(state.Caches, "\n"), cachePrefix+currentStamp) {
			t.Fatalf("cache storage does not contain only the current worker stamp: %+v", state.Caches)
		}
		errorMu.Lock()
		defer errorMu.Unlock()
		for _, browserError := range browserErrors {
			if browserError != "" {
				t.Errorf("browser error during worker refresh: %s", browserError)
			}
		}
	})

	t.Run("ordinary tab removes previous worker and caches", func(t *testing.T) {
		ctx, cancel := remoteBrowser(t, false)
		defer cancel()
		emulateInstalledApp(t, ctx)
		_, _ = installPreviousBuildWorker(t, ctx, base)
		if _, err := chromedp.Call(ctx, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Media: "screen"}); err != nil {
			t.Fatalf("restore ordinary browser-tab display mode: %v", err)
		}
		if _, err := chromedp.Call(ctx, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{
			Source: `Object.defineProperty(navigator, 'standalone', {configurable: true, value: false})`,
		}); err != nil {
			t.Fatalf("restore ordinary browser-tab navigator mode: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Navigate(base+"/server/about?e2e-ordinary-tab=1")); err != nil {
			t.Fatalf("load ordinary tab with previous worker: %v", err)
		}
		var removed bool
		cleanupScript := `(async () => {
			for (let attempt = 0; attempt < 100; attempt++) {
				const registrations = await navigator.serviceWorker.getRegistrations();
				const names = await caches.keys();
				if (!registrations.length && !names.some(name => name.startsWith(` + strconv.Quote(manifest.Name+"-") + `))) return true;
				await new Promise(resolve => setTimeout(resolve, 50));
			}
			return false;
		})()`
		if err := chromedp.Do(ctx, capture(chromedp.Evaluate[bool](cleanupScript, chromedp.EvalAwaitPromise), &removed)); err != nil || !removed {
			var state string
			diagnostic := `(async () => JSON.stringify({standalone:window.matchMedia('(display-mode: standalone)').matches,navigatorStandalone:navigator.standalone===true,registrations:(await navigator.serviceWorker.getRegistrations()).map(registration=>registration.scope),caches:await caches.keys()}))()`
			diagnosticErr := chromedp.Do(ctx, capture(chromedp.Evaluate[string](diagnostic, chromedp.EvalAwaitPromise), &state))
			t.Fatalf("ordinary tab retained a service worker or app cache: removed=%t error=%v state=%s diagnostic=%v", removed, err, state, diagnosticErr)
		}
	})
}

func TestTier1ServiceWorkerNetworkRecoveryAfterTenSeconds(t *testing.T) {
	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	base := baseURL(t)
	emulateInstalledApp(t, ctx)
	if _, err := chromedp.Run(ctx, chromedp.Navigate(base+"/server/about")); err != nil {
		t.Fatalf("load public page before network loss: %v", err)
	}
	var ready bool
	readyScript := `(async () => {
		await navigator.serviceWorker.ready;
		if (!navigator.serviceWorker.controller) {
			await new Promise(resolve => {
				const timer = setTimeout(resolve, 5000);
				navigator.serviceWorker.addEventListener('controllerchange', () => { clearTimeout(timer); resolve(); }, {once: true});
			});
		}
		return !!navigator.serviceWorker.controller;
	})()`
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[bool](readyScript, chromedp.EvalAwaitPromise), &ready)); err != nil || !ready {
		t.Fatalf("service worker did not control recovery page: ready=%t error=%v", ready, err)
	}
	if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{}); err != nil {
		t.Fatalf("enable browser network emulation: %v", err)
	}
	if _, err := chromedp.Call(ctx, network.OverrideNetworkState, network.OverrideNetworkStateParams{Offline: true, DownloadThroughput: -1, UploadThroughput: -1}); err != nil {
		t.Fatalf("disable browser network: %v", err)
	}
	emulateOfflineWorker := true
	if _, err := chromedp.Call(ctx, network.EmulateNetworkConditionsByRule, network.EmulateNetworkConditionsByRuleParams{
		EmulateOfflineServiceWorker: &emulateOfflineWorker,
		MatchedNetworkConditions:    []*network.Conditions{{Offline: true, DownloadThroughput: -1, UploadThroughput: -1}},
	}); err != nil {
		t.Fatalf("disable service-worker network: %v", err)
	}
	targets, err := chromedp.CallBrowser(ctx, target.GetTargets, target.GetTargetsParams{})
	if err != nil {
		t.Fatalf("list browser targets: %v", err)
	}
	var workerTarget target.ID
	for _, targetInfo := range targets.TargetInfos {
		if targetInfo.Type == "service_worker" && strings.HasSuffix(targetInfo.URL, "/sw.js") {
			workerTarget = targetInfo.TargetID
			break
		}
	}
	if workerTarget == "" {
		t.Fatal("registered worker has no browser target")
	}
	workerCtx, cancelWorker := chromedp.NewContext(ctx, chromedp.WithTargetID(workerTarget))
	defer cancelWorker()
	if err := chromedp.Do(workerCtx, chromedp.Func(func(workerActionCtx context.Context, _ *chromedp.Target) error {
		if _, err := chromedp.Call(workerActionCtx, network.Enable, network.EnableParams{}); err != nil {
			return err
		}
		_, err := chromedp.Call(workerActionCtx, network.EmulateNetworkConditionsByRule, network.EmulateNetworkConditionsByRuleParams{
			EmulateOfflineServiceWorker: &emulateOfflineWorker,
			MatchedNetworkConditions:    []*network.Conditions{{Offline: true, DownloadThroughput: -1, UploadThroughput: -1}},
		})
		return err
	})); err != nil {
		t.Fatalf("disable worker network: %v", err)
	}
	uniqueURL := base + "/server/about?e2e-network-recovery=" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if _, err := chromedp.Run(ctx, chromedp.Navigate(uniqueURL)); err != nil {
		t.Fatalf("load uncached public page with network unavailable: %v", err)
	}
	var retry struct {
		TimedRefresh bool   `json:"timedRefresh"`
		RetryURL     string `json:"retryURL"`
	}
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[struct {
		TimedRefresh bool   `json:"timedRefresh"`
		RetryURL     string `json:"retryURL"`
	}](`({timedRefresh: !!document.querySelector('meta[http-equiv="refresh"]'), retryURL: document.querySelector('main a')?.getAttribute('href') || ''})`), &retry)); err != nil {
		t.Fatalf("inspect offline retry page: %v", err)
	}
	if retry.TimedRefresh || retry.RetryURL != strings.TrimPrefix(uniqueURL, base) {
		t.Fatalf("offline retry page has timed refresh or wrong manual link: %+v", retry)
	}
	if _, err := chromedp.Call(ctx, network.OverrideNetworkState, network.OverrideNetworkStateParams{Offline: false, DownloadThroughput: -1, UploadThroughput: -1}); err != nil {
		t.Fatalf("restore browser network: %v", err)
	}
	onlineWorker := false
	if _, err := chromedp.Call(ctx, network.EmulateNetworkConditionsByRule, network.EmulateNetworkConditionsByRuleParams{
		EmulateOfflineServiceWorker: &onlineWorker,
		MatchedNetworkConditions:    []*network.Conditions{{Offline: false, DownloadThroughput: -1, UploadThroughput: -1}},
	}); err != nil {
		t.Fatalf("restore service-worker network: %v", err)
	}
	if err := chromedp.Do(workerCtx, chromedp.Func(func(workerActionCtx context.Context, _ *chromedp.Target) error {
		_, err := chromedp.Call(workerActionCtx, network.EmulateNetworkConditionsByRule, network.EmulateNetworkConditionsByRuleParams{
			EmulateOfflineServiceWorker: &onlineWorker,
			MatchedNetworkConditions:    []*network.Conditions{{Offline: false, DownloadThroughput: -1, UploadThroughput: -1}},
		})
		return err
	})); err != nil {
		t.Fatalf("restore worker network: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Click("main a")); err != nil {
		t.Fatalf("manually retry offline navigation: %v", err)
	}
	var retryLoaded bool
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && !retryLoaded {
		var text string
		if err := chromedp.Do(ctx, capture(chromedp.Evaluate[string](`document.body?.innerText || ''`), &text)); err != nil {
			t.Fatalf("read manual retry page: %v", err)
		}
		retryLoaded = strings.Contains(text, "About") && !strings.Contains(text, "This page could not be loaded")
		if !retryLoaded {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !retryLoaded {
		t.Fatal("manual retry did not reload the public page")
	}
}

func TestTier1ServiceWorkerSecureOriginSupport(t *testing.T) {
	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	emulateInstalledApp(t, ctx)
	if _, err := chromedp.Call(ctx, network.ClearBrowserCookies, struct{}{}); err != nil {
		t.Fatalf("clear cookies from preceding browser flows: %v", err)
	}
	base := baseURL(t)
	var support struct {
		Secure        bool `json:"secure"`
		ServiceWorker bool `json:"serviceWorker"`
	}
	if _, err := chromedp.Run(ctx, chromedp.Navigate(base+"/server/about")); err != nil {
		t.Fatalf("navigate to service-worker check page: %v", err)
	}
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[struct {
		Secure        bool `json:"secure"`
		ServiceWorker bool `json:"serviceWorker"`
	}](`({secure: window.isSecureContext, serviceWorker: !!navigator.serviceWorker})`), &support)); err != nil {
		t.Fatalf("inspect service-worker support at %s: %v", base, err)
	}
	if !support.Secure || !support.ServiceWorker {
		t.Fatalf("E2E origin is not service-worker capable: secure=%t serviceWorker=%t origin=%s", support.Secure, support.ServiceWorker, base)
	}
	var controlled bool
	registerAndWait := `(async () => {
		await navigator.serviceWorker.register('/sw.js', {scope: '/'});
		await navigator.serviceWorker.ready;
		if (!navigator.serviceWorker.controller) {
			await new Promise(resolve => {
				const timer = setTimeout(resolve, 5000);
				navigator.serviceWorker.addEventListener('controllerchange', () => { clearTimeout(timer); resolve(); }, {once: true});
			});
		}
		return !!navigator.serviceWorker.controller;
	})()`
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[bool](registerAndWait, chromedp.EvalAwaitPromise), &controlled)); err != nil || !controlled {
		t.Fatalf("service worker did not take control: controlled=%t err=%v", controlled, err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Navigate(base+"/server/about")); err != nil {
		t.Fatalf("reload eligible public page under service worker: %v", err)
	}
	var cached bool
	cacheCheck := `(async () => {
		const variant = document.querySelector('meta[name="offline-variant"]')?.content || '';
		for (const name of await caches.keys()) {
			const cache = await caches.open(name);
			const selectedVariant = await cache.match('/__offline/current-variant');
			if (!selectedVariant || await selectedVariant.text() !== variant) continue;
			for (const request of await cache.keys()) {
				if (new URL(request.url).pathname === '/__offline/' + variant + '/server/about') return true;
			}
		}
		return false;
	})()`
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && !cached {
		if err := chromedp.Do(ctx, capture(chromedp.Evaluate[bool](cacheCheck, chromedp.EvalAwaitPromise), &cached)); err != nil {
			t.Fatalf("inspect offline page cache: %v", err)
		}
		if !cached {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if !cached {
		var state string
		diagnostic := `(async () => {
			const variant = document.querySelector('meta[name="offline-variant"]')?.content || '';
			const cachesState = [];
			for (const name of await caches.keys()) {
				const cache = await caches.open(name);
				const selected = await cache.match('/__offline/current-variant');
				cachesState.push({name, selectedVariant: selected ? await selected.text() : '', keys: (await cache.keys()).map(request => new URL(request.url).pathname)});
			}
			return JSON.stringify({variant, controller: !!navigator.serviceWorker.controller, caches: cachesState});
		})()`
		_ = chromedp.Do(ctx, capture(chromedp.Evaluate[string](diagnostic, chromedp.EvalAwaitPromise), &state))
		t.Fatalf("eligible public page was not cached under its theme/language/consent variant: %s", state)
	}
	if _, err := chromedp.Call(ctx, network.Enable, network.EnableParams{}); err != nil {
		t.Fatalf("enable network control for offline navigation: %v", err)
	}
	if _, err := chromedp.Call(ctx, network.OverrideNetworkState, network.OverrideNetworkStateParams{Offline: true, DownloadThroughput: -1, UploadThroughput: -1}); err != nil {
		t.Fatalf("emulate offline navigation: %v", err)
	}
	emulateOfflineWorker := true
	if _, err := chromedp.Call(ctx, network.EmulateNetworkConditionsByRule, network.EmulateNetworkConditionsByRuleParams{
		EmulateOfflineServiceWorker: &emulateOfflineWorker,
		MatchedNetworkConditions:    []*network.Conditions{{Offline: true, DownloadThroughput: -1, UploadThroughput: -1}},
	}); err != nil {
		t.Fatalf("emulate offline service-worker requests: %v", err)
	}
	targets, err := chromedp.CallBrowser(ctx, target.GetTargets, target.GetTargetsParams{})
	if err != nil {
		t.Fatalf("list browser targets for offline service-worker control: %v", err)
	}
	var serviceWorkerTarget target.ID
	for _, targetInfo := range targets.TargetInfos {
		if targetInfo.Type == "service_worker" && strings.HasSuffix(targetInfo.URL, "/sw.js") {
			serviceWorkerTarget = targetInfo.TargetID
			break
		}
	}
	if serviceWorkerTarget == "" {
		t.Fatal("registered service worker has no browser target")
	}
	workerCtx, cancelWorker := chromedp.NewContext(ctx, chromedp.WithTargetID(serviceWorkerTarget))
	defer cancelWorker()
	workerOffline := chromedp.Action[chromedp.Void](func(workerActionCtx context.Context, _ *chromedp.Target) (chromedp.Void, error) {
		if _, err := chromedp.Call(workerActionCtx, network.Enable, network.EnableParams{}); err != nil {
			return chromedp.Void{}, err
		}
		_, err := chromedp.Call(workerActionCtx, network.EmulateNetworkConditionsByRule, network.EmulateNetworkConditionsByRuleParams{
			EmulateOfflineServiceWorker: &emulateOfflineWorker,
			MatchedNetworkConditions:    []*network.Conditions{{Offline: true, DownloadThroughput: -1, UploadThroughput: -1}},
		})
		return chromedp.Void{}, err
	})
	if _, err := chromedp.Run(workerCtx, workerOffline); err != nil {
		t.Fatalf("set offline network conditions on service-worker target: %v", err)
	}
	if _, err := chromedp.Run(ctx, chromedp.Navigate(base+"/server/about")); err != nil {
		t.Fatalf("load cached public page offline: %v", err)
	}
	var cachedPage string
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[string](`document.body.innerText`), &cachedPage)); err != nil {
		t.Fatalf("read cached public page: %v", err)
	}
	if !strings.Contains(cachedPage, "About") {
		t.Fatalf("offline navigation did not serve the cached public page: %q", cachedPage)
	}
	if _, err := chromedp.Run(ctx, chromedp.Navigate(base+"/e2e-offline-uncached")); err != nil {
		t.Fatalf("load uncached page offline: %v", err)
	}
	var fallback struct {
		Title    string `json:"title"`
		Text     string `json:"text"`
		Refresh  string `json:"refresh"`
		RetryURL string `json:"retryURL"`
		Status   int    `json:"status"`
	}
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[struct {
		Title    string `json:"title"`
		Text     string `json:"text"`
		Refresh  string `json:"refresh"`
		RetryURL string `json:"retryURL"`
		Status   int    `json:"status"`
	}](`({title: document.title, text: document.body.innerText, refresh: document.querySelector('meta[http-equiv="refresh"]')?.content || '', retryURL: document.querySelector('main a')?.getAttribute('href') || '', status: performance.getEntriesByType('navigation')[0]?.responseStatus || 0})`), &fallback)); err != nil {
		t.Fatalf("inspect synthesized offline page: %v", err)
	}
	if fallback.Title != "Unavailable" || !strings.Contains(fallback.Text, "site did not respond") || fallback.Refresh != "" || fallback.RetryURL != "/e2e-offline-uncached" || fallback.Status != http.StatusServiceUnavailable {
		t.Fatalf("synthesized offline response is incomplete: %+v", fallback)
	}
}

func TestTier1GraphiQLMobileHeaderControlsDoNotOverlap(t *testing.T) {
	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	for _, width := range []int64{375, 390} {
		t.Run(fmt.Sprintf("%dpx", width), func(t *testing.T) {
			if err := chromedp.Do(ctx,
				chromedp.EmulateViewport(width, 812),
				chromedp.Navigate(baseURL(t)+"/server/docs/graphql"),
				chromedp.WaitVisible(".graphiql-tab-add"),
				chromedp.WaitVisible(".graphiql-execute-button"),
				chromedp.Sleep(100*time.Millisecond),
			); err != nil {
				t.Fatalf("load GraphiQL at %dpx: %v", width, err)
			}
			var overlap bool
			script := `(() => {
				const tab = document.querySelector(".graphiql-tab-add").getBoundingClientRect();
				const execute = document.querySelector(".graphiql-execute-button").getBoundingClientRect();
				return tab.left < execute.right && tab.right > execute.left && tab.top < execute.bottom && tab.bottom > execute.top;
			})()`
			if err := chromedp.Do(ctx, capture(chromedp.Evaluate[bool](script), &overlap)); err != nil {
				t.Fatalf("inspect GraphiQL controls at %dpx: %v", width, err)
			}
			if overlap {
				t.Errorf("GraphiQL tab and execute controls overlap at %dpx", width)
			}
		})
	}
}

func TestTier2ExpiredSessionModalAndNoJavaScriptRecovery(t *testing.T) {
	user := testUser(t)
	ctx, cancel := remoteBrowser(t, false)
	defer cancel()
	setBrowserSession(t, ctx, user)
	acceptBrowserConsent(t, ctx, "/users/dashboard")

	result, err := fixtureStore.UsersDB.ExecContext(context.Background(),
		`UPDATE user_sessions SET expires_at=? WHERE user_id=(SELECT id FROM users WHERE username=?)`,
		time.Now().Unix()-1, user.username)
	if err != nil {
		t.Fatalf("expire E2E user session: %v", err)
	}
	if rows, err := result.RowsAffected(); err != nil || rows == 0 {
		t.Fatalf("expired user session rows = %d, error = %v", rows, err)
	}

	user.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := user.client.Get(baseURL(t) + "/users/dashboard")
	if err != nil {
		t.Fatalf("request protected page with expired session: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/server/auth/login?session_expired=1" {
		t.Fatalf("expired-session redirect = %d %q", response.StatusCode, response.Header.Get("Location"))
	}

	var modalState struct {
		Status       int    `json:"status"`
		Expired      string `json:"expired"`
		Open         bool   `json:"open"`
		Modal        bool   `json:"modal"`
		FocusedLogin bool   `json:"focusedLogin"`
		AriaModal    string `json:"ariaModal"`
	}
	if err := chromedp.Do(ctx,
		capture(chromedp.Evaluate[struct {
			Status       int    `json:"status"`
			Expired      string `json:"expired"`
			Open         bool   `json:"open"`
			Modal        bool   `json:"modal"`
			FocusedLogin bool   `json:"focusedLogin"`
			AriaModal    string `json:"ariaModal"`
		}](`(async () => { const response = await fetch("/users/dashboard", {headers: {Accept: "application/json"}}); const dialog = document.getElementById("session-expired-dialog"); const login = dialog?.querySelector("[data-session-expired-login]"); return { status: response.status, expired: response.headers.get("X-Caslink-Session-Expired") || "", open: !!dialog?.open, modal: !!dialog?.matches(":modal"), focusedLogin: document.activeElement === login, ariaModal: dialog?.getAttribute("aria-modal") || "" }; })()`, chromedp.EvalAwaitPromise), &modalState),
		chromedp.WaitVisible(`#session-expired-dialog[open]`),
	); err != nil {
		t.Fatalf("show expired-session dialog: %v", err)
	}
	if modalState.Status != http.StatusUnauthorized || modalState.Expired != "true" || !modalState.Open || !modalState.Modal || !modalState.FocusedLogin || modalState.AriaModal != "true" {
		t.Fatalf("expired-session dialog state is incomplete: %+v", modalState)
	}
	if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool]("(function(){"+axeCore+";return true})()")); err != nil {
		t.Fatalf("inject vendored axe-core for the open modal: %v", err)
	}
	var axeViolations string
	axeScript := `axe.run(document,{runOnly:{type:"tag",values:["wcag2a","wcag2aa","wcag21a","wcag21aa","wcag22aa"]}}).then(r=>JSON.stringify(r.violations.map(v=>({id:v.id,impact:v.impact,nodes:v.nodes.map(n=>n.target.join(" ")+": "+n.failureSummary)}))))`
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[string]("(async()=>await "+axeScript+")()", chromedp.EvalAwaitPromise), &axeViolations)); err != nil {
		t.Fatalf("audit open session-expiry dialog accessibility: %v", err)
	}
	if axeViolations != "[]" {
		t.Fatalf("open session-expiry dialog has accessibility violations: %s", axeViolations)
	}
	var cancelPrevented bool
	var dialogStillOpen bool
	if err := chromedp.Do(ctx,
		capture(chromedp.Evaluate[bool](`!document.getElementById("session-expired-dialog").dispatchEvent(new Event("cancel", {cancelable:true}))`), &cancelPrevented),
		capture(chromedp.Evaluate[bool](`document.getElementById("session-expired-dialog").open`), &dialogStillOpen),
	); err != nil {
		t.Fatalf("verify expired-session dialog blocks dismissal: %v", err)
	}
	if !cancelPrevented || !dialogStillOpen {
		t.Fatalf("expired-session dialog did not block dismissal: prevented=%t open=%t", cancelPrevented, dialogStillOpen)
	}
	if err := chromedp.Do(ctx,
		chromedp.KeyEvent("\u001b"),
		capture(chromedp.Evaluate[bool](`document.getElementById("session-expired-dialog").open`), &dialogStillOpen),
	); err != nil {
		t.Fatalf("verify Escape keeps the expired-session dialog open: %v", err)
	}
	if !dialogStillOpen {
		t.Fatal("Escape dismissed the expired-session dialog")
	}
	var currentURL string
	if err := chromedp.Do(ctx,
		chromedp.Click(`[data-session-expired-login]`),
		chromedp.WaitVisible(`#identifier`),
		chromedp.SendKeys(`#identifier`, user.username),
		chromedp.SendKeys(`#password`, testPassword),
		chromedp.Submit(`form[action="/server/auth/login"]`),
		chromedp.WaitVisible(`#create-short-link-title`),
		capture(chromedp.Location(), &currentURL),
	); err != nil {
		t.Fatalf("reconnect after expired session: %v", err)
	}
	if !strings.Contains(currentURL, "/users/dashboard") {
		t.Fatalf("login action after session expiry ended at %q", currentURL)
	}

	noJS, cancelNoJS := remoteBrowser(t, true)
	defer cancelNoJS()
	setBrowserSession(t, noJS, user)
	if err := chromedp.Do(noJS,
		chromedp.Navigate(baseURL(t)+response.Header.Get("Location")),
		chromedp.WaitVisible(`#identifier`),
		capture(chromedp.Location(), &currentURL),
	); err != nil {
		t.Fatalf("recover expired session without JavaScript: %v", err)
	}
	if !strings.Contains(currentURL, "/server/auth/login?session_expired=1") {
		t.Fatalf("no-JavaScript expired-session redirect = %q", currentURL)
	}
	if err := chromedp.Do(noJS,
		chromedp.SendKeys(`#identifier`, user.username),
		chromedp.SendKeys(`#password`, testPassword),
		chromedp.Submit(`form[action="/server/auth/login"]`),
		chromedp.WaitVisible(`#create-short-link-title`),
		capture(chromedp.Location(), &currentURL),
	); err != nil {
		t.Fatalf("log in after expired session without JavaScript: %v", err)
	}
	if !strings.Contains(currentURL, "/users/dashboard") {
		t.Fatalf("no-JavaScript login after session expiry ended at %q", currentURL)
	}

	adminJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	adminClient := &http.Client{Jar: adminJar, Timeout: 15 * time.Second}
	adminLoginPage, err := adminClient.Get(baseURL(t) + "/server/auth/login")
	if err != nil {
		t.Fatalf("load Server Admin login page: %v", err)
	}
	adminLoginHTML, err := io.ReadAll(adminLoginPage.Body)
	adminLoginPage.Body.Close()
	if err != nil || adminLoginPage.StatusCode != http.StatusOK {
		t.Fatalf("Server Admin login page status = %d, error = %v", adminLoginPage.StatusCode, err)
	}
	adminLogin, err := postSameOriginForm(t, adminClient, "/server/auth/login", url.Values{
		"csrf_token": {csrfToken(t, string(adminLoginHTML))}, "identifier": {testAdminUsername(t)}, "password": {testAdminPassword},
	})
	if err != nil {
		t.Fatalf("log in Server Admin for expiry test: %v", err)
	}
	adminLogin.Body.Close()
	base, err := url.Parse(baseURL(t))
	if err != nil {
		t.Fatalf("parse E2E base URL: %v", err)
	}
	var adminSession *http.Cookie
	for _, cookie := range adminJar.Cookies(base) {
		if cookie.Name == "admin_session" {
			adminSession = cookie
			break
		}
	}
	if adminSession == nil {
		t.Fatal("Server Admin login did not set its session cookie")
	}
	adminCtx, cancelAdmin := remoteBrowser(t, false)
	defer cancelAdmin()
	setBrowserSession(t, adminCtx, createdUser{session: adminSession})
	adminURL := "/server/" + adminPath()
	acceptBrowserConsent(t, adminCtx, adminURL)
	if err := chromedp.Do(adminCtx, chromedp.Navigate(baseURL(t)+adminURL), chromedp.WaitVisible(`#quick-actions-title`)); err != nil {
		t.Fatalf("load Server Admin dashboard before expiring its session: %v", err)
	}
	var adminID int64
	if err := fixtureStore.UsersDB.QueryRowContext(context.Background(), `SELECT id FROM admins WHERE username=?`, testAdminUsername(t)).Scan(&adminID); err != nil {
		t.Fatalf("find E2E Server Admin: %v", err)
	}
	result, err = fixtureStore.ServerDB.ExecContext(context.Background(), `UPDATE admin_sessions SET expires_at=? WHERE admin_id=?`, time.Now().Unix()-1, adminID)
	if err != nil {
		t.Fatalf("expire E2E Server Admin session: %v", err)
	}
	if rows, err := result.RowsAffected(); err != nil || rows == 0 {
		t.Fatalf("expired Server Admin session rows = %d, error = %v", rows, err)
	}
	adminClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err = adminClient.Get(baseURL(t) + adminURL)
	if err != nil {
		t.Fatalf("request Server Admin page with expired session: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/server/auth/login?session_expired=1" {
		t.Fatalf("expired Server Admin redirect = %d %q", response.StatusCode, response.Header.Get("Location"))
	}
	if err := chromedp.Do(adminCtx,
		chromedp.Navigate(baseURL(t)+response.Header.Get("Location")),
		chromedp.WaitVisible(`#session-expired-dialog[open]`),
	); err != nil {
		t.Fatalf("show Server Admin session-expiry dialog from the redirect: %v", err)
	}
	if err := chromedp.Do(adminCtx,
		chromedp.Click(`[data-session-expired-login]`),
		chromedp.WaitVisible(`#identifier`),
		chromedp.SendKeys(`#identifier`, testAdminUsername(t)),
		chromedp.SendKeys(`#password`, testAdminPassword),
		chromedp.Submit(`form[action="/server/auth/login"]`),
		chromedp.WaitVisible(`#quick-actions-title`),
		capture(chromedp.Location(), &currentURL),
	); err != nil {
		t.Fatalf("reconnect Server Admin after session expiry: %v", err)
	}
	if !strings.Contains(currentURL, "/server/"+adminPath()) {
		t.Fatalf("Server Admin login after session expiry ended at %q", currentURL)
	}
}
