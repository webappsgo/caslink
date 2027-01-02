//go:build e2e

package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"github.com/webappsgo/caslink/src/server/store"
)

var fixtureStore *store.Store
var fixtureAdminToken string

type browserPageTransport struct {
	base http.RoundTripper
	host string
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func (transport browserPageTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	path := request.URL.Path
	if strings.EqualFold(request.URL.Host, transport.host) && request.Header.Get("Accept") == "" {
		request = request.Clone(request.Context())
		request.Header = request.Header.Clone()
		switch {
		case strings.HasPrefix(path, "/api/") && !strings.HasSuffix(path, ".txt"):
			request.Header.Set("Accept", "application/json")
		case !strings.HasPrefix(path, "/api/") && !strings.HasPrefix(path, "/.well-known/") &&
			!strings.HasSuffix(path, ".txt") && path != "/robots.txt" && path != "/sitemap.xml":
			request.Header.Set("Accept", "text/html")
		}
	}
	return transport.base.RoundTrip(request)
}

func TestBrowserPageTransportSelectsExpectedDefaultRepresentations(t *testing.T) {
	tests := []struct {
		name   string
		host   string
		path   string
		accept string
		want   string
	}{
		{name: "browser page", host: "caslink.localhost:8080", path: "/", want: "text/html"},
		{name: "API client", host: "caslink.localhost:8080", path: "/api/v1/users", want: "application/json"},
		{name: "text API resource", host: "caslink.localhost:8080", path: "/api/v1/server/healthz.txt"},
		{name: "explicit preference", host: "caslink.localhost:8080", path: "/api/v1/users", accept: "text/plain", want: "text/plain"},
		{name: "external host", host: "other.example:8080", path: "/", want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var got string
			base := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				got = request.Header.Get("Accept")
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody, Request: request}, nil
			})
			request, err := http.NewRequest(http.MethodGet, "http://"+test.host+test.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			if test.accept != "" {
				request.Header.Set("Accept", test.accept)
			}
			if _, err := (browserPageTransport{base: base, host: "caslink.localhost:8080"}).RoundTrip(request); err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Errorf("Accept = %q, want %q", got, test.want)
			}
		})
	}
}

func stubGravatarRequests(ctx context.Context) error {
	png, err := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j2ioAAAAASUVORK5CYII=")
	if err != nil {
		return err
	}
	if err := chromedp.Listen(ctx, func(event any) {
		paused, ok := event.(*fetch.EventRequestPaused)
		if !ok || paused.Request == nil {
			return
		}
		go func() {
			_, _ = chromedp.Call(ctx, fetch.FulfillRequest, fetch.FulfillRequestParams{
				RequestID: paused.RequestID, ResponseCode: http.StatusOK,
				ResponseHeaders: []*fetch.HeaderEntry{{Name: "Content-Type", Value: "image/png"}}, Body: png,
			})
		}()
	}); err != nil {
		return err
	}
	_, err = chromedp.Call(ctx, fetch.Enable, fetch.EnableParams{Patterns: []*fetch.RequestPattern{{URLPattern: "https://www.gravatar.com/avatar/*", ResourceType: network.ResourceTypeImage}}})
	return err
}

func TestMain(m *testing.M) {
	if rawBaseURL := os.Getenv("E2E_BASE_URL"); rawBaseURL != "" {
		if baseURL, err := url.Parse(rawBaseURL); err == nil && baseURL.Host != "" {
			http.DefaultTransport = browserPageTransport{base: http.DefaultTransport, host: baseURL.Host}
		}
	}
	dataDir := os.Getenv("E2E_DATA_DIR")
	if dataDir == "" {
		os.Exit(m.Run())
	}
	var err error
	fixtureStore, err = store.Open(dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open E2E fixture database: %v\n", err)
		os.Exit(1)
	}
	if err := initializeFixtureAdminToken(); err != nil {
		fmt.Fprintf(os.Stderr, "initialize E2E Server Admin API fixture: %v\n", err)
		_ = fixtureStore.Close()
		os.Exit(1)
	}
	status := m.Run()
	if err := fixtureStore.Close(); err != nil && status == 0 {
		fmt.Fprintf(os.Stderr, "close E2E fixture database: %v\n", err)
		status = 1
	}
	os.Exit(status)
}

func testUser(t *testing.T) createdUser {
	t.Helper()
	return registerTestUser(t)
}

func testAdminUsername(t *testing.T) string {
	t.Helper()
	if fixtureStore == nil {
		t.Fatal("E2E fixture database is not available")
	}
	digest := sha256.Sum256([]byte(t.Name()))
	username := "e2e-" + hex.EncodeToString(digest[:8])
	email := username + "@caslink.test"
	var exists int
	if err := fixtureStore.UsersDB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM admins WHERE username=?`, username).Scan(&exists); err != nil {
		t.Fatalf("check isolated E2E Server Admin: %v", err)
	}
	if exists == 0 {
		createFixtureAdmin(t, username, email)
	}
	return username
}

const testAdminPassword = "E2E-Only-Admin-2026!"

func initializeFixtureAdminToken() error {
	body, err := json.Marshal(map[string]string{"identifier": "e2e-admin", "password": testAdminPassword})
	if err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodPost, baseURLFromEnvironment()+"/api/v1/server/auth/login", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&envelope) != nil || !envelope.OK || envelope.Data.Token == "" {
		return fmt.Errorf("API login returned status %d without a token", response.StatusCode)
	}
	fixtureAdminToken = envelope.Data.Token
	return nil
}

func createFixtureAdmin(t *testing.T, username, email string) {
	t.Helper()
	requestJSON := func(method, endpoint, bearer, requestBody string) (*http.Response, error) {
		request, err := http.NewRequest(method, endpoint, strings.NewReader(requestBody))
		if err != nil {
			return nil, err
		}
		request.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		return (&http.Client{Timeout: 15 * time.Second}).Do(request)
	}
	base := baseURL(t)
	inviteResponse, err := requestJSON(http.MethodPost, base+"/api/v1/server/"+adminPath()+"/admins/invite", fixtureAdminToken, `{"max_uses":1}`)
	if err != nil {
		t.Fatalf("create isolated E2E Server Admin invite: %v", err)
	}
	var inviteEnvelope struct {
		OK   bool `json:"ok"`
		Data struct {
			URL string `json:"url"`
		} `json:"data"`
	}
	decodeErr := json.NewDecoder(inviteResponse.Body).Decode(&inviteEnvelope)
	inviteResponse.Body.Close()
	if inviteResponse.StatusCode != http.StatusCreated || decodeErr != nil || !inviteEnvelope.OK {
		t.Fatalf("create isolated E2E Server Admin invite returned status %d", inviteResponse.StatusCode)
	}
	inviteURL, err := url.Parse(inviteEnvelope.Data.URL)
	if err != nil {
		t.Fatalf("parse isolated E2E Server Admin invite URL: %v", err)
	}
	const invitePrefix = "/server/auth/invite/server/"
	inviteToken := strings.TrimPrefix(inviteURL.Path, invitePrefix)
	if inviteToken == "" || inviteToken == inviteURL.Path || strings.Contains(inviteToken, "/") {
		t.Fatal("isolated E2E Server Admin invite URL has an invalid path")
	}
	completionBody, err := json.Marshal(map[string]string{"username": username, "email": email, "password": testAdminPassword})
	if err != nil {
		t.Fatalf("encode isolated E2E Server Admin invite completion: %v", err)
	}
	completionURL := base + "/api/v1/server/auth/invite/server/" + url.PathEscape(inviteToken)
	completion, err := requestJSON(http.MethodPost, completionURL, "", string(completionBody))
	if err != nil {
		t.Fatalf("complete isolated E2E Server Admin invite: %v", err)
	}
	completion.Body.Close()
	if completion.StatusCode != http.StatusCreated {
		t.Fatalf("complete isolated E2E Server Admin invite returned status %d", completion.StatusCode)
	}
}

func baseURLFromEnvironment() string {
	return strings.TrimRight(os.Getenv("E2E_BASE_URL"), "/")
}

func postSameOriginForm(t *testing.T, client *http.Client, route string, values url.Values) (*http.Response, error) {
	t.Helper()
	target := baseURL(t) + route
	request, err := http.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Referer", target)
	if strings.HasSuffix(route, "/auth/login") {
		request.Header.Set("X-Forwarded-For", nextTestClientIP())
	}
	return client.Do(request)
}

func TestTier1UserRegistrationThroughAPI(t *testing.T) {
	user := registerTestUser(t)
	document, _ := dashboard(t, user)
	if !strings.Contains(document, user.username) {
		t.Fatalf("registered user %q was not present in the rendered dashboard", user.username)
	}
}
