//go:build e2e

package e2e

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"github.com/webappsgo/caslink/src/server/store"
)

var fixtureStore *store.Store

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

func postSameOriginForm(t *testing.T, client *http.Client, route string, values url.Values) (*http.Response, error) {
	t.Helper()
	target := baseURL(t) + route
	request, err := http.NewRequest(http.MethodPost, target, strings.NewReader(values.Encode()))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Referer", target)
	return client.Do(request)
}

func TestTier1UserRegistrationThroughAPI(t *testing.T) {
	user := registerTestUser(t)
	document, _ := dashboard(t, user)
	if !strings.Contains(document, user.username) {
		t.Fatalf("registered user %q was not present in the rendered dashboard", user.username)
	}
}
