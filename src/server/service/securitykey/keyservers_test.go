package securitykey

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type keyserverRoundTripper func(*http.Request) (*http.Response, error)

func (fn keyserverRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func keyserverResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

func TestSubmissionFormats(t *testing.T) {
	armored := "-----BEGIN PGP PUBLIC KEY BLOCK-----\nkey\n-----END PGP PUBLIC KEY BLOCK-----"
	target, contentType, body, err := submission("keys.openpgp.org", armored)
	if err != nil {
		t.Fatal(err)
	}
	if target != "https://keys.openpgp.org/vks/v1/upload" || contentType != "application/json" {
		t.Fatalf("VKS target/content type = %q %q", target, contentType)
	}
	var vks map[string]string
	if err := json.Unmarshal(body, &vks); err != nil {
		t.Fatal(err)
	}
	if vks["keytext"] != armored {
		t.Fatal("VKS payload did not preserve armored key")
	}
	target, contentType, body, err = submission("keyserver.ubuntu.com", armored)
	if err != nil {
		t.Fatal(err)
	}
	if target != "https://keyserver.ubuntu.com/pks/add" || contentType != "application/x-www-form-urlencoded" {
		t.Fatalf("HKP target/content type = %q %q", target, contentType)
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		t.Fatal(err)
	}
	if form.Get("keytext") != armored || !strings.Contains(string(body), "%0A") {
		t.Fatal("HKP payload did not form-encode armored key")
	}
}

func TestNormalizeHosts(t *testing.T) {
	got := normalizeHosts([]string{" keys.openpgp.org ", "keys.openpgp.org", "https://evil.invalid", "foo/bar", "keyserver.ubuntu.com"})
	if len(got) != 2 || got[0] != "keys.openpgp.org" || got[1] != "keyserver.ubuntu.com" {
		t.Fatalf("normalized hosts = %#v", got)
	}
}

func TestPublisherSuccessPersistsAndSkipsPublishedHost(t *testing.T) {
	dir := t.TempDir()
	publisher, err := NewKeyserverPublisher(dir, []string{"keys.openpgp.org"})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := strings.Repeat("A", 40)
	calls := 0
	publisher.client.Transport = keyserverRoundTripper(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != http.MethodPost || req.URL.String() != "https://keys.openpgp.org/vks/v1/upload" || req.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("unexpected request: %s %s %q", req.Method, req.URL, req.Header.Get("Content-Type"))
		}
		return keyserverResponse(http.StatusOK, `{"key_fpr":"`+fingerprint+`","status":"ok"}`), nil
	})
	if err := publisher.Publish(context.Background(), fingerprint, "armored key"); err != nil {
		t.Fatal(err)
	}
	if err := publisher.Publish(context.Background(), fingerprint, "armored key"); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(publisher.PublishedHosts(fingerprint)) != 1 {
		t.Fatalf("calls=%d published=%v", calls, publisher.PublishedHosts(fingerprint))
	}
	reloaded, err := NewKeyserverPublisher(dir, []string{"keys.openpgp.org"})
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.Publications(fingerprint); len(got) != 1 || got[0].Host != "keys.openpgp.org" || got[0].PublishedAt.IsZero() {
		t.Fatalf("persisted publications = %#v", got)
	}
}

func TestPublisherFailureStatesAndBackoff(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		transport error
		retryable bool
	}{
		{name: "server error", status: http.StatusServiceUnavailable, retryable: true},
		{name: "rate limited", status: http.StatusTooManyRequests, retryable: true},
		{name: "bad request", status: http.StatusBadRequest},
		{name: "network error", transport: errors.New("offline"), retryable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := NewKeyserverPublisher(t.TempDir(), []string{"keyserver.ubuntu.com"})
			if err != nil {
				t.Fatal(err)
			}
			p.client.Transport = keyserverRoundTripper(func(*http.Request) (*http.Response, error) {
				if tc.transport != nil {
					return nil, tc.transport
				}
				return keyserverResponse(tc.status, ""), nil
			})
			if err := p.Publish(context.Background(), strings.Repeat("B", 40), "armored key"); err == nil {
				t.Fatal("expected publication failure")
			}
			state := p.entries[stateKey(strings.Repeat("B", 40), "keyserver.ubuntu.com")]
			if state.Attempts != 1 || state.Final == tc.retryable || (tc.retryable && time.Until(state.NextAttempt) <= 0) || (!tc.retryable && !state.NextAttempt.IsZero()) {
				t.Fatalf("unexpected failure state: %+v", state)
			}
			if _, err := os.Stat(filepath.Join(p.path)); err != nil {
				t.Fatalf("durable retry state missing: %v", err)
			}
		})
	}
}

func TestPublisherRejectsInvalidAcknowledgmentAndEnforcesAttemptLimit(t *testing.T) {
	p, err := NewKeyserverPublisher(t.TempDir(), []string{"keys.openpgp.org"})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := strings.Repeat("C", 40)
	p.client.Transport = keyserverRoundTripper(func(*http.Request) (*http.Response, error) {
		return keyserverResponse(http.StatusOK, `{"key_fpr":"wrong","status":"ok"}`), nil
	})
	if err := p.Publish(context.Background(), fingerprint, "armored key"); err == nil {
		t.Fatal("invalid acknowledgment was accepted")
	}
	state := p.entries[stateKey(fingerprint, "keys.openpgp.org")]
	if !state.Final || state.Attempts != 1 {
		t.Fatalf("invalid acknowledgment state = %+v", state)
	}

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := p.recordFailure(fingerprint, "keyserver.ubuntu.com", true, errors.New("offline")); err == nil {
			t.Fatal("expected recorded failure")
		}
	}
	limited := p.entries[stateKey(fingerprint, "keyserver.ubuntu.com")]
	if !limited.Final || limited.Attempts != maxAttempts || !limited.NextAttempt.IsZero() {
		t.Fatalf("attempt limit state = %+v", limited)
	}
}
