package extauth

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"errors"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/supatype/saml"
)

func TestMemorySAMLReplayCache(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cache := &MemorySAMLReplayCache{Now: func() time.Time { return now }}
	expires := now.Add(time.Minute)
	if err := cache.Consume("first", expires); err != nil {
		t.Fatalf("Consume(first) error = %v", err)
	}
	if err := cache.Consume("first", expires); err != saml.ErrAssertionReplayed {
		t.Fatalf("Consume(replay) error = %v, want replay error", err)
	}
	for _, tc := range []struct {
		id      string
		expires time.Time
	}{
		{"", now.Add(time.Minute)},
		{"expired", now},
	} {
		if err := cache.Consume(tc.id, tc.expires); err == nil {
			t.Errorf("Consume(%q) accepted invalid entry", tc.id)
		}
	}
	now = now.Add(2 * time.Minute)
	if err := cache.Consume("first", now.Add(time.Minute)); err != nil {
		t.Fatalf("Consume(expired ID reused) error = %v", err)
	}
}

func TestSAMLProviderServiceReusesAndReplacesInstances(t *testing.T) {
	service := NewSAMLProviderService()
	builds := 0
	build := func() (*saml.ServiceProvider, error) {
		builds++
		return &saml.ServiceProvider{}, nil
	}
	first, err := service.getOrBuild("provider", "revision-1", build)
	if err != nil {
		t.Fatal(err)
	}
	reused, err := service.getOrBuild("provider", "revision-1", build)
	if err != nil || reused != first || builds != 1 {
		t.Fatalf("unchanged provider instance = %p, %v; builds=%d", reused, err, builds)
	}
	replaced, err := service.getOrBuild("provider", "revision-2", build)
	if err != nil || replaced == first || builds != 2 {
		t.Fatalf("changed provider instance = %p, %v; builds=%d", replaced, err, builds)
	}
	if _, err := service.getOrBuild("provider", "revision-3", func() (*saml.ServiceProvider, error) {
		builds++
		return nil, errors.New("invalid provider")
	}); err == nil {
		t.Fatal("invalid replacement unexpectedly succeeded")
	}
	if _, err := service.getOrBuild("provider", "revision-2", build); err != nil || builds != 4 {
		t.Fatalf("provider instance was not rebuilt after invalid replacement: err=%v builds=%d", err, builds)
	}
	service.Remove("provider")
	if len(service.providers) != 0 {
		t.Fatalf("Remove left providers = %v", service.providers)
	}
	_, err = service.getOrBuild("retained", "revision-1", build)
	if err != nil {
		t.Fatal(err)
	}
	service.Retain(nil)
	if len(service.providers) != 0 {
		t.Fatalf("Retain left providers = %v", service.providers)
	}
}

func TestSAMLProviderServiceBuildsOnceForConcurrentRequests(t *testing.T) {
	service := NewSAMLProviderService()
	var builds atomic.Int32
	start := make(chan struct{})
	var workers sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			_, err := service.getOrBuild("provider", "same-revision", func() (*saml.ServiceProvider, error) {
				builds.Add(1)
				return &saml.ServiceProvider{}, nil
			})
			errs <- err
		}()
	}
	close(start)
	workers.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent provider lookup: %v", err)
		}
	}
	if got := builds.Load(); got != 1 {
		t.Fatalf("concurrent identical revision built %d SP instances, want 1", got)
	}
}

func TestValidateSAMLAssertionWindow(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	acs, _ := url.Parse("https://service.test/acs")
	valid := func() *saml.Assertion {
		return &saml.Assertion{
			Conditions: &saml.Conditions{NotBefore: now.Add(-time.Minute), NotOnOrAfter: now.Add(time.Minute)},
			Subject: &saml.Subject{SubjectConfirmations: []saml.SubjectConfirmation{{
				SubjectConfirmationData: &saml.SubjectConfirmationData{Recipient: acs.String(), NotBefore: now.Add(-time.Minute), NotOnOrAfter: now.Add(time.Minute)},
			}}},
		}
	}
	cases := []struct {
		name   string
		mutate func(*saml.Assertion)
		wantOK bool
	}{
		{name: "valid", wantOK: true},
		{name: "no conditions", mutate: func(a *saml.Assertion) { a.Conditions = nil }},
		{name: "not yet valid", mutate: func(a *saml.Assertion) { a.Conditions.NotBefore = now.Add(4 * time.Minute) }},
		{name: "expired", mutate: func(a *saml.Assertion) { a.Conditions.NotOnOrAfter = now.Add(-4 * time.Minute) }},
		{name: "no subject", mutate: func(a *saml.Assertion) { a.Subject = nil }},
		{name: "empty confirmations", mutate: func(a *saml.Assertion) { a.Subject.SubjectConfirmations = nil }},
		{name: "wrong recipient", mutate: func(a *saml.Assertion) {
			a.Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient = "https://other.test/acs"
		}},
		{name: "missing confirmation data", mutate: func(a *saml.Assertion) { a.Subject.SubjectConfirmations[0].SubjectConfirmationData = nil }},
		{name: "confirmation outside window", mutate: func(a *saml.Assertion) {
			a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = now.Add(-4 * time.Minute)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertion := valid()
			if tc.mutate != nil {
				tc.mutate(assertion)
			}
			err := validateSAMLAssertionWindow(assertion, *acs, now, 2*time.Minute)
			if (err == nil) != tc.wantOK {
				t.Fatalf("validateSAMLAssertionWindow() error = %v, wantOK=%v", err, tc.wantOK)
			}
		})
	}
}

func TestSafeSAMLURL(t *testing.T) {
	for input, want := range map[string]bool{
		"https://id.test/sso":           true,
		"http://localhost/sso":          true,
		"http://127.0.0.1/sso":          true,
		"http://[::1]/sso":              true,
		"http://id.test/sso":            false,
		"https://user:pass@id.test/sso": false,
		"https://id.test/sso#fragment":  false,
		"file:///tmp/idp":               false,
	} {
		u, _ := url.Parse(input)
		if got := safeSAMLURL(u); got != want {
			t.Errorf("safeSAMLURL(%q) = %v, want %v", input, got, want)
		}
	}
	if safeSAMLURL(nil) {
		t.Fatal("safeSAMLURL(nil) = true")
	}
}

func TestDecodeSAMLRedirectRequest(t *testing.T) {
	plain := []byte("<AuthnRequest ID=\"_request\"/>")
	var compressed bytes.Buffer
	w, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for name, encoded := range map[string]string{
		"raw URL base64": base64.RawStdEncoding.EncodeToString(compressed.Bytes()),
		"padded base64":  base64.StdEncoding.EncodeToString(compressed.Bytes()),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := decodeSAMLRedirectRequest(encoded)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("decodeSAMLRedirectRequest() = %q, %v", got, err)
			}
		})
	}
	for _, encoded := range []string{"", "not-base64"} {
		if _, err := decodeSAMLRedirectRequest(encoded); err == nil {
			t.Errorf("decodeSAMLRedirectRequest(%q) accepted invalid input", encoded)
		}
	}
}
