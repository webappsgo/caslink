package service

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type billingWebhookRoundTripper struct {
	requests atomic.Int64
}

func (r *billingWebhookRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	r.requests.Add(1)
	body := `{"access_token":"test-token"}`
	if strings.HasSuffix(request.URL.Path, "/verify-webhook-signature") {
		body = `{"verification_status":"SUCCESS"}`
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    request,
	}, nil
}

func TestPayPalWebhookVerificationRespectsCanceledRequestContext(t *testing.T) {
	transport := &billingWebhookRoundTripper{}
	provider := newPayPalProvider(
		func(context.Context) (map[string]string, error) {
			return map[string]string{"client_id": "client", "client_secret": "secret", "webhook_id": "webhook"}, nil
		},
		func(context.Context) (bool, error) { return true, nil },
	)
	provider.client = &http.Client{Transport: transport}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	body := []byte(`{"id":"event-1","event_type":"PAYMENT.CAPTURE.COMPLETED","resource":{"id":"capture-1"}}`)
	headers := http.Header{
		"Paypal-Auth-Algo":         []string{"SHA256withRSA"},
		"Paypal-Cert-Url":          []string{"https://api.paypal.com/cert"},
		"Paypal-Transmission-Id":   []string{"transmission-1"},
		"Paypal-Transmission-Sig":  []string{"signature"},
		"Paypal-Transmission-Time": []string{time.Now().UTC().Format(time.RFC3339)},
	}

	if _, err := provider.ValidateWebhook(ctx, body, headers); err == nil {
		t.Fatal("ValidateWebhook succeeded with a canceled request context")
	}
	if got := transport.requests.Load(); got != 0 {
		t.Fatalf("outbound PayPal requests = %d with canceled context, want 0", got)
	}
}
