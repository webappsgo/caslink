package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type billingProviderRewriteTransport struct {
	target *url.URL
}

func (transport billingProviderRewriteTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	forwarded := request.Clone(request.Context())
	forwarded.URL.Scheme = transport.target.Scheme
	forwarded.URL.Host = transport.target.Host
	forwarded.Host = transport.target.Host
	return http.DefaultTransport.RoundTrip(forwarded)
}

func billingProviderClient(server *httptest.Server) *http.Client {
	target, err := url.Parse(server.URL)
	if err != nil {
		panic(err)
	}
	return &http.Client{Transport: billingProviderRewriteTransport{target: target}}
}

func TestStripeProviderPaymentMethodSetup(t *testing.T) {
	var seenCustomer, seenSetup bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("setup request method = %s", r.Method)
		}
		switch r.URL.Path {
		case "/v1/customers":
			seenCustomer = true
			if r.Header.Get("Idempotency-Key") != "setup-key:customer" {
				t.Errorf("customer idempotency key = %q", r.Header.Get("Idempotency-Key"))
			}
			body, _ := io.ReadAll(r.Body)
			values, _ := url.ParseQuery(string(body))
			if values.Get("email") != "billing@example.test" || values.Get("metadata[billing_account_id]") != "account-2" {
				t.Errorf("customer form values = %v", values)
			}
			_, _ = io.WriteString(w, `{"id":"cus_2"}`)
		case "/v1/checkout/sessions":
			seenSetup = true
			if r.Header.Get("Idempotency-Key") != "setup-key" {
				t.Errorf("setup idempotency key = %q", r.Header.Get("Idempotency-Key"))
			}
			body, _ := io.ReadAll(r.Body)
			values, _ := url.ParseQuery(string(body))
			if values.Get("mode") != "setup" || values.Get("customer") != "cus_2" || values.Get("metadata[billing_setup_id]") != "setup-2" {
				t.Errorf("setup form values = %v", values)
			}
			_, _ = io.WriteString(w, `{"id":"cs_setup","url":"https://checkout.stripe.com/c/setup"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	provider := newStripeProvider(nil)
	provider.client = billingProviderClient(server)
	checkout, err := provider.CreatePaymentMethodSetup(context.Background(), BillingPaymentMethodSetupRequest{AccountID: "account-2", AccountEmail: "billing@example.test", SetupID: "setup-2", ReturnURL: "https://caslink.example/return", IdempotencyKey: "setup-key"}, map[string]string{"api_key": "sk_test_key"}, true)
	if err != nil || checkout.ProviderReference != "cs_setup" || checkout.CustomerReference != "cus_2" || checkout.RedirectURL != "https://checkout.stripe.com/c/setup" {
		t.Fatalf("CreatePaymentMethodSetup = %+v, %v", checkout, err)
	}
	if !seenCustomer || !seenSetup {
		t.Fatalf("Stripe setup calls: customer=%v checkout=%v", seenCustomer, seenSetup)
	}
}

func TestProviderCredentialValidation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/account":
			if user, _, ok := r.BasicAuth(); !ok || user != "sk_test_key" {
				t.Errorf("Stripe account auth = %q, %v", user, ok)
			}
		case "/transactions":
			if r.URL.Query().Get("per_page") != "1" || r.Header.Get("Authorization") != "Bearer paddle-key" {
				t.Errorf("Paddle validation request query/auth = %q/%q", r.URL.RawQuery, r.Header.Get("Authorization"))
			}
		default:
			http.NotFound(w, r)
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	defer server.Close()
	stripe := newStripeProvider(nil)
	stripe.client = billingProviderClient(server)
	if err := stripe.ValidateCredentials(context.Background(), map[string]string{"api_key": "sk_test_key"}, true); err != nil {
		t.Fatalf("Stripe ValidateCredentials: %v", err)
	}
	if err := stripe.ValidateCredentials(context.Background(), map[string]string{"api_key": "sk_live_key"}, true); err != ErrBillingInvalid {
		t.Fatalf("wrong Stripe key mode error = %v", err)
	}
	paddle := newPaddleProvider(nil, nil)
	paddle.client = billingProviderClient(server)
	if err := paddle.ValidateCredentials(context.Background(), map[string]string{"api_key": "paddle-key"}, true); err != nil {
		t.Fatalf("Paddle ValidateCredentials: %v", err)
	}
}

func TestStripeProviderHostedCheckoutAndRefund(t *testing.T) {
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if user, password, ok := r.BasicAuth(); !ok || user != "sk_test_key" || password != "" {
			t.Errorf("Stripe BasicAuth = %q, %q, %v", user, password, ok)
		}
		switch r.URL.Path {
		case "/v1/checkout/sessions":
			if r.Method != http.MethodPost || r.Header.Get("Idempotency-Key") != "checkout-key" {
				t.Errorf("checkout method/idempotency key = %s/%q", r.Method, r.Header.Get("Idempotency-Key"))
			}
			body, _ := io.ReadAll(r.Body)
			values, _ := url.ParseQuery(string(body))
			for key, want := range map[string]string{
				"mode":                                   "payment",
				"line_items[0][price_data][unit_amount]": "1250",
				"line_items[0][price_data][currency]":    "usd",
				"metadata[billing_account_id]":           "account-1",
				"metadata[invoice_id]":                   "invoice-1",
			} {
				if values.Get(key) != want {
					t.Errorf("checkout field %s = %q, want %q", key, values.Get(key), want)
				}
			}
			_, _ = io.WriteString(w, `{"id":"cs_123","url":"https://checkout.stripe.com/c/pay"}`)
		case "/v1/refunds":
			if r.Method != http.MethodPost || r.Header.Get("Idempotency-Key") != "refund-key" {
				t.Errorf("refund method/idempotency key = %s/%q", r.Method, r.Header.Get("Idempotency-Key"))
			}
			body, _ := io.ReadAll(r.Body)
			values, _ := url.ParseQuery(string(body))
			if values.Get("payment_intent") != "pi_123" || values.Get("amount") != "1250" {
				t.Errorf("refund form = %v", values)
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	provider := newStripeProvider(nil)
	provider.client = billingProviderClient(server)
	credentials := map[string]string{"api_key": "sk_test_key"}
	input := BillingCheckoutRequest{AccountID: "account-1", InvoiceID: "invoice-1", AmountMinor: 1250, Currency: "USD", ReturnURL: "https://caslink.example/return", IdempotencyKey: "checkout-key"}

	checkout, err := provider.CreateCheckout(context.Background(), input, credentials, true)
	if err != nil || checkout.ProviderReference != "cs_123" || checkout.RedirectURL != "https://checkout.stripe.com/c/pay" {
		t.Fatalf("CreateCheckout = %+v, %v", checkout, err)
	}
	if _, err := provider.CreateCheckout(context.Background(), BillingCheckoutRequest{AmountMinor: -1}, credentials, true); err != ErrBillingInvalid {
		t.Fatalf("invalid checkout error = %v", err)
	}
	if err := provider.Refund(context.Background(), BillingRefundRequest{ProviderReference: "pi_123", AmountMinor: 1250, Currency: "USD", IdempotencyKey: "refund-key"}, credentials, true); err != nil {
		t.Fatalf("Refund: %v", err)
	}
	if requests != 2 {
		t.Fatalf("provider HTTP request count = %d, want checkout and refund", requests)
	}
}

func TestStripeIdempotentChargeRetriesTruncatedResponse(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path != "/v1/payment_intents" || r.Header.Get("Idempotency-Key") != "retry-charge" {
			t.Errorf("request path/idempotency key = %q/%q", r.URL.Path, r.Header.Get("Idempotency-Key"))
		}
		if requests == 1 {
			w.Header().Set("Content-Length", "128")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"id":"pi_123","status":`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"pi_123","status":"succeeded"}`)
	}))
	defer server.Close()
	provider := newStripeProvider(nil)
	provider.client = billingProviderClient(server)

	reference, err := provider.ChargeRecurring(context.Background(), BillingRecurringChargeRequest{
		AccountID: "account-1", InvoiceID: "invoice-1", CustomerReference: "cus_1",
		PaymentMethodReference: "pm_1", AmountMinor: 500, Currency: "USD", IdempotencyKey: "retry-charge",
	}, map[string]string{"api_key": "sk_test_key"}, true)
	if err != nil || reference != "pi_123" || requests != 2 {
		t.Fatalf("ChargeRecurring = %q, %v, requests=%d; want pi_123, nil, 2", reference, err, requests)
	}
}

func TestStripeProviderRecurringChargeResponses(t *testing.T) {
	for _, test := range []struct {
		name    string
		status  int
		body    string
		wantRef string
		wantErr error
	}{
		{name: "success", status: http.StatusOK, body: `{"id":"pi_ok","status":"succeeded"}`, wantRef: "pi_ok"},
		{name: "customer action", status: http.StatusOK, body: `{"id":"pi_action","status":"requires_action"}`, wantRef: "pi_action", wantErr: ErrBillingActionRequired},
		{name: "declined", status: http.StatusPaymentRequired, body: `{}`, wantErr: ErrBillingDeclined},
		{name: "provider failure", status: http.StatusBadGateway, body: `{}`, wantErr: ErrBillingProvider},
		{name: "malformed response", status: http.StatusOK, body: `{`, wantErr: ErrBillingProvider},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/payment_intents" || r.Header.Get("Idempotency-Key") != "retry-key" {
					t.Errorf("request path/key = %q/%q", r.URL.Path, r.Header.Get("Idempotency-Key"))
				}
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, test.body)
			}))
			defer server.Close()
			provider := newStripeProvider(nil)
			provider.client = billingProviderClient(server)
			got, err := provider.ChargeRecurring(context.Background(), BillingRecurringChargeRequest{AccountID: "acct", InvoiceID: "inv", CustomerReference: "cus_1", PaymentMethodReference: "pm_1", AmountMinor: 500, Currency: "USD", IdempotencyKey: "retry-key"}, map[string]string{"api_key": "sk_test_key"}, true)
			if got != test.wantRef || err != test.wantErr {
				t.Fatalf("ChargeRecurring = %q, %v; want %q, %v", got, err, test.wantRef, test.wantErr)
			}
		})
	}
}

func TestPaddleCheckoutDoesNotRetryTruncatedResponse(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if got := r.Header.Get("Idempotency-Key"); got != "" {
			t.Errorf("Paddle transaction sent unsupported idempotency header %q", got)
		}
		w.Header().Set("Content-Length", "128")
		_, _ = io.WriteString(w, `{"data":`)
	}))
	defer server.Close()
	provider := newPaddleProvider(nil, nil)
	provider.client = billingProviderClient(server)
	_, err := provider.CreateCheckout(context.Background(), BillingCheckoutRequest{
		AccountID: "account-1", PlanID: "plan-1", InvoiceID: "invoice-1",
		ReturnURL: "https://caslink.example/return", IdempotencyKey: "checkout-1",
	}, map[string]string{"api_key": "paddle-key", "price_id_plan-1": "pri_123"}, true)
	if err == nil {
		t.Fatal("truncated Paddle transaction response unexpectedly succeeded")
	}
	if calls != 1 {
		t.Fatalf("Paddle transaction create calls = %d, want one non-retried request", calls)
	}
}

func TestPaddleProviderCheckoutAndSignedWebhook(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/transactions" || r.Header.Get("Authorization") != "Bearer paddle-key" {
			t.Errorf("Paddle request = %s %s authorization=%q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		}
		_, _ = io.WriteString(w, `{"data":{"id":"txn_123","checkout":{"url":"https://checkout.paddle.com/txn_123"}}}`)
	}))
	defer server.Close()
	provider := newPaddleProvider(nil, nil)
	provider.client = billingProviderClient(server)
	checkout, err := provider.CreateCheckout(context.Background(), BillingCheckoutRequest{AccountID: "account-1", PlanID: "plan-1", InvoiceID: "invoice-1", ReturnURL: "https://caslink.example/return", IdempotencyKey: "checkout-1"}, map[string]string{"api_key": "paddle-key", "price_id_plan-1": "pri_123"}, true)
	if err != nil || checkout.ProviderReference != "txn_123" || checkout.RedirectURL != "https://checkout.paddle.com/txn_123" {
		t.Fatalf("Paddle CreateCheckout = %+v, %v", checkout, err)
	}
	if _, err := provider.CreateCheckout(context.Background(), BillingCheckoutRequest{AccountID: "account-1", PlanID: "plan-1", InvoiceID: "invoice-1", ReturnURL: "http://caslink.example/return"}, map[string]string{"api_key": "paddle-key", "price_id_plan-1": "pri_123"}, true); err != ErrBillingInvalid {
		t.Fatalf("insecure return URL error = %v", err)
	}

	webhookProvider := newPaddleProvider(func(context.Context) (map[string]string, error) {
		return map[string]string{"webhook_secret": "paddle-secret"}, nil
	}, nil)
	webhookProvider.client = billingProviderClient(server)
	body := []byte(`{"event_id":"evt_1","event_type":"transaction.completed","data":{"id":"txn_123"}}`)
	timestamp := fmt.Sprint(time.Now().Unix())
	mac := hmac.New(sha256.New, []byte("paddle-secret"))
	_, _ = fmt.Fprintf(mac, "%s:", timestamp)
	_, _ = mac.Write(body)
	header := http.Header{"Paddle-Signature": []string{"ts=" + timestamp + ";h1=" + hex.EncodeToString(mac.Sum(nil))}}
	webhook, err := webhookProvider.ValidateWebhook(context.Background(), body, header)
	if err != nil || webhook.EventID != "evt_1" || webhook.EventType != "transaction.completed" || webhook.Reference != "txn_123" {
		t.Fatalf("Paddle ValidateWebhook = %+v, %v", webhook, err)
	}
	header.Set("Paddle-Signature", "ts=1;h1="+hex.EncodeToString(mac.Sum(nil)))
	if _, err := webhookProvider.ValidateWebhook(context.Background(), body, header); err != ErrBillingInvalid {
		t.Fatalf("expired Paddle signature error = %v", err)
	}
}

func TestBillingSubscriptionLookupsRetryTruncatedBodies(t *testing.T) {
	paddleLookups, paypalLookups := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/subscriptions/paddle-sub":
			paddleLookups++
			if paddleLookups == 1 {
				w.Header().Set("Content-Length", "128")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"data":{"status":`)
				return
			}
			_, _ = io.WriteString(w, `{"data":{"status":"active"}}`)
		case "/v1/oauth2/token":
			_, _ = io.WriteString(w, `{"access_token":"access-token"}`)
		case "/v1/billing/subscriptions/paypal-sub":
			paypalLookups++
			if paypalLookups == 1 {
				w.Header().Set("Content-Length", "128")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"status":`)
				return
			}
			_, _ = io.WriteString(w, `{"status":"ACTIVE"}`)
		case "/v1/billing/subscriptions/paypal-sub/cancel":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	paddle := newPaddleProvider(nil, nil)
	paddle.client = billingProviderClient(server)
	status, err := paddle.subscriptionStatus(context.Background(), "paddle-sub", map[string]string{"api_key": "paddle-key"}, true)
	if err != nil || status != "active" || paddleLookups != 2 {
		t.Fatalf("Paddle subscription lookup = %q, %v, requests=%d; want active, nil, 2", status, err, paddleLookups)
	}

	paypal := newPayPalProvider(nil, nil)
	paypal.client = billingProviderClient(server)
	err = paypal.CancelProviderSubscription(context.Background(), "paypal-sub", map[string]string{"client_id": "client", "client_secret": "secret"}, true)
	if err != nil || paypalLookups != 2 {
		t.Fatalf("PayPal subscription cancellation = %v, lookups=%d; want nil and 2", err, paypalLookups)
	}
}

func TestPayPalIdempotentCheckoutRetriesTruncatedResponse(t *testing.T) {
	checkoutRequests := 0
	requestID := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/oauth2/token":
			_, _ = io.WriteString(w, `{"access_token":"access-token"}`)
		case "/v2/checkout/orders":
			checkoutRequests++
			gotID := r.Header.Get("PayPal-Request-Id")
			if requestID == "" {
				requestID = gotID
			} else if requestID != gotID {
				t.Errorf("PayPal request ID changed across attempts: %q != %q", gotID, requestID)
			}
			if gotID == "" {
				t.Error("PayPal request ID missing")
			}
			if checkoutRequests == 1 {
				w.Header().Set("Content-Length", "128")
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{"id":"order-1","links":`)
				return
			}
			_, _ = io.WriteString(w, `{"id":"order-1","links":[{"rel":"approve","href":"https://checkout.paypal.example/order-1"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	provider := newPayPalProvider(nil, nil)
	provider.client = billingProviderClient(server)

	checkout, err := provider.CreateCheckout(context.Background(), BillingCheckoutRequest{
		AccountID: "account-1", InvoiceID: "invoice-1", AmountMinor: 1250, Currency: "USD",
		ReturnURL: "https://caslink.example/return", IdempotencyKey: "paypal-checkout-retry",
	}, map[string]string{"client_id": "client", "client_secret": "secret"}, true)
	if err != nil || checkout.ProviderReference != "order-1" || checkoutRequests != 2 {
		t.Fatalf("PayPal CreateCheckout = %+v, %v, requests=%d; want order-1, nil, 2", checkout, err, checkoutRequests)
	}
}

func TestPayPalProviderCheckoutRefundAndWebhookVerification(t *testing.T) {
	var orderRequests, refundRequests, webhookChecks int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/oauth2/token":
			user, password, ok := r.BasicAuth()
			if !ok || user != "client-id" || password != "client-secret" {
				t.Errorf("OAuth credentials = %q/%q/%v", user, password, ok)
			}
			_, _ = io.WriteString(w, `{"access_token":"access-token"}`)
		case "/v2/checkout/orders":
			orderRequests++
			if r.Header.Get("Authorization") != "Bearer access-token" || r.Header.Get("PayPal-Request-Id") == "" {
				t.Errorf("order auth/request ID = %q/%q", r.Header.Get("Authorization"), r.Header.Get("PayPal-Request-Id"))
			}
			_, _ = io.WriteString(w, `{"id":"order-1","links":[{"rel":"approve","href":"https://www.sandbox.paypal.com/checkoutnow?token=order-1"}]}`)
		case "/v2/payments/captures/cap-1/refund":
			refundRequests++
			if r.Header.Get("PayPal-Request-Id") == "" {
				t.Error("refund missing idempotency header")
			}
			_, _ = io.WriteString(w, `{}`)
		case "/v1/notifications/verify-webhook-signature":
			webhookChecks++
			if r.Header.Get("Authorization") != "Bearer access-token" {
				t.Errorf("webhook verification auth = %q", r.Header.Get("Authorization"))
			}
			_, _ = io.WriteString(w, `{"verification_status":"SUCCESS"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	credentials := map[string]string{"client_id": "client-id", "client_secret": "client-secret", "webhook_id": "webhook-1"}
	provider := newPayPalProvider(nil, nil)
	provider.client = billingProviderClient(server)
	checkout, err := provider.CreateCheckout(context.Background(), BillingCheckoutRequest{AccountID: "account-1", InvoiceID: "invoice-1", AmountMinor: 1234, Currency: "USD", ReturnURL: "https://caslink.example/return", IdempotencyKey: "checkout-key"}, credentials, true)
	if err != nil || checkout.ProviderReference != "order-1" || !strings.Contains(checkout.RedirectURL, "sandbox.paypal.com") {
		t.Fatalf("PayPal CreateCheckout = %+v, %v", checkout, err)
	}
	if err := provider.Refund(context.Background(), BillingRefundRequest{ProviderReference: "cap-1", AmountMinor: 500, Currency: "USD", IdempotencyKey: "refund-key"}, credentials, true); err != nil {
		t.Fatalf("PayPal Refund: %v", err)
	}
	if orderRequests != 1 || refundRequests != 1 {
		t.Fatalf("PayPal requests orders=%d refunds=%d", orderRequests, refundRequests)
	}

	webhookProvider := newPayPalProvider(func(context.Context) (map[string]string, error) { return credentials, nil }, func(context.Context) (bool, error) { return true, nil })
	webhookProvider.client = billingProviderClient(server)
	body := []byte(`{"id":"evt_1","event_type":"PAYMENT.CAPTURE.COMPLETED","resource":{"id":"cap-1"}}`)
	headers := http.Header{"Paypal-Auth-Algo": []string{"SHA256withRSA"}, "Paypal-Cert-Url": []string{"https://api.paypal.com/cert"}, "Paypal-Transmission-Id": []string{"transmission-1"}, "Paypal-Transmission-Sig": []string{"signature"}, "Paypal-Transmission-Time": []string{time.Now().UTC().Format(time.RFC3339)}}
	webhook, err := webhookProvider.ValidateWebhook(context.Background(), body, headers)
	if err != nil || webhook.EventID != "evt_1" || webhook.EventType != "PAYMENT.CAPTURE.COMPLETED" || webhook.Reference != "cap-1" {
		t.Fatalf("PayPal ValidateWebhook = %+v, %v", webhook, err)
	}
	if webhookChecks != 1 {
		t.Fatalf("PayPal webhook verification requests = %d, want 1", webhookChecks)
	}
}
