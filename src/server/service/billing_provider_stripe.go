package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/httpretry"
)

const stripeAPIBase = "https://api.stripe.com"

// StripeProvider implements hosted one-time checkout and refunds. It never
// receives or stores card data; Stripe's hosted Checkout handles collection.
type StripeProvider struct {
	credentials func(context.Context) (map[string]string, error)
	client      *http.Client
}

func newStripeProvider(credentials func(context.Context) (map[string]string, error)) *StripeProvider {
	return &StripeProvider{credentials: credentials, client: &http.Client{Timeout: 15 * time.Second}}
}

func (p *StripeProvider) ID() string { return "stripe" }

func (p *StripeProvider) Capabilities() BillingCapabilities {
	return BillingCapabilities{Checkout: true, Recurring: true, Refund: true, PaymentMethods: true}
}

func (p *StripeProvider) ChargeRecurring(ctx context.Context, input BillingRecurringChargeRequest, credentials map[string]string, testMode bool) (string, error) {
	key := strings.TrimSpace(credentials["api_key"])
	if key == "" || input.CustomerReference == "" || input.PaymentMethodReference == "" || input.AmountMinor <= 0 || !validBillingCurrency(strings.ToUpper(input.Currency)) || input.IdempotencyKey == "" {
		return "", ErrBillingInvalid
	}
	form := url.Values{"amount": {strconv.FormatInt(input.AmountMinor, 10)}, "currency": {strings.ToLower(input.Currency)}, "customer": {input.CustomerReference}, "payment_method": {input.PaymentMethodReference}, "confirm": {"true"}, "off_session": {"true"}, "metadata[invoice_id]": {input.InvoiceID}, "metadata[billing_account_id]": {input.AccountID}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, stripeAPIBase+"/v1/payment_intents", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Idempotency-Key", input.IdempotencyKey)
	req.SetBasicAuth(key, "")
	var responseStatus int
	var result struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	err = httpretry.DoRequestWithResponse(p.client, req, 3, time.Second, func(response *http.Response) error {
		responseStatus = response.StatusCode
		if responseStatus == http.StatusPaymentRequired {
			return nil
		}
		if responseStatus < 200 || responseStatus >= 300 {
			return httpretry.StatusError(response)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		if readErr != nil {
			return readErr
		}
		if len(body) > 1<<20 {
			return fmt.Errorf("stripe response exceeds size limit")
		}
		if response.ContentLength > int64(len(body)) {
			return io.ErrUnexpectedEOF
		}
		return json.Unmarshal(body, &result)
	})
	if responseStatus == http.StatusPaymentRequired {
		return "", ErrBillingDeclined
	}
	if err != nil || responseStatus < 200 || responseStatus >= 300 {
		return "", ErrBillingProvider
	}
	if result.ID == "" {
		return "", ErrBillingProvider
	}
	if result.Status == "requires_action" {
		return result.ID, ErrBillingActionRequired
	}
	if result.Status != "succeeded" {
		return "", ErrBillingDeclined
	}
	return result.ID, nil
}

func (p *StripeProvider) ValidateCredentials(ctx context.Context, credentials map[string]string, testMode bool) error {
	key := strings.TrimSpace(credentials["api_key"])
	if !strings.HasPrefix(key, "sk_") || (testMode && !strings.HasPrefix(key, "sk_test_")) || (!testMode && !strings.HasPrefix(key, "sk_live_")) {
		return ErrBillingInvalid
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, stripeAPIBase+"/v1/account", nil)
	if err != nil {
		return err
	}
	request.SetBasicAuth(key, "")
	response, err := httpretry.DoRequest(p.client, request, 3, time.Second)
	if err != nil {
		return ErrBillingProvider
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return ErrBillingProvider
	}
	return nil
}

func (p *StripeProvider) CreateCheckout(ctx context.Context, input BillingCheckoutRequest, credentials map[string]string, testMode bool) (BillingCheckout, error) {
	key := strings.TrimSpace(credentials["api_key"])
	if key == "" || input.AmountMinor <= 0 || !validBillingCurrency(strings.ToUpper(input.Currency)) || strings.TrimSpace(input.IdempotencyKey) == "" {
		return BillingCheckout{}, ErrBillingInvalid
	}
	returnURL, err := url.Parse(input.ReturnURL)
	if err != nil || returnURL.Scheme != "https" || returnURL.Host == "" || returnURL.User != nil {
		return BillingCheckout{}, ErrBillingInvalid
	}
	form := url.Values{}
	form.Set("mode", "payment")
	form.Set("success_url", input.ReturnURL)
	form.Set("cancel_url", input.ReturnURL)
	form.Set("line_items[0][price_data][currency]", strings.ToLower(input.Currency))
	form.Set("line_items[0][price_data][unit_amount]", strconv.FormatInt(input.AmountMinor, 10))
	form.Set("line_items[0][price_data][product_data][name]", "Caslink invoice "+input.InvoiceID)
	form.Set("line_items[0][quantity]", "1")
	form.Set("metadata[billing_account_id]", input.AccountID)
	form.Set("metadata[invoice_id]", input.InvoiceID)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, stripeAPIBase+"/v1/checkout/sessions", strings.NewReader(form.Encode()))
	if err != nil {
		return BillingCheckout{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Idempotency-Key", input.IdempotencyKey)
	request.SetBasicAuth(key, "")
	var responseStatus int
	var result struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	}
	err = httpretry.DoRequestWithResponse(p.client, request, 3, time.Second, func(response *http.Response) error {
		responseStatus = response.StatusCode
		if responseStatus < 200 || responseStatus >= 300 {
			return httpretry.StatusError(response)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		if readErr != nil {
			return readErr
		}
		if len(body) > 1<<20 {
			return fmt.Errorf("stripe response exceeds size limit")
		}
		if response.ContentLength > int64(len(body)) {
			return io.ErrUnexpectedEOF
		}
		return json.Unmarshal(body, &result)
	})
	if err != nil || responseStatus < 200 || responseStatus >= 300 {
		return BillingCheckout{}, ErrBillingProvider
	}
	if result.ID == "" || result.URL == "" {
		return BillingCheckout{}, ErrBillingProvider
	}
	return BillingCheckout{ProviderReference: result.ID, RedirectURL: result.URL}, nil
}

// CreatePaymentMethodSetup creates a Stripe Customer and hosted Checkout setup
// session. The card details are collected only by Stripe; a signed webhook
// later supplies the verified customer and PaymentMethod identifiers.
func (p *StripeProvider) CreatePaymentMethodSetup(ctx context.Context, input BillingPaymentMethodSetupRequest, credentials map[string]string, testMode bool) (BillingCheckout, error) {
	key := strings.TrimSpace(credentials["api_key"])
	returnURL, err := url.Parse(input.ReturnURL)
	if key == "" || input.AccountID == "" || input.SetupID == "" || input.AccountEmail == "" || input.IdempotencyKey == "" || err != nil || returnURL.Scheme != "https" || returnURL.Host == "" || returnURL.User != nil {
		return BillingCheckout{}, ErrBillingInvalid
	}
	customerRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, stripeAPIBase+"/v1/customers", strings.NewReader(url.Values{"email": {input.AccountEmail}, "metadata[billing_account_id]": {input.AccountID}}.Encode()))
	if err != nil {
		return BillingCheckout{}, err
	}
	customerRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	customerRequest.Header.Set("Idempotency-Key", input.IdempotencyKey+":customer")
	customerRequest.SetBasicAuth(key, "")
	var customerStatus int
	var customer struct {
		ID string `json:"id"`
	}
	err = httpretry.DoRequestWithResponse(p.client, customerRequest, 3, time.Second, func(response *http.Response) error {
		customerStatus = response.StatusCode
		if customerStatus < 200 || customerStatus >= 300 {
			return httpretry.StatusError(response)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		if readErr != nil {
			return readErr
		}
		if len(body) > 1<<20 {
			return fmt.Errorf("stripe response exceeds size limit")
		}
		if response.ContentLength > int64(len(body)) {
			return io.ErrUnexpectedEOF
		}
		return json.Unmarshal(body, &customer)
	})
	if err != nil || customerStatus < 200 || customerStatus >= 300 {
		return BillingCheckout{}, ErrBillingProvider
	}
	if !strings.HasPrefix(customer.ID, "cus_") {
		return BillingCheckout{}, ErrBillingProvider
	}
	form := url.Values{"mode": {"setup"}, "customer": {customer.ID}, "success_url": {input.ReturnURL}, "cancel_url": {input.ReturnURL}, "setup_intent_data[metadata][billing_account_id]": {input.AccountID}, "setup_intent_data[metadata][billing_setup_id]": {input.SetupID}, "metadata[billing_account_id]": {input.AccountID}, "metadata[billing_setup_id]": {input.SetupID}}
	sessionRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, stripeAPIBase+"/v1/checkout/sessions", strings.NewReader(form.Encode()))
	if err != nil {
		return BillingCheckout{}, err
	}
	sessionRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	sessionRequest.Header.Set("Idempotency-Key", input.IdempotencyKey)
	sessionRequest.SetBasicAuth(key, "")
	var sessionStatus int
	var session struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	}
	err = httpretry.DoRequestWithResponse(p.client, sessionRequest, 3, time.Second, func(response *http.Response) error {
		sessionStatus = response.StatusCode
		if sessionStatus < 200 || sessionStatus >= 300 {
			return httpretry.StatusError(response)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		if readErr != nil {
			return readErr
		}
		if len(body) > 1<<20 {
			return fmt.Errorf("stripe response exceeds size limit")
		}
		if response.ContentLength > int64(len(body)) {
			return io.ErrUnexpectedEOF
		}
		return json.Unmarshal(body, &session)
	})
	if err != nil || sessionStatus < 200 || sessionStatus >= 300 {
		return BillingCheckout{}, ErrBillingProvider
	}
	if session.ID == "" || session.URL == "" {
		return BillingCheckout{}, ErrBillingProvider
	}
	return BillingCheckout{ProviderReference: session.ID, RedirectURL: session.URL, CustomerReference: customer.ID}, nil
}

func (p *StripeProvider) Refund(ctx context.Context, input BillingRefundRequest, credentials map[string]string, testMode bool) error {
	key := strings.TrimSpace(credentials["api_key"])
	if key == "" || !strings.HasPrefix(input.ProviderReference, "pi_") || input.AmountMinor <= 0 || !validBillingCurrency(strings.ToUpper(input.Currency)) || input.IdempotencyKey == "" {
		return ErrBillingInvalid
	}
	form := url.Values{"payment_intent": {input.ProviderReference}, "amount": {strconv.FormatInt(input.AmountMinor, 10)}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, stripeAPIBase+"/v1/refunds", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Idempotency-Key", input.IdempotencyKey)
	request.SetBasicAuth(key, "")
	response, err := httpretry.DoRequest(p.client, request, 3, time.Second)
	if err != nil {
		return ErrBillingProvider
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return ErrBillingProvider
	}
	return nil
}

func (*StripeProvider) Authorize(context.Context, BillingCheckoutRequest, map[string]string, bool) (string, error) {
	return "", ErrBillingUnsupported
}
func (*StripeProvider) Capture(context.Context, string, int64, string, string, map[string]string, bool) (string, error) {
	return "", ErrBillingUnsupported
}
func (*StripeProvider) CreateProviderSubscription(context.Context, BillingCheckoutRequest, map[string]string, bool) (string, error) {
	return "", ErrBillingUnsupported
}
func (p *StripeProvider) CancelProviderSubscription(ctx context.Context, reference string, credentials map[string]string, _ bool) error {
	return p.deleteResource(ctx, "/v1/subscriptions/"+url.PathEscape(reference), strings.TrimSpace(credentials["api_key"]))
}
func (*StripeProvider) LookupTransaction(context.Context, string, map[string]string, bool) (BillingTransaction, error) {
	return BillingTransaction{}, ErrBillingUnsupported
}
func (*StripeProvider) ListTransactions(context.Context, string, map[string]string, bool) ([]BillingTransaction, error) {
	return nil, ErrBillingUnsupported
}

func (p *StripeProvider) DeleteBillingCustomer(ctx context.Context, reference string, credentials map[string]string, _ bool) error {
	if !strings.HasPrefix(reference, "cus_") {
		return ErrBillingInvalid
	}
	return p.deleteResource(ctx, "/v1/customers/"+url.PathEscape(reference), strings.TrimSpace(credentials["api_key"]))
}

func (p *StripeProvider) DeleteBillingPaymentMethod(ctx context.Context, reference string, credentials map[string]string, _ bool) error {
	customer, method, ok := strings.Cut(reference, ":")
	if !ok || !strings.HasPrefix(customer, "cus_") || !strings.HasPrefix(method, "pm_") {
		return ErrBillingInvalid
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, stripeAPIBase+"/v1/payment_methods/"+url.PathEscape(method)+"/detach", strings.NewReader(""))
	if err != nil {
		return err
	}
	request.SetBasicAuth(strings.TrimSpace(credentials["api_key"]), "")
	response, err := httpretry.DoRequest(p.client, request, 3, time.Second)
	if err != nil {
		return ErrBillingProvider
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	if response.StatusCode == http.StatusNotFound {
		return nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return ErrBillingProvider
	}
	return nil
}

func (p *StripeProvider) deleteResource(ctx context.Context, path, key string) error {
	if key == "" {
		return ErrBillingInvalid
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, stripeAPIBase+path, nil)
	if err != nil {
		return err
	}
	request.SetBasicAuth(key, "")
	response, err := httpretry.DoRequest(p.client, request, 3, time.Second)
	if err != nil {
		return ErrBillingProvider
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	if response.StatusCode == http.StatusNotFound {
		return nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return ErrBillingProvider
	}
	return nil
}

func (p *StripeProvider) ValidateWebhook(ctx context.Context, body []byte, headers httpHeader) (BillingWebhook, error) {
	if p.credentials == nil || headers == nil {
		return BillingWebhook{}, ErrBillingInvalid
	}
	credentials, err := p.credentials(ctx)
	if err != nil {
		return BillingWebhook{}, err
	}
	secret := strings.TrimSpace(credentials["webhook_secret"])
	if secret == "" || len(body) == 0 || len(body) > 1<<20 {
		return BillingWebhook{}, ErrBillingInvalid
	}
	var timestamp string
	var signatures []string
	for _, part := range strings.Split(headers.Get("Stripe-Signature"), ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch key {
		case "t":
			timestamp = value
		case "v1":
			signatures = append(signatures, value)
		}
	}
	timeValue, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || time.Since(time.Unix(timeValue, 0)) > 5*time.Minute || time.Until(time.Unix(timeValue, 0)) > 5*time.Minute {
		return BillingWebhook{}, ErrBillingInvalid
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = fmt.Fprintf(mac, "%s.", timestamp)
	_, _ = mac.Write(body)
	want := mac.Sum(nil)
	verified := false
	for _, signature := range signatures {
		got, decodeErr := hex.DecodeString(signature)
		if decodeErr == nil && hmac.Equal(want, got) {
			verified = true
			break
		}
	}
	if !verified {
		return BillingWebhook{}, ErrBillingInvalid
	}
	var event struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		Data struct {
			Object struct {
				ID string `json:"id"`
			} `json:"object"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &event) != nil || event.ID == "" || event.Type == "" {
		return BillingWebhook{}, ErrBillingInvalid
	}
	return BillingWebhook{EventID: event.ID, EventType: event.Type, Reference: event.Data.Object.ID, Payload: append(json.RawMessage(nil), body...)}, nil
}

var _ BillingProvider = (*StripeProvider)(nil)
var _ BillingProviderLifecycle = (*StripeProvider)(nil)
