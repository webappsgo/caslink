package service

import (
	"bytes"
	"context"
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

// PayPalProvider uses Orders v2 with server-side OAuth credentials and signed webhooks.
type PayPalProvider struct {
	credentials func(context.Context) (map[string]string, error)
	testMode    func(context.Context) (bool, error)
	client      *http.Client
}

func newPayPalProvider(credentials func(context.Context) (map[string]string, error), testMode func(context.Context) (bool, error)) *PayPalProvider {
	return &PayPalProvider{credentials: credentials, testMode: testMode, client: &http.Client{Timeout: 15 * time.Second}}
}

func (*PayPalProvider) ID() string { return "paypal" }
func (*PayPalProvider) Capabilities() BillingCapabilities {
	return BillingCapabilities{Checkout: true, Refund: true}
}

func (p *PayPalProvider) apiBase(testMode bool) string {
	if testMode {
		return "https://api-m.sandbox.paypal.com"
	}
	return "https://api-m.paypal.com"
}

func (p *PayPalProvider) accessToken(ctx context.Context, credentials map[string]string, testMode bool) (string, error) {
	clientID, secret := strings.TrimSpace(credentials["client_id"]), strings.TrimSpace(credentials["client_secret"])
	if clientID == "" || secret == "" {
		return "", ErrBillingInvalid
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.apiBase(testMode)+"/v1/oauth2/token", strings.NewReader("grant_type=client_credentials"))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(clientID, secret)
	response, err := httpretry.DoRequest(p.client, request, 3, time.Second)
	if err != nil {
		return "", ErrBillingProvider
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
		return "", ErrBillingProvider
	}
	var result struct {
		AccessToken string `json:"access_token"`
	}
	if json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result) != nil || result.AccessToken == "" {
		return "", ErrBillingProvider
	}
	return result.AccessToken, nil
}

func (p *PayPalProvider) ValidateCredentials(ctx context.Context, credentials map[string]string, testMode bool) error {
	_, err := p.accessToken(ctx, credentials, testMode)
	return err
}

func (p *PayPalProvider) CreateCheckout(ctx context.Context, input BillingCheckoutRequest, credentials map[string]string, testMode bool) (BillingCheckout, error) {
	if input.AmountMinor <= 0 || !validBillingCurrency(strings.ToUpper(input.Currency)) || strings.TrimSpace(input.IdempotencyKey) == "" {
		return BillingCheckout{}, ErrBillingInvalid
	}
	returnURL, err := url.Parse(input.ReturnURL)
	if err != nil || returnURL.Scheme != "https" || returnURL.Host == "" || returnURL.User != nil {
		return BillingCheckout{}, ErrBillingInvalid
	}
	token, err := p.accessToken(ctx, credentials, testMode)
	if err != nil {
		return BillingCheckout{}, err
	}
	amount, err := minorToDecimal(input.Currency, input.AmountMinor)
	if err != nil {
		return BillingCheckout{}, err
	}
	payload := map[string]any{
		"intent": "CAPTURE",
		"purchase_units": []any{map[string]any{
			"reference_id": input.InvoiceID,
			"custom_id":    input.AccountID,
			"amount":       map[string]string{"currency_code": strings.ToUpper(input.Currency), "value": amount},
		}},
		"application_context": map[string]string{"return_url": input.ReturnURL, "cancel_url": input.ReturnURL, "user_action": "PAY_NOW"},
	}
	body, _ := json.Marshal(payload)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.apiBase(testMode)+"/v2/checkout/orders", bytes.NewReader(body))
	if err != nil {
		return BillingCheckout{}, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("PayPal-Request-Id", providerIdempotencyKey("paypal", input.IdempotencyKey))
	var responseStatus int
	var result struct {
		ID    string `json:"id"`
		Links []struct {
			Rel  string `json:"rel"`
			Href string `json:"href"`
		} `json:"links"`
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
			return fmt.Errorf("paypal response exceeds size limit")
		}
		if response.ContentLength > int64(len(body)) {
			return io.ErrUnexpectedEOF
		}
		return json.Unmarshal(body, &result)
	})
	if err != nil || responseStatus < 200 || responseStatus >= 300 {
		return BillingCheckout{}, ErrBillingProvider
	}
	if result.ID == "" {
		return BillingCheckout{}, ErrBillingProvider
	}
	for _, link := range result.Links {
		if link.Rel == "approve" && link.Href != "" {
			return BillingCheckout{ProviderReference: result.ID, RedirectURL: link.Href}, nil
		}
	}
	return BillingCheckout{}, ErrBillingProvider
}

func (p *PayPalProvider) Refund(ctx context.Context, input BillingRefundRequest, credentials map[string]string, testMode bool) error {
	if strings.TrimSpace(input.ProviderReference) == "" || input.AmountMinor <= 0 || !validBillingCurrency(strings.ToUpper(input.Currency)) || input.IdempotencyKey == "" {
		return ErrBillingInvalid
	}
	token, err := p.accessToken(ctx, credentials, testMode)
	if err != nil {
		return err
	}
	amount, err := minorToDecimal(input.Currency, input.AmountMinor)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{"amount": map[string]string{"value": amount, "currency_code": strings.ToUpper(input.Currency)}})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.apiBase(testMode)+"/v2/payments/captures/"+url.PathEscape(input.ProviderReference)+"/refund", bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("PayPal-Request-Id", providerIdempotencyKey("paypal", input.IdempotencyKey))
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

func (*PayPalProvider) Authorize(context.Context, BillingCheckoutRequest, map[string]string, bool) (string, error) {
	return "", ErrBillingUnsupported
}
func (*PayPalProvider) Capture(context.Context, string, int64, string, string, map[string]string, bool) (string, error) {
	return "", ErrBillingUnsupported
}
func (*PayPalProvider) CreateProviderSubscription(context.Context, BillingCheckoutRequest, map[string]string, bool) (string, error) {
	return "", ErrBillingUnsupported
}
func (p *PayPalProvider) CancelProviderSubscription(ctx context.Context, reference string, credentials map[string]string, testMode bool) error {
	if strings.TrimSpace(reference) == "" {
		return ErrBillingInvalid
	}
	token, err := p.accessToken(ctx, credentials, testMode)
	if err != nil {
		return err
	}
	lookup, err := http.NewRequestWithContext(ctx, http.MethodGet, p.apiBase(testMode)+"/v1/billing/subscriptions/"+url.PathEscape(reference), nil)
	if err != nil {
		return err
	}
	lookup.Header.Set("Authorization", "Bearer "+token)
	var lookupStatus int
	var subscription struct {
		Status string `json:"status"`
	}
	err = httpretry.DoRequestWithResponse(p.client, lookup, 3, time.Second, func(response *http.Response) error {
		lookupStatus = response.StatusCode
		if lookupStatus == http.StatusNotFound {
			return nil
		}
		if lookupStatus < 200 || lookupStatus >= 300 {
			return httpretry.StatusError(response)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if readErr != nil {
			return readErr
		}
		if response.ContentLength > int64(len(body)) {
			return io.ErrUnexpectedEOF
		}
		return json.Unmarshal(body, &subscription)
	})
	if lookupStatus == http.StatusNotFound {
		return nil
	}
	if err != nil || lookupStatus < 200 || lookupStatus >= 300 {
		return ErrBillingProvider
	}
	if subscription.Status == "" {
		return ErrBillingProvider
	}
	if strings.EqualFold(subscription.Status, "CANCELLED") || strings.EqualFold(subscription.Status, "EXPIRED") {
		return nil
	}
	body, _ := json.Marshal(map[string]string{"reason": "Account deletion"})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.apiBase(testMode)+"/v1/billing/subscriptions/"+url.PathEscape(reference)+"/cancel", bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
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
func (*PayPalProvider) LookupTransaction(context.Context, string, map[string]string, bool) (BillingTransaction, error) {
	return BillingTransaction{}, ErrBillingUnsupported
}
func (*PayPalProvider) ListTransactions(context.Context, string, map[string]string, bool) ([]BillingTransaction, error) {
	return nil, ErrBillingUnsupported
}

func (p *PayPalProvider) DeleteBillingCustomer(context.Context, string, map[string]string, bool) error {
	return ErrBillingUnsupported
}

func (p *PayPalProvider) DeleteBillingPaymentMethod(ctx context.Context, reference string, credentials map[string]string, testMode bool) error {
	if strings.TrimSpace(reference) == "" {
		return ErrBillingInvalid
	}
	token, err := p.accessToken(ctx, credentials, testMode)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, p.apiBase(testMode)+"/v3/vault/payment-tokens/"+url.PathEscape(reference), nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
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

func (p *PayPalProvider) ValidateWebhook(ctx context.Context, body []byte, headers httpHeader) (BillingWebhook, error) {
	if p.credentials == nil || headers == nil || len(body) == 0 || len(body) > 1<<20 {
		return BillingWebhook{}, ErrBillingInvalid
	}
	credentials, err := p.credentials(ctx)
	if err != nil {
		return BillingWebhook{}, err
	}
	testMode := false
	if p.testMode != nil {
		testMode, err = p.testMode(ctx)
		if err != nil {
			return BillingWebhook{}, err
		}
	}
	token, err := p.accessToken(ctx, credentials, testMode)
	if err != nil {
		return BillingWebhook{}, err
	}
	webhookID := strings.TrimSpace(credentials["webhook_id"])
	if webhookID == "" {
		return BillingWebhook{}, ErrBillingInvalid
	}
	var event struct {
		ID        string `json:"id"`
		EventType string `json:"event_type"`
		Resource  struct {
			ID string `json:"id"`
		} `json:"resource"`
	}
	if json.Unmarshal(body, &event) != nil || event.ID == "" || event.EventType == "" {
		return BillingWebhook{}, ErrBillingInvalid
	}
	verification := map[string]any{
		"auth_algo":         headers.Get("Paypal-Auth-Algo"),
		"cert_url":          headers.Get("Paypal-Cert-Url"),
		"transmission_id":   headers.Get("Paypal-Transmission-Id"),
		"transmission_sig":  headers.Get("Paypal-Transmission-Sig"),
		"transmission_time": headers.Get("Paypal-Transmission-Time"),
		"webhook_id":        webhookID,
		"webhook_event":     json.RawMessage(body),
	}
	payload, _ := json.Marshal(verification)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.apiBase(testMode)+"/v1/notifications/verify-webhook-signature", bytes.NewReader(payload))
	if err != nil {
		return BillingWebhook{}, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := httpretry.DoRequest(p.client, request, 3, time.Second)
	if err != nil {
		return BillingWebhook{}, ErrBillingProvider
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
		return BillingWebhook{}, ErrBillingProvider
	}
	var result struct {
		Status string `json:"verification_status"`
	}
	if json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result) != nil || result.Status != "SUCCESS" {
		return BillingWebhook{}, ErrBillingInvalid
	}
	return BillingWebhook{EventID: event.ID, EventType: event.EventType, Reference: event.Resource.ID, Payload: append(json.RawMessage(nil), body...)}, nil
}

func minorToDecimal(currency string, amount int64) (string, error) {
	if amount < 0 {
		return "", ErrBillingInvalid
	}
	upper := strings.ToUpper(strings.TrimSpace(currency))
	exponent := int64(2)
	switch upper {
	case "BIF", "CLP", "DJF", "GNF", "JPY", "KMF", "KRW", "PYG", "RWF", "UGX", "VND", "VUV", "XAF", "XOF", "XPF":
		exponent = 0
	case "BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND":
		exponent = 3
	}
	divisor := int64(1)
	for i := int64(0); i < exponent; i++ {
		divisor *= 10
	}
	if exponent == 0 {
		return strconv.FormatInt(amount, 10), nil
	}
	return fmt.Sprintf("%d.%0*d", amount/divisor, int(exponent), amount%divisor), nil
}

var _ BillingProvider = (*PayPalProvider)(nil)
var _ BillingProviderLifecycle = (*PayPalProvider)(nil)
