package service

import (
	"bytes"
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

// PaddleProvider creates hosted transaction checkouts and verifies notification signatures.
type PaddleProvider struct {
	credentials func(context.Context) (map[string]string, error)
	testMode    func(context.Context) (bool, error)
	client      *http.Client
}

func newPaddleProvider(credentials func(context.Context) (map[string]string, error), testMode func(context.Context) (bool, error)) *PaddleProvider {
	return &PaddleProvider{credentials: credentials, testMode: testMode, client: &http.Client{Timeout: 15 * time.Second}}
}

func (*PaddleProvider) ID() string                        { return "paddle" }
func (*PaddleProvider) Capabilities() BillingCapabilities { return BillingCapabilities{Checkout: true} }
func (p *PaddleProvider) base(test bool) string {
	if test {
		return "https://sandbox-api.paddle.com"
	}
	return "https://api.paddle.com"
}

func (p *PaddleProvider) ValidateCredentials(ctx context.Context, credentials map[string]string, test bool) error {
	key := strings.TrimSpace(credentials["api_key"])
	if key == "" {
		return ErrBillingInvalid
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base(test)+"/transactions?per_page=1", nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+key)
	err = httpretry.DoRequestWithResponse(p.client, request, 3, time.Second, func(response *http.Response) error {
		_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
		if readErr != nil {
			return readErr
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return httpretry.StatusError(response)
		}
		return nil
	})
	if err != nil {
		return ErrBillingProvider
	}
	return nil
}

func (p *PaddleProvider) CreateCheckout(ctx context.Context, input BillingCheckoutRequest, credentials map[string]string, test bool) (BillingCheckout, error) {
	key := strings.TrimSpace(credentials["api_key"])
	priceID := strings.TrimSpace(credentials["price_id_"+input.PlanID])
	if key == "" || priceID == "" || !strings.HasPrefix(priceID, "pri_") || input.AccountID == "" || input.InvoiceID == "" || input.IdempotencyKey == "" {
		return BillingCheckout{}, ErrBillingInvalid
	}
	parsed, err := url.Parse(input.ReturnURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return BillingCheckout{}, ErrBillingInvalid
	}
	payload := map[string]any{"items": []any{map[string]any{"price_id": priceID, "quantity": 1}}, "collection_mode": "automatic", "custom_data": map[string]string{"billing_account_id": input.AccountID, "invoice_id": input.InvoiceID}}
	body, _ := json.Marshal(payload)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.base(test)+"/transactions", bytes.NewReader(body))
	if err != nil {
		return BillingCheckout{}, err
	}
	request.Header.Set("Authorization", "Bearer "+key)
	request.Header.Set("Content-Type", "application/json")
	response, err := httpretry.DoRequest(p.client, request, 3, time.Second)
	if err != nil {
		return BillingCheckout{}, ErrBillingProvider
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
		return BillingCheckout{}, ErrBillingProvider
	}
	var result struct {
		Data struct {
			ID       string `json:"id"`
			Checkout struct {
				URL string `json:"url"`
			} `json:"checkout"`
		} `json:"data"`
	}
	if json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result) != nil || result.Data.ID == "" || result.Data.Checkout.URL == "" {
		return BillingCheckout{}, ErrBillingProvider
	}
	return BillingCheckout{ProviderReference: result.Data.ID, RedirectURL: result.Data.Checkout.URL}, nil
}

func (*PaddleProvider) Refund(context.Context, BillingRefundRequest, map[string]string, bool) error {
	return ErrBillingUnsupported
}
func (*PaddleProvider) Authorize(context.Context, BillingCheckoutRequest, map[string]string, bool) (string, error) {
	return "", ErrBillingUnsupported
}
func (*PaddleProvider) Capture(context.Context, string, int64, string, string, map[string]string, bool) (string, error) {
	return "", ErrBillingUnsupported
}
func (*PaddleProvider) CreateProviderSubscription(context.Context, BillingCheckoutRequest, map[string]string, bool) (string, error) {
	return "", ErrBillingUnsupported
}
func (p *PaddleProvider) CancelProviderSubscription(ctx context.Context, reference string, credentials map[string]string, testMode bool) error {
	status, err := p.subscriptionStatus(ctx, reference, credentials, testMode)
	if err != nil {
		return err
	}
	if status == "canceled" || status == "completed" {
		return nil
	}
	return p.postLifecycle(ctx, "/subscriptions/"+url.PathEscape(reference)+"/cancel", map[string]string{"effective_from": "immediately"}, credentials, testMode)
}
func (*PaddleProvider) LookupTransaction(context.Context, string, map[string]string, bool) (BillingTransaction, error) {
	return BillingTransaction{}, ErrBillingUnsupported
}
func (*PaddleProvider) ListTransactions(context.Context, string, map[string]string, bool) ([]BillingTransaction, error) {
	return nil, ErrBillingUnsupported
}

func (p *PaddleProvider) DeleteBillingCustomer(ctx context.Context, reference string, credentials map[string]string, testMode bool) error {
	if !strings.HasPrefix(reference, "ctm_") {
		return ErrBillingInvalid
	}
	body, _ := json.Marshal(map[string]string{"status": "archived"})
	request, err := http.NewRequestWithContext(ctx, http.MethodPatch, p.base(testMode)+"/customers/"+url.PathEscape(reference), bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(credentials["api_key"]))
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

func (p *PaddleProvider) DeleteBillingPaymentMethod(ctx context.Context, reference string, credentials map[string]string, testMode bool) error {
	customer, method, ok := strings.Cut(reference, ":")
	if !ok || !strings.HasPrefix(customer, "ctm_") || method == "" || strings.Contains(method, ":") || strings.TrimSpace(credentials["api_key"]) == "" {
		return ErrBillingInvalid
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, p.base(testMode)+"/customers/"+url.PathEscape(customer)+"/payment-methods/"+url.PathEscape(method), nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(credentials["api_key"]))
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

func (p *PaddleProvider) postLifecycle(ctx context.Context, path string, payload map[string]string, credentials map[string]string, testMode bool) error {
	if strings.TrimSpace(credentials["api_key"]) == "" {
		return ErrBillingInvalid
	}
	body, _ := json.Marshal(payload)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.base(testMode)+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(credentials["api_key"]))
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

func (p *PaddleProvider) subscriptionStatus(ctx context.Context, reference string, credentials map[string]string, testMode bool) (string, error) {
	if strings.TrimSpace(credentials["api_key"]) == "" || strings.TrimSpace(reference) == "" {
		return "", ErrBillingInvalid
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base(testMode)+"/subscriptions/"+url.PathEscape(reference), nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(credentials["api_key"]))
	var responseStatus int
	var result struct {
		Data struct {
			Status string `json:"status"`
		} `json:"data"`
	}
	err = httpretry.DoRequestWithResponse(p.client, request, 3, time.Second, func(response *http.Response) error {
		responseStatus = response.StatusCode
		if responseStatus < 200 || responseStatus >= 300 {
			return httpretry.StatusError(response)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if readErr != nil {
			return readErr
		}
		if response.ContentLength > int64(len(body)) {
			return io.ErrUnexpectedEOF
		}
		return json.Unmarshal(body, &result)
	})
	if responseStatus == http.StatusNotFound {
		return "canceled", nil
	}
	if err != nil || responseStatus < 200 || responseStatus >= 300 {
		return "", ErrBillingProvider
	}
	if result.Data.Status == "" {
		return "", ErrBillingProvider
	}
	return strings.ToLower(result.Data.Status), nil
}

func (p *PaddleProvider) ValidateWebhook(ctx context.Context, body []byte, headers httpHeader) (BillingWebhook, error) {
	if p.credentials == nil || headers == nil || len(body) == 0 || len(body) > 1<<20 {
		return BillingWebhook{}, ErrBillingInvalid
	}
	credentials, err := p.credentials(ctx)
	if err != nil {
		return BillingWebhook{}, err
	}
	secret := strings.TrimSpace(credentials["webhook_secret"])
	if secret == "" {
		return BillingWebhook{}, ErrBillingInvalid
	}
	var timestamp string
	var signatures []string
	for _, part := range strings.Split(headers.Get("Paddle-Signature"), ";") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch key {
		case "ts":
			timestamp = value
		case "h1":
			signatures = append(signatures, value)
		}
	}
	unix, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || time.Since(time.Unix(unix, 0)) > 5*time.Minute || time.Until(time.Unix(unix, 0)) > 5*time.Minute {
		return BillingWebhook{}, ErrBillingInvalid
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = fmt.Fprintf(mac, "%s:", timestamp)
	_, _ = mac.Write(body)
	want := mac.Sum(nil)
	valid := false
	for _, signature := range signatures {
		got, e := hex.DecodeString(signature)
		if e == nil && hmac.Equal(want, got) {
			valid = true
			break
		}
	}
	if !valid {
		return BillingWebhook{}, ErrBillingInvalid
	}
	var event struct {
		ID   string `json:"event_id"`
		Type string `json:"event_type"`
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &event) != nil || event.ID == "" || event.Type == "" {
		return BillingWebhook{}, ErrBillingInvalid
	}
	return BillingWebhook{EventID: event.ID, EventType: event.Type, Reference: event.Data.ID, Payload: append(json.RawMessage(nil), body...)}, nil
}

var _ BillingProvider = (*PaddleProvider)(nil)
var _ BillingProviderLifecycle = (*PaddleProvider)(nil)
