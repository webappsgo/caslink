package httpretry

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestDoRetriesOnlyDocumentedStatusesAndSafeOperations(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		statuses   []int
		wantHits   int
		wantStatus int
	}{
		{name: "GET retries request timeout", method: http.MethodGet, statuses: []int{http.StatusRequestTimeout, http.StatusOK}, wantHits: 2, wantStatus: http.StatusOK},
		{name: "GET retries retryable status", method: http.MethodGet, statuses: []int{http.StatusServiceUnavailable, http.StatusTooManyRequests, http.StatusOK}, wantHits: 3, wantStatus: http.StatusOK},
		{name: "GET retries bad gateway", method: http.MethodGet, statuses: []int{http.StatusBadGateway, http.StatusOK}, wantHits: 2, wantStatus: http.StatusOK},
		{name: "GET retries gateway timeout", method: http.MethodGet, statuses: []int{http.StatusGatewayTimeout, http.StatusOK}, wantHits: 2, wantStatus: http.StatusOK},
		{name: "GET does not retry internal server error", method: http.MethodGet, statuses: []int{http.StatusInternalServerError, http.StatusOK}, wantHits: 1, wantStatus: http.StatusInternalServerError},
		{name: "GET does not retry not implemented", method: http.MethodGet, statuses: []int{http.StatusNotImplemented, http.StatusOK}, wantHits: 1, wantStatus: http.StatusNotImplemented},
		{name: "GET does not retry not found", method: http.MethodGet, statuses: []int{http.StatusNotFound, http.StatusOK}, wantHits: 1, wantStatus: http.StatusNotFound},
		{name: "POST does not retry response status", method: http.MethodPost, statuses: []int{http.StatusServiceUnavailable, http.StatusOK}, wantHits: 1, wantStatus: http.StatusServiceUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			hits := 0
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				status := test.statuses[hits]
				hits++
				return retryTestResponse(status, nil), nil
			})}
			response, err := Do(context.Background(), client, 3, 0, func(ctx context.Context) (*http.Request, error) {
				return http.NewRequestWithContext(ctx, test.method, "https://caslink.example/api", nil)
			})
			if err != nil {
				t.Fatalf("Do() error = %v", err)
			}
			defer func() { _ = response.Body.Close() }()
			if hits != test.wantHits || response.StatusCode != test.wantStatus {
				t.Fatalf("hits/status = %d/%d, want %d/%d", hits, response.StatusCode, test.wantHits, test.wantStatus)
			}
		})
	}
}

func TestDoRetriesAfterInitialAttemptAndLimitsRetries(t *testing.T) {
	hits := 0
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		hits++
		return retryTestResponse(http.StatusServiceUnavailable, nil), nil
	})}
	response, err := Do(context.Background(), client, 3, 0, func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, "https://caslink.example/api", nil)
	})
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	_ = response.Body.Close()
	if hits != 4 {
		t.Fatalf("request attempts = %d, want 4 (initial plus 3 retries)", hits)
	}
}

func TestDoRetriesPOSTOnlyBeforeRequestWasWritten(t *testing.T) {
	tests := []struct {
		name     string
		written  bool
		wantHits int
	}{
		{name: "connection refusal before write", wantHits: 2},
		{name: "reset after write", written: true, wantHits: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			hits := 0
			client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
				hits++
				if hits == 1 {
					if test.written {
						if trace := httptrace.ContextClientTrace(request.Context()); trace != nil && trace.WroteRequest != nil {
							trace.WroteRequest(httptrace.WroteRequestInfo{})
						}
						return nil, &url.Error{Op: "Post", URL: request.URL.String(), Err: syscall.ECONNRESET}
					}
					return nil, &url.Error{Op: "Post", URL: request.URL.String(), Err: syscall.ECONNREFUSED}
				}
				return retryTestResponse(http.StatusCreated, nil), nil
			})}
			response, err := Do(context.Background(), client, 3, 0, func(ctx context.Context) (*http.Request, error) {
				return http.NewRequestWithContext(ctx, http.MethodPost, "https://caslink.example/api", strings.NewReader(`{"url":"https://example.test"}`))
			})
			if test.written {
				if err == nil {
					_ = response.Body.Close()
					t.Fatal("Do() error = nil after a sent POST failed")
				}
			} else {
				if err != nil {
					t.Fatalf("Do() error = %v", err)
				}
				_ = response.Body.Close()
			}
			if hits != test.wantHits {
				t.Fatalf("request attempts = %d, want %d", hits, test.wantHits)
			}
		})
	}
}

func TestDoHonorsRetryAfterAndContextDeadline(t *testing.T) {
	hits := 0
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		hits++
		return retryTestResponse(http.StatusTooManyRequests, http.Header{"Retry-After": []string{"60"}}), nil
	})}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	response, err := Do(ctx, client, 3, time.Nanosecond, func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, "https://caslink.example/api", nil)
	})
	var status *HTTPStatusError
	if response != nil || !errors.As(err, &status) || status.Status != http.StatusTooManyRequests || status.RetryAfter != 60*time.Second {
		t.Fatalf("Do() = (%v, %v), want last HTTP status 429 with 60s Retry-After", response, err)
	}
	if hits != 1 {
		t.Fatalf("request attempts = %d, want 1 because Retry-After exceeds the deadline", hits)
	}
}

func TestRetryAfterParsingAndBackoffBounds(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if got := parseRetryAfter("12", now); got != 12*time.Second {
		t.Fatalf("seconds Retry-After = %s, want 12s", got)
	}
	if got := parseRetryAfter(now.Add(20*time.Second).Format(http.TimeFormat), now); got != 20*time.Second {
		t.Fatalf("date Retry-After = %s, want 20s", got)
	}
	if got := parseRetryAfter("invalid", now); got != 0 {
		t.Fatalf("invalid Retry-After = %s, want 0", got)
	}
	for attempt, base := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second} {
		got := retryDelay(time.Second, attempt)
		if got < base/2 || got > base {
			t.Fatalf("retry delay for attempt %d = %s, want range [%s,%s]", attempt, got, base/2, base)
		}
	}
	if got := retryDelay(60*time.Second, 4); got < 15*time.Second || got > maxBackoff {
		t.Fatalf("capped retry delay = %s, want range [15s,30s]", got)
	}
}

func TestIdempotencyHeadersMakePostRetryable(t *testing.T) {
	headers := http.Header{"X-Webhook-Id": []string{"delivery-123"}}
	if !CanRetry(http.MethodPost, headers, &HTTPStatusError{Status: http.StatusServiceUnavailable}) {
		t.Fatal("webhook POST with a stable delivery ID was not retryable")
	}
	if CanRetry(http.MethodPost, make(http.Header), &HTTPStatusError{Status: http.StatusServiceUnavailable}) {
		t.Fatal("webhook POST without an idempotency key was retryable")
	}
	paypalHeaders := make(http.Header)
	paypalHeaders.Set("PayPal-Request-Id", "request-123")
	if !CanRetry(http.MethodPost, paypalHeaders, &HTTPStatusError{Status: http.StatusServiceUnavailable}) {
		t.Fatal("PayPal POST with a stable request ID was not retryable")
	}
	if !CanRetry(http.MethodPost, paypalHeaders, &RequestError{Err: syscall.ECONNRESET, RequestWritten: true}) {
		t.Fatal("PayPal POST with a stable request ID was not retryable after response loss")
	}
}

func TestDoRetriesPayPalIdempotentPostStatus(t *testing.T) {
	attempts := 0
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		attempts++
		if attempts == 1 {
			return retryTestResponse(http.StatusServiceUnavailable, nil), nil
		}
		return retryTestResponse(http.StatusCreated, nil), nil
	})}
	request, err := http.NewRequest(http.MethodPost, "https://api.paypal.example/orders", strings.NewReader(`{"intent":"CAPTURE"}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("PayPal-Request-Id", "request-123")
	response, err := DoRequest(client, request, 1, 0)
	if err != nil {
		t.Fatalf("DoRequest() error = %v", err)
	}
	_ = response.Body.Close()
	if attempts != 2 || response.StatusCode != http.StatusCreated {
		t.Fatalf("DoRequest() attempts=%d status=%d, want 2 attempts and 201", attempts, response.StatusCode)
	}
}

func TestDoRequestReplaysIdempotentPostBody(t *testing.T) {
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		hits++
		body, err := io.ReadAll(request.Body)
		if err != nil || string(body) != "payload" {
			t.Errorf("request body = %q, read error = %v", body, err)
		}
		if hits == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	request, err := http.NewRequest(http.MethodPost, server.URL, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Idempotency-Key", "billing-attempt-1")
	response, err := DoRequest(server.Client(), request, 3, time.Nanosecond)
	if err != nil {
		t.Fatalf("DoRequest() error = %v", err)
	}
	_ = response.Body.Close()
	if hits != 2 || response.StatusCode != http.StatusNoContent {
		t.Fatalf("DoRequest() attempts=%d status=%d, want 2 attempts and 204", hits, response.StatusCode)
	}
}

func TestDoWithResponseRetriesSafeBodyReadFailures(t *testing.T) {
	attempts := 0
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		attempts++
		response := retryTestResponse(http.StatusOK, nil)
		if attempts == 1 {
			response.Body = retryReadErrorBody{err: syscall.ECONNRESET}
		}
		return response, nil
	})}
	var payload string
	err := DoWithResponse(context.Background(), client, 2, 0, func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, "https://caslink.example/feed", nil)
	}, func(response *http.Response) error {
		body, err := io.ReadAll(response.Body)
		if err != nil {
			return err
		}
		payload = string(body)
		return nil
	})
	if err != nil {
		t.Fatalf("DoWithResponse() error = %v", err)
	}
	if attempts != 2 || payload != `{"ok":true}` {
		t.Fatalf("DoWithResponse() attempts=%d payload=%q, want 2 attempts and complete body", attempts, payload)
	}
}

func TestDoRequestWithResponseRetriesSafeBodyReadFailures(t *testing.T) {
	attempts := 0
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		attempts++
		response := retryTestResponse(http.StatusOK, nil)
		if attempts == 1 {
			response.Body = retryReadErrorBody{err: syscall.ECONNRESET}
		}
		return response, nil
	})}
	request, err := http.NewRequest(http.MethodGet, "https://caslink.example/feed", nil)
	if err != nil {
		t.Fatal(err)
	}
	var payload string
	err = DoRequestWithResponse(client, request, 2, 0, func(response *http.Response) error {
		body, err := io.ReadAll(response.Body)
		if err != nil {
			return err
		}
		payload = string(body)
		return nil
	})
	if err != nil {
		t.Fatalf("DoRequestWithResponse() error = %v", err)
	}
	if attempts != 2 || payload != `{"ok":true}` {
		t.Fatalf("DoRequestWithResponse() attempts=%d payload=%q, want 2 attempts and complete body", attempts, payload)
	}
}

func TestDoWithResponseRetriesPOSTBodyReadFailureOnlyWithIdempotencyKey(t *testing.T) {
	tests := []struct {
		name           string
		idempotencyKey string
		wantAttempts   int
		wantError      bool
	}{
		{name: "without idempotency key", wantAttempts: 1, wantError: true},
		{name: "with idempotency key", idempotencyKey: "delivery-123", wantAttempts: 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			attempts := 0
			client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
				attempts++
				body, err := io.ReadAll(request.Body)
				if err != nil || string(body) != "payload" {
					t.Errorf("request body = %q, read error = %v", body, err)
				}
				response := retryTestResponse(http.StatusOK, nil)
				if attempts == 1 {
					response.Body = retryReadErrorBody{err: syscall.ECONNRESET}
				}
				return response, nil
			})}
			err := DoWithResponse(context.Background(), client, 2, 0, func(ctx context.Context) (*http.Request, error) {
				request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://caslink.example/deliver", strings.NewReader("payload"))
				if err != nil {
					return nil, err
				}
				if test.idempotencyKey != "" {
					request.Header.Set("Idempotency-Key", test.idempotencyKey)
				}
				return request, nil
			}, func(response *http.Response) error {
				_, err := io.ReadAll(response.Body)
				return err
			})
			if (err != nil) != test.wantError {
				t.Fatalf("DoWithResponse() error = %v, want error %t", err, test.wantError)
			}
			if attempts != test.wantAttempts {
				t.Fatalf("request attempts = %d, want %d", attempts, test.wantAttempts)
			}
		})
	}
}

func TestDoWithResponseRetryAfterOverridesBackoff(t *testing.T) {
	attempts := 0
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		attempts++
		if attempts == 1 {
			return retryTestResponse(http.StatusTooManyRequests, http.Header{"Retry-After": []string{"0"}}), nil
		}
		return retryTestResponse(http.StatusOK, nil), nil
	})}
	err := DoWithResponse(context.Background(), client, 1, time.Hour, func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, "https://caslink.example/feed", nil)
	}, func(response *http.Response) error {
		if response.StatusCode != http.StatusOK {
			return StatusError(response)
		}
		return nil
	})
	if err != nil || attempts != 2 {
		t.Fatalf("DoWithResponse() error=%v attempts=%d, want nil and 2 immediate attempts", err, attempts)
	}
}

type retryReadErrorBody struct {
	err error
}

func (b retryReadErrorBody) Read([]byte) (int, error) { return 0, b.err }
func (retryReadErrorBody) Close() error               { return nil }

func retryTestResponse(status int, headers http.Header) *http.Response {
	if headers == nil {
		headers = make(http.Header)
	}
	return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}
}
