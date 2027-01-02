package httpretry

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const maxBackoff = 30 * time.Second

// HTTPStatusError carries the response status and its parsed Retry-After value.
type HTTPStatusError struct {
	Status     int
	RetryAfter time.Duration
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("HTTP status %d", e.Status)
}

// RequestError records whether the request body may have reached the peer.
type RequestError struct {
	Err            error
	RequestWritten bool
}

func (e *RequestError) Error() string { return e.Err.Error() }

func (e *RequestError) Unwrap() error { return e.Err }

// RequestFactory creates a fresh request, including a fresh replayable body,
// for each attempt.
type RequestFactory func(context.Context) (*http.Request, error)

// Do executes one request plus the configured retries for safe operations.
func Do(ctx context.Context, client *http.Client, retries int, delay time.Duration, factory RequestFactory) (*http.Response, error) {
	if client == nil || factory == nil {
		return nil, errors.New("HTTP client and request factory are required")
	}
	if retries < 0 {
		retries = 0
	}
	if delay < 0 {
		delay = 0
	}
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil && errors.Is(err, context.DeadlineExceeded) {
				return nil, lastErr
			}
			return nil, err
		}
		request, err := factory(ctx)
		if err != nil {
			return nil, err
		}
		if request == nil {
			return nil, errors.New("request factory returned nil")
		}
		var requestWritten atomic.Bool
		trace := &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { requestWritten.Store(true) }}
		request = request.WithContext(httptrace.WithClientTrace(request.Context(), trace))
		response, requestErr := client.Do(request)
		if requestErr == nil {
			if !CanRetry(request.Method, request.Header, StatusError(response)) || attempt == retries {
				return response, nil
			}
			lastErr = &HTTPStatusError{Status: response.StatusCode, RetryAfter: parseRetryAfter(response.Header.Get("Retry-After"), time.Now())}
			if err := response.Body.Close(); err != nil && !errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("close retry response: %w", err)
			}
		} else {
			failure := &RequestError{Err: requestErr, RequestWritten: requestWritten.Load()}
			if !CanRetry(request.Method, request.Header, failure) || attempt == retries {
				return nil, failure
			}
			lastErr = failure
		}
		wait := retryDelay(delay, attempt)
		if response != nil {
			if retryAfter, ok := retryAfterFromResponse(response); ok {
				wait = retryAfter
			}
		}
		if err := waitContext(ctx, wait); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return nil, lastErr
			}
			return nil, err
		}
	}
	return nil, lastErr
}

// DoWithResponse retries both request failures and retryable failures returned
// while consuming a successful response. The consumer must discard partial
// output before returning an error so each attempt starts cleanly.
func DoWithResponse(ctx context.Context, client *http.Client, retries int, delay time.Duration, factory RequestFactory, consume func(*http.Response) error) error {
	return DoWithResponsePolicy(ctx, client, retries, delay, factory, consume, CanRetry, 0)
}

// DoWithResponsePolicy applies a caller-specific retry classifier while
// retaining shared request replay, backoff, Retry-After, and context handling.
// maxRetryAfter bounds a server-provided delay when positive; zero is unbounded.
func DoWithResponsePolicy(ctx context.Context, client *http.Client, retries int, delay time.Duration, factory RequestFactory, consume func(*http.Response) error, shouldRetry func(string, http.Header, error) bool, maxRetryAfter time.Duration) error {
	if client == nil || factory == nil || consume == nil || shouldRetry == nil {
		return errors.New("HTTP client, request factory, response consumer, and retry classifier are required")
	}
	if retries < 0 {
		retries = 0
	}
	if delay < 0 {
		delay = 0
	}
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil && errors.Is(err, context.DeadlineExceeded) {
				return lastErr
			}
			return err
		}
		request, err := factory(ctx)
		if err != nil {
			return err
		}
		if request == nil {
			return errors.New("request factory returned nil")
		}
		response, requestErr := DoRequest(client, request, 0, 0)
		if requestErr == nil {
			err = consume(response)
		} else {
			err = requestErr
		}
		if response != nil {
			if closeErr := response.Body.Close(); err == nil && closeErr != nil && !errors.Is(closeErr, io.EOF) {
				err = closeErr
			}
		}
		if err == nil {
			return nil
		}
		retryErr := err
		var status *HTTPStatusError
		if response != nil && !errors.As(err, &status) && requestErr == nil {
			retryErr = &RequestError{Err: err, RequestWritten: true}
		}
		if !retrySafe(request.Method, request.Header, retryErr) || !shouldRetry(request.Method, request.Header, retryErr) || attempt == retries {
			return err
		}
		lastErr = err
		wait := retryDelay(delay, attempt)
		if response != nil {
			if retryAfter, ok := retryAfterFromResponse(response); ok {
				if maxRetryAfter > 0 && retryAfter > maxRetryAfter {
					retryAfter = maxRetryAfter
				}
				wait = retryAfter
			}
		}
		if waitErr := waitContext(ctx, wait); waitErr != nil {
			if errors.Is(waitErr, context.DeadlineExceeded) {
				return lastErr
			}
			return waitErr
		}
	}
	return lastErr
}

func retrySafe(method string, headers http.Header, err error) bool {
	var request *RequestError
	if errors.As(err, &request) {
		return canRepeatAfterTransportError(method, headers, request)
	}
	return safeToRepeat(method, headers)
}

// DoRequest retries an existing request when its method and body satisfy the
// shared retry rules. Requests with bodies are replayed only when GetBody is
// available, so retries never send a partial or exhausted body.
func DoRequest(client *http.Client, request *http.Request, retries int, delay time.Duration) (*http.Response, error) {
	if request == nil {
		return nil, errors.New("HTTP request is required")
	}
	if request.Body != nil && request.Body != http.NoBody && request.GetBody == nil {
		retries = 0
	}
	ctx := request.Context()
	return Do(ctx, client, retries, delay, func(requestCtx context.Context) (*http.Request, error) {
		copy := request.Clone(requestCtx)
		if request.Body != nil && request.Body != http.NoBody {
			if request.GetBody == nil {
				return copy, nil
			}
			body, err := request.GetBody()
			if err != nil {
				return nil, err
			}
			copy.Body = body
		}
		return copy, nil
	})
}

// DoRequestWithResponse retries a request while the caller consumes its
// response. Request bodies are replayed only when GetBody is available.
func DoRequestWithResponse(client *http.Client, request *http.Request, retries int, delay time.Duration, consume func(*http.Response) error) error {
	if request == nil {
		return errors.New("HTTP request is required")
	}
	if request.Body != nil && request.Body != http.NoBody && request.GetBody == nil {
		retries = 0
	}
	ctx := request.Context()
	return DoWithResponse(ctx, client, retries, delay, func(requestCtx context.Context) (*http.Request, error) {
		copy := request.Clone(requestCtx)
		if request.Body != nil && request.Body != http.NoBody {
			if request.GetBody == nil {
				return copy, nil
			}
			body, err := request.GetBody()
			if err != nil {
				return nil, err
			}
			copy.Body = body
		}
		return copy, nil
	}, consume)
}

// StatusError returns the typed status and Retry-After information for a response.
func StatusError(response *http.Response) *HTTPStatusError {
	if response == nil {
		return nil
	}
	return &HTTPStatusError{
		Status:     response.StatusCode,
		RetryAfter: parseRetryAfter(response.Header.Get("Retry-After"), time.Now()),
	}
}

// IsRetryable reports whether an HTTP status or transport error belongs to the
// shared retry set and returns its Retry-After delay when present.
func IsRetryable(err error) (bool, time.Duration) {
	var status *HTTPStatusError
	if errors.As(err, &status) {
		return retryableStatus(status.Status), status.RetryAfter
	}
	var request *RequestError
	if errors.As(err, &request) {
		return retryableNetworkError(request.Err), 0
	}
	return retryableNetworkError(err), 0
}

// CanRetry reports whether the method and error satisfy the shared retry rules.
func CanRetry(method string, headers http.Header, err error) bool {
	if err == nil {
		return false
	}
	var status *HTTPStatusError
	if errors.As(err, &status) {
		return retryableStatus(status.Status) && safeToRepeat(method, headers)
	}
	var request *RequestError
	if errors.As(err, &request) {
		return retryableNetworkError(request.Err) && canRepeatAfterTransportError(method, headers, request)
	}
	return retryableNetworkError(err) && safeToRepeat(method, headers)
}

func retryableStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func safeToRepeat(method string, headers http.Header) bool {
	if headers.Get("Idempotency-Key") != "" || headers.Get("X-Webhook-ID") != "" || headers.Get("PayPal-Request-Id") != "" {
		return true
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete:
		return true
	default:
		return false
	}
}

func canRepeatAfterTransportError(method string, headers http.Header, failure *RequestError) bool {
	if safeToRepeat(method, headers) {
		return true
	}
	return method == http.MethodPost && headers.Get("Idempotency-Key") == "" && !failure.RequestWritten
}

func retryableNetworkError(err error) bool {
	var networkError net.Error
	if errors.As(err, &networkError) {
		return true
	}
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH)
}

func retryDelay(base time.Duration, retry int) time.Duration {
	if base <= 0 {
		return 0
	}
	backoff := base
	for index := 0; index < retry && backoff < maxBackoff; index++ {
		if backoff > maxBackoff/2 {
			backoff = maxBackoff
			break
		}
		backoff *= 2
	}
	if backoff > maxBackoff {
		backoff = maxBackoff
	}
	half := backoff / 2
	span := backoff - half
	if span <= 1 {
		return backoff
	}
	var bytes [8]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return backoff
	}
	random := binary.LittleEndian.Uint64(bytes[:])
	return half + time.Duration(random%uint64(span+1))
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds <= 0 {
			return 0
		}
		if seconds > int64(maxDuration/time.Second) {
			return maxDuration
		}
		return time.Duration(seconds) * time.Second
	}
	when, err := http.ParseTime(value)
	if err != nil || !when.After(now) {
		return 0
	}
	return when.Sub(now)
}

func retryAfterFromResponse(response *http.Response) (time.Duration, bool) {
	value := strings.TrimSpace(response.Header.Get("Retry-After"))
	if value == "" {
		return 0, false
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds < 0 {
			return 0, false
		}
		return parseRetryAfter(value, time.Now()), true
	}
	when, err := http.ParseTime(value)
	if err != nil {
		return 0, false
	}
	now := time.Now()
	if !when.After(now) {
		return 0, true
	}
	return time.Until(when), true
}

func waitContext(ctx context.Context, wait time.Duration) error {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait {
		return context.DeadlineExceeded
	}
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

const maxDuration = time.Duration(1<<63 - 1)
