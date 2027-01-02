package server

import (
	"net/http"
	"strings"
	"time"
)

const authResponseTimeFloor = 100 * time.Millisecond

type outputDebugResponseWriter struct {
	http.ResponseWriter
	enabled bool
}

func (w *outputDebugResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *outputDebugResponseWriter) PublicOutputDebugEnabled() bool {
	return w.enabled
}

func outputDebugMiddleware(enabled bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(&outputDebugResponseWriter{ResponseWriter: w, enabled: enabled}, r)
		})
	}
}

func responseTimeFloorMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !authSensitiveResponsePath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		started := time.Now()
		recorder := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(recorder, r)
		if recorder.status == http.StatusTooManyRequests {
			return
		}
		if remaining := authResponseTimeFloor - time.Since(started); remaining > 0 {
			time.Sleep(remaining)
		}
	})
}

func authSensitiveResponsePath(path string) bool {
	path = strings.ToLower(strings.TrimSuffix(path, "/"))
	for _, suffix := range []string{
		"/auth/login", "/auth/check", "/auth/register", "/auth/verify",
		"/auth/password/forgot", "/auth/username/forgot", "/auth/password/reset",
		"/auth/2fa", "/auth/recovery/use", "/auth/passkey/challenge", "/auth/passkey/verify",
	} {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	for _, segment := range []string{
		"/auth/activate/", "/auth/invite/", "/auth/verify/", "/auth/password/reset/",
		"/auth/oidc/", "/auth/saml/", "/auth/ldap/", "/auth/external/username",
	} {
		if strings.Contains(path, segment) {
			return true
		}
	}
	return strings.HasSuffix(path, "/admin/login")
}
