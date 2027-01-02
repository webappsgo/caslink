package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuildStampHeaderCoversAPIAndSSEResponses(t *testing.T) {
	for _, route := range []struct {
		name        string
		contentType string
	}{
		{name: "api", contentType: "application/json"},
		{name: "events", contentType: "text/event-stream"},
	} {
		t.Run(route.name, func(t *testing.T) {
			handler := buildStampHeaderMiddleware("1.2.3-abc1234")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("X-Build"); got != "1.2.3-abc1234" {
					t.Errorf("request X-Build=%q, want build stamp", got)
				}
				w.Header().Set("Content-Type", route.contentType)
				w.WriteHeader(http.StatusOK)
				if route.contentType == "text/event-stream" {
					w.(http.Flusher).Flush()
					_, _ = w.Write([]byte("event: ready\ndata: {}\n\n"))
					return
				}
				_, _ = w.Write([]byte(`{"ok":true}`))
			}))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
			if got := response.Header().Get("X-Build"); got != "1.2.3-abc1234" {
				t.Fatalf("response X-Build=%q, want build stamp", got)
			}
			if got := response.Header().Get("Content-Type"); got != route.contentType {
				t.Fatalf("Content-Type=%q, want %q", got, route.contentType)
			}
			if route.contentType == "text/event-stream" && !response.Flushed {
				t.Fatal("event stream response was not flushed")
			}
		})
	}
}

func TestBuildStampCookieIsSetAndVersionPurgeIsOneShot(t *testing.T) {
	srv := &Server{Version: "1.2.3", CommitID: "abc1234"}
	handler := srv.buildStampCookieMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<!doctype html><title>Caslink</title>"))
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Sec-Fetch-Dest", "document")
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, request)
	if got := first.Header().Get("Clear-Site-Data"); got != "" {
		t.Fatalf("first visit Clear-Site-Data=%q, want none", got)
	}
	cookie := requireBuildStampCookie(t, first)
	if cookie.Value != "1.2.3-abc1234" || cookie.Path != "/" || cookie.MaxAge != 31536000 || !cookie.Secure || cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("build stamp cookie=%+v", cookie)
	}
	legacyRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	legacyRequest.Header.Set("Accept", "text/html,application/xhtml+xml")
	legacyResponse := httptest.NewRecorder()
	handler.ServeHTTP(legacyResponse, legacyRequest)
	if legacy := requireBuildStampCookie(t, legacyResponse); legacy.Value != cookie.Value {
		t.Fatalf("legacy-browser build stamp=%q, want %q", legacy.Value, cookie.Value)
	}

	staleRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	staleRequest.Header.Set("Sec-Fetch-Dest", "document")
	staleRequest.Header.Set("Sec-Fetch-Mode", "navigate")
	staleRequest.AddCookie(&http.Cookie{Name: buildStampCookieName, Value: "old-stamp"})
	purged := httptest.NewRecorder()
	mergeHandler := srv.buildStampCookieMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Clear-Site-Data", `"storage"`)
		w.WriteHeader(http.StatusOK)
	}))
	mergeHandler.ServeHTTP(purged, staleRequest)
	if got := purged.Header().Get("Clear-Site-Data"); got != `"storage", "cache"` {
		t.Fatalf("stale build Clear-Site-Data=%q", got)
	}
	refreshed := requireBuildStampCookie(t, purged)
	nextRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	nextRequest.Header.Set("Sec-Fetch-Dest", "document")
	nextRequest.Header.Set("Sec-Fetch-Mode", "navigate")
	nextRequest.AddCookie(refreshed)
	next := httptest.NewRecorder()
	handler.ServeHTTP(next, nextRequest)
	if got := next.Header().Get("Clear-Site-Data"); got != "" {
		t.Fatalf("matching build stamp Clear-Site-Data=%q, want none", got)
	}

	lateContentType := srv.buildStampCookieMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><title>Caslink</title></html>"))
	}))
	lateResponse := httptest.NewRecorder()
	lateContentType.ServeHTTP(lateResponse, request)
	if cookie := requireBuildStampCookie(t, lateResponse); cookie.Value != "1.2.3-abc1234" {
		t.Fatalf("late-content-type build stamp cookie=%+v", cookie)
	}
}

func TestBuildStampCookieExcludesNonNavigationAndUnsuccessfulResponses(t *testing.T) {
	srv := &Server{Version: "1.2.3", CommitID: "abc1234"}
	for _, test := range []struct {
		name   string
		method string
		status int
		fetch  string
		mode   string
		accept string
	}{
		{name: "error", method: http.MethodGet, status: http.StatusInternalServerError, fetch: "document", mode: "navigate"},
		{name: "redirect", method: http.MethodGet, status: http.StatusSeeOther, fetch: "document", mode: "navigate"},
		{name: "head", method: http.MethodHead, status: http.StatusOK, fetch: "document", mode: "navigate"},
		{name: "fetch", method: http.MethodGet, status: http.StatusOK, fetch: "empty", mode: "cors", accept: "text/html"},
		{name: "iframe", method: http.MethodGet, status: http.StatusOK, fetch: "iframe", mode: "navigate"},
		{name: "prefetch", method: http.MethodGet, status: http.StatusOK, fetch: "empty", mode: "no-cors"},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := srv.buildStampCookieMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(test.status)
			}))
			request := httptest.NewRequest(test.method, "/", nil)
			request.Header.Set("Sec-Fetch-Dest", test.fetch)
			request.Header.Set("Sec-Fetch-Mode", test.mode)
			if test.accept != "" {
				request.Header.Set("Accept", test.accept)
			}
			request.AddCookie(&http.Cookie{Name: buildStampCookieName, Value: "old-stamp"})
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if got := response.Header().Get("Clear-Site-Data"); got != "" {
				t.Errorf("Clear-Site-Data=%q, want none", got)
			}
			if cookies := response.Result().Cookies(); len(cookies) != 0 {
				t.Errorf("cookies=%v, want none", cookies)
			}
		})
	}
}

func TestBuildStampCookieOmitsSecureOnI2P(t *testing.T) {
	cookie := buildStampCookie("1.2.3-abc1234", true)
	if cookie.Secure || cookie.Name != buildStampCookieName || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("I2P build stamp cookie=%+v", cookie)
	}
}

func TestBuildStampResponseWriterHandlesEarlyHintsAndFlush(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Sec-Fetch-Dest", "document")
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	recorder := &buildStampTestResponseWriter{header: make(http.Header)}
	writer := &buildStampResponseWriter{ResponseWriter: recorder, request: request, stamp: "1.2.3-abc1234"}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusEarlyHints)
	writer.WriteHeader(http.StatusOK)
	writer.Flush()
	if len(recorder.statuses) != 2 || recorder.statuses[0] != http.StatusEarlyHints || recorder.statuses[1] != http.StatusOK {
		t.Fatalf("response statuses=%v, want 103 then 200", recorder.statuses)
	}
	if recorder.flushes != 1 {
		t.Fatalf("flushes=%d, want 1", recorder.flushes)
	}
	if got := recorder.header.Get("Set-Cookie"); !strings.Contains(got, "caslink_build=1.2.3-abc1234") {
		t.Fatalf("build stamp Set-Cookie=%q", got)
	}

	flushRecorder := &buildStampTestResponseWriter{header: make(http.Header)}
	flushWriter := &buildStampResponseWriter{ResponseWriter: flushRecorder, request: request, stamp: "1.2.3-abc1234"}
	flushWriter.Flush()
	if len(flushRecorder.statuses) != 1 || flushRecorder.statuses[0] != http.StatusOK {
		t.Fatalf("flush response statuses=%v, want final 200", flushRecorder.statuses)
	}
	if got := flushRecorder.header.Get("Set-Cookie"); !strings.Contains(got, "caslink_build=1.2.3-abc1234") {
		t.Fatalf("flush build stamp Set-Cookie=%q", got)
	}
}

type buildStampTestResponseWriter struct {
	header   http.Header
	statuses []int
	body     strings.Builder
	flushes  int
}

func (w *buildStampTestResponseWriter) Header() http.Header {
	return w.header
}

func (w *buildStampTestResponseWriter) WriteHeader(status int) {
	w.statuses = append(w.statuses, status)
}

func (w *buildStampTestResponseWriter) Write(body []byte) (int, error) {
	return w.body.Write(body)
}

func (w *buildStampTestResponseWriter) Flush() {
	w.flushes++
}

func requireBuildStampCookie(t *testing.T, response *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == buildStampCookieName {
			return cookie
		}
	}
	t.Fatal("response did not set the build stamp cookie")
	return nil
}
