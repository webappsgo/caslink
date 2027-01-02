package server

import (
	"net/http"
	"strings"
)

const buildStampCookieName = "caslink_build"

func buildStampHeaderMiddleware(stamp string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Header.Set("X-Build", stamp)
			w.Header().Set("X-Build", stamp)
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Server) buildStampCookieMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isTopLevelHTMLNavigation(r) {
			next.ServeHTTP(w, r)
			return
		}
		writer := &buildStampResponseWriter{
			ResponseWriter: w,
			request:        r,
			stamp:          s.buildStamp(),
			onI2P:          s.isI2PRequest(r),
		}
		next.ServeHTTP(writer, r)
	})
}

func isTopLevelHTMLNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	dest := r.Header.Get("Sec-Fetch-Dest")
	mode := r.Header.Get("Sec-Fetch-Mode")
	if dest == "" && mode == "" {
		return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
	}
	return dest == "document" && mode == "navigate"
}

type buildStampResponseWriter struct {
	http.ResponseWriter
	request *http.Request
	stamp   string
	onI2P   bool
	pending int
	wrote   bool
}

func (w *buildStampResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *buildStampResponseWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	if w.pending != 0 {
		return
	}
	if status >= http.StatusContinue && status < http.StatusOK && status != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	if status >= http.StatusOK && status < http.StatusMultipleChoices && w.Header().Get("Content-Type") == "" {
		w.pending = status
		return
	}
	w.commitResponse(status)
}

func (w *buildStampResponseWriter) commitResponse(status int) {
	w.wrote = true
	if status >= http.StatusOK && status < http.StatusMultipleChoices && strings.HasPrefix(strings.ToLower(w.Header().Get("Content-Type")), "text/html") {
		w.setBuildStampCookie()
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *buildStampResponseWriter) Write(body []byte) (int, error) {
	if !w.wrote {
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", http.DetectContentType(body))
		}
		status := w.pending
		if status == 0 {
			status = http.StatusOK
		}
		w.commitResponse(status)
	}
	return w.ResponseWriter.Write(body)
}

func (w *buildStampResponseWriter) Flush() {
	if !w.wrote {
		if w.Header().Get("Content-Type") == "" && isTopLevelHTMLNavigation(w.request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		status := w.pending
		if status == 0 {
			status = http.StatusOK
		}
		w.commitResponse(status)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *buildStampResponseWriter) setBuildStampCookie() {
	if cookie, err := w.request.Cookie(buildStampCookieName); err == nil && cookie.Value != w.stamp {
		mergeBuildPurgeHeader(w.Header())
	}
	http.SetCookie(w, buildStampCookie(w.stamp, w.onI2P))
}

func mergeBuildPurgeHeader(header http.Header) {
	var directives []string
	for _, value := range header.Values("Clear-Site-Data") {
		for _, directive := range strings.Split(value, ",") {
			if directive = strings.TrimSpace(directive); directive != "" {
				directives = append(directives, directive)
			}
		}
	}
	hasDirective := func(name string) bool {
		for _, directive := range directives {
			if strings.EqualFold(strings.Trim(directive, `"`), name) {
				return true
			}
		}
		return false
	}
	if !hasDirective("cache") {
		directives = append(directives, `"cache"`)
	}
	if !hasDirective("storage") {
		directives = append(directives, `"storage"`)
	}
	header.Set("Clear-Site-Data", strings.Join(directives, ", "))
}

func buildStampCookie(stamp string, onI2P bool) *http.Cookie {
	return &http.Cookie{
		Name:     buildStampCookieName,
		Value:    stamp,
		Path:     "/",
		MaxAge:   31536000,
		Secure:   !onI2P,
		SameSite: http.SameSiteLaxMode,
	}
}
