package server

import (
	"net/http"

	"github.com/go-chi/chi/v5/middleware"
)

type redactingLogFormatter struct {
	delegate middleware.LogFormatter
}

func (f redactingLogFormatter) NewLogEntry(r *http.Request) middleware.LogEntry {
	safeRequest := r.Clone(r.Context())
	requestURI := r.RequestURI
	if requestURI == "" && r.URL != nil {
		requestURI = r.URL.RequestURI()
	}
	safeRequest.RequestURI = redactOneShotRequestURI(requestURI)
	return f.delegate.NewLogEntry(safeRequest)
}
