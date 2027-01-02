package binaries

import (
	"net"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/jsonutil"
)

type AuditEvent struct {
	Event  string
	Fields map[string]any
}

type DownloadHandler struct {
	Catalog     *Catalog
	Project     string
	RequireAuth bool
	Authorize   func(*http.Request) bool
	Record      func(AuditEvent)
}

// Versions returns autodiscover's {platform: {version, sha256}} shape.
func (h *DownloadHandler) Versions() map[string]Release {
	if h == nil || h.Catalog == nil {
		return map[string]Release{}
	}
	return h.Catalog.Snapshot()
}

// ServeHTTP streams only a catalogued, hash-verified binary. Authentication
// policy is injected by the router so this package does not reinterpret token
// types or bypass the server's established auth middleware.
func (h *DownloadHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.Catalog == nil {
		notFound(w)
		return
	}
	if h.RequireAuth && (h.Authorize == nil || !h.Authorize(r)) {
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return
	}
	filename := chi.URLParam(r, "filename")
	if filename == "" {
		filename = filepath.Base(r.URL.Path)
	}
	prefix := h.Project + "-cli-"
	if !strings.HasPrefix(filename, prefix) || filepath.Base(filename) != filename || strings.ContainsAny(filename, `/\\`) {
		notFound(w)
		return
	}
	platform := strings.TrimPrefix(filename, prefix)
	platform = strings.TrimSuffix(platform, ".exe")
	file, release, err := h.Catalog.VerifyOpen(platform)
	if err != nil || release.Name != filename {
		notFound(w)
		return
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		notFound(w)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if h.Record != nil {
		ip := r.RemoteAddr
		if host, _, err := net.SplitHostPort(ip); err == nil {
			ip = host
		}
		h.Record(AuditEvent{Event: "cli.update_started", Fields: map[string]any{"os_arch": platform, "version": release.Version, "client_ip": ip}})
	}
	http.ServeContent(w, r, filename, info.ModTime(), file)
}

func notFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_ = jsonutil.Write(w, map[string]any{"ok": false, "error": "NOT_FOUND", "message": "Binary not found"})
}
