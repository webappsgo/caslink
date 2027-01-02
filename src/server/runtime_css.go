package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

func runtimeCSSHandler(cfg *config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil {
			http.NotFound(w, r)
			return
		}
		settings := cfg.Server.Notifications.WebUI
		body, stamp := tmpl.RuntimeCSS(cfg.Server.Branding.PrimaryColor, settings.Duration, settings.WarningDuration)
		if stamp == "" {
			http.NotFound(w, r)
			return
		}
		etag := `"` + stamp + `"`
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write(body)
	}
}

func generatedCSSHandler(generate func() ([]byte, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, stamp := generate()
		sum := sha256.Sum256(body)
		etag := `"` + hex.EncodeToString(sum[:]) + `"`
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		if stamp != "" && r.URL.Query().Get("v") != stamp {
			w.Header().Set("Cache-Control", "public, max-age=0, must-revalidate")
		}
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = fmt.Fprint(w, string(body))
	}
}
