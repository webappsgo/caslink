package tmpl

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
)

// ManifestHandler serves the install manifest at the origin root.
func ManifestHandler(appName, description, buildStamp string, configuredBaseURL ...string) http.Handler {
	if strings.TrimSpace(appName) == "" {
		appName = "Caslink"
	}
	if strings.TrimSpace(description) == "" {
		description = "Self-hosted URL shortener"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		baseURL := "/"
		if len(configuredBaseURL) > 0 {
			baseURL = config.RequestBaseURL(r, configuredBaseURL[0])
		}
		root := strings.TrimRight(baseURL, "/")
		scope := baseURL
		if scope != "/" {
			scope += "/"
		}
		w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_ = jsonutil.Write(w, map[string]any{
			"name": appName, "short_name": appName, "description": description,
			"start_url": root + "/?source=pwa", "scope": scope, "display": "standalone",
			"background_color": "#0d1117", "theme_color": "#0d1117", "orientation": "any",
			"icons": []map[string]string{
				{"src": root + "/static/icons/icon-192.png?v=" + buildStamp, "sizes": "192x192", "type": "image/png"},
				{"src": root + "/static/icons/icon-512.png?v=" + buildStamp, "sizes": "512x512", "type": "image/png"},
				{"src": root + "/static/icons/icon-maskable-192.png?v=" + buildStamp, "sizes": "192x192", "type": "image/png", "purpose": "maskable"},
				{"src": root + "/static/icons/icon-maskable-512.png?v=" + buildStamp, "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
			},
		})
	})
}

// ServiceWorkerHandler serves the root-scope worker with a build-specific cache key.
func ServiceWorkerHandler(buildStamp, appName string, configuredBaseURL ...string) http.Handler {
	data, err := staticFS.ReadFile("static/sw.js")
	if err != nil {
		return http.NotFoundHandler()
	}
	stamp, _ := json.Marshal(buildStamp)
	name, _ := json.Marshal(appName)
	cachePrefix, _ := json.Marshal(appName + "-cache-")
	stringsCache, _ := json.Marshal(appName + "-offline-strings")
	worker := strings.ReplaceAll(string(data), "__BUILD_STAMP__", string(stamp))
	worker = strings.ReplaceAll(worker, "__APP_NAME__", string(name))
	worker = strings.ReplaceAll(worker, "__CACHE_PREFIX__", string(cachePrefix))
	worker = strings.ReplaceAll(worker, "__STRINGS_CACHE__", string(stringsCache))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		baseURL := "/"
		if len(configuredBaseURL) > 0 {
			baseURL = config.RequestBaseURL(r, configuredBaseURL[0])
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Service-Worker-Allowed", baseURL)
		_, _ = w.Write([]byte(worker))
	})
}
