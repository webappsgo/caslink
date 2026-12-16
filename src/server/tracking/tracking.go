// Package tracking builds the opt-in analytics tags and same-origin script
// body from the server's validated tracking configuration.
package tracking

import (
	"encoding/json"
	"html"
	"net/url"
	"strings"

	"github.com/webappsgo/caslink/src/config"
)

// Output contains provider markup, its same-origin script body, and the
// external origins required by the provider for CSP.
type Output struct {
	Tags      string
	Body      string
	Noscript  string
	ScriptSrc []string
	Connect   []string
	ImageSrc  []string
}

// Build creates a provider's external script tags and optional first-party
// script body. sameOriginScript is the base-path-aware URL of tracking.js.
func Build(cfg config.TrackingConfig, sameOriginScript string) (Output, bool) {
	id := html.EscapeString(cfg.ID)
	base := strings.TrimSuffix(strings.TrimSpace(cfg.URL), "/")
	out := Output{}
	switch strings.ToLower(strings.TrimSpace(cfg.Type)) {
	case "google":
		out.ScriptSrc = []string{"https://www.googletagmanager.com", "https://www.google-analytics.com"}
		out.Connect = []string{"https://www.google-analytics.com", "https://analytics.google.com", "https://www.googletagmanager.com"}
		if strings.HasPrefix(cfg.ID, "G-") {
			out.Tags = `<script async src="https://www.googletagmanager.com/gtag/js?id=` + url.QueryEscape(cfg.ID) + `"></script>`
			out.Body = "window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}" +
				"gtag('js',new Date());gtag('config'," + jsString(cfg.ID) + ");"
		} else {
			out.Tags = `<script async src="https://www.google-analytics.com/analytics.js"></script>`
			out.Body = "window.ga=window.ga||function(){(ga.q=ga.q||[]).push(arguments)};ga.l=+new Date;" +
				"ga('create'," + jsString(cfg.ID) + ",'auto');ga('send','pageview');"
		}
	case "matomo", "piwik":
		origin := originOf(base)
		out.ScriptSrc = []string{origin}
		out.Connect = []string{origin}
		out.Body = "var _paq=window._paq=window._paq||[];_paq.push(['trackPageView']);" +
			"_paq.push(['enableLinkTracking']);_paq.push(['setTrackerUrl'," + jsString(base+"/matomo.php") + "]);" +
			"_paq.push(['setSiteId'," + jsString(cfg.ID) + "]);var g=document.createElement('script');" +
			"g.async=true;g.src=" + jsString(base+"/matomo.js") + ";document.head.appendChild(g);"
	case "owa":
		origin := originOf(base)
		out.ScriptSrc = []string{origin}
		out.Connect = []string{origin}
		out.Body = "var owa_baseUrl=" + jsString(base+"/") + ";var owa_cmds=window.owa_cmds=window.owa_cmds||[];" +
			"owa_cmds.push(['setSiteId'," + jsString(cfg.ID) + "]);owa_cmds.push(['trackPageView']);owa_cmds.push(['trackClicks']);" +
			"var o=document.createElement('script');o.async=true;" +
			"o.src=owa_baseUrl+'modules/base/js/owa.tracker-combined-min.js';document.head.appendChild(o);"
	case "fathom":
		src := "https://cdn.usefathom.com/script.js"
		if base != "" {
			src = base + "/tracker.js"
			origin := originOf(base)
			out.ScriptSrc = []string{origin}
			out.Connect = []string{origin}
		} else {
			out.ScriptSrc = []string{"https://cdn.usefathom.com"}
			out.Connect = []string{"https://cdn.usefathom.com"}
		}
		out.Tags = `<script src="` + html.EscapeString(src) + `" data-site="` + id + `" defer></script>`
	case "plausible":
		src := "https://plausible.io/js/script.js"
		if base != "" {
			src = base + "/js/script.js"
			origin := originOf(base)
			out.ScriptSrc = []string{origin}
			out.Connect = []string{origin}
		} else {
			out.ScriptSrc = []string{"https://plausible.io"}
			out.Connect = []string{"https://plausible.io"}
		}
		out.Tags = `<script defer data-domain="` + id + `" src="` + html.EscapeString(src) + `"></script>`
	case "umami":
		origin := originOf(base)
		out.ScriptSrc = []string{origin}
		out.Connect = []string{origin}
		out.Tags = `<script defer src="` + html.EscapeString(base) + `/script.js" data-website-id="` + id + `"></script>`
	case "simple":
		out.Tags = `<script async defer src="https://scripts.simpleanalyticscdn.com/latest.js"></script>`
		out.ScriptSrc = []string{"https://scripts.simpleanalyticscdn.com"}
		out.ImageSrc = []string{"https://queue.simpleanalyticscdn.com"}
		out.Noscript = `<noscript><img src="https://queue.simpleanalyticscdn.com/noscript.gif" alt="" referrerpolicy="no-referrer-when-downgrade"></noscript>`
	case "cloudflare":
		beacon := html.EscapeString(`{"token":` + jsString(cfg.ID) + `}`)
		out.Tags = `<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='` + beacon + `'></script>`
		out.ScriptSrc = []string{"https://static.cloudflareinsights.com"}
		out.Connect = []string{"https://cloudflareinsights.com"}
	case "", "none":
		return Output{}, false
	default:
		return Output{}, false
	}
	if out.Body != "" {
		out.Tags += `<script async src="` + html.EscapeString(sameOriginScript) + `"></script>`
	}
	return out, true
}

// Name returns the human-readable provider name shown on the privacy page.
func Name(provider string) string {
	switch strings.ToLower(provider) {
	case "google":
		return "Google Analytics"
	case "matomo":
		return "Matomo"
	case "piwik":
		return "Piwik"
	case "owa":
		return "Open Web Analytics"
	case "fathom":
		return "Fathom Analytics"
	case "plausible":
		return "Plausible Analytics"
	case "umami":
		return "Umami"
	case "simple":
		return "Simple Analytics"
	case "cloudflare":
		return "Cloudflare Web Analytics"
	default:
		return ""
	}
}

// Sources returns deduplicated origins required by a provider's CSP directives.
func Sources(cfg config.TrackingConfig) (script, connect, image []string) {
	out, ok := Build(cfg, "/server/tracking.js")
	if !ok {
		return nil, nil, nil
	}
	return out.ScriptSrc, out.Connect, out.ImageSrc
}

func originOf(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host
}

func jsString(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}
