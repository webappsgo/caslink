package server

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

type trustedIPEntry struct {
	CIDR string `json:"cidr"`
}

func (s *Server) blocklistMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		manager := s.blocklists
		if manager == nil || !s.config.Server.Security.Blocklists.Enabled {
			next.ServeHTTP(w, r)
			return
		}
		ipText, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ipText = r.RemoteAddr
		}
		ip, err := netip.ParseAddr(strings.Trim(ipText, "[]"))
		if err == nil {
			if s.blocklistAllowlisted(ip) {
				next.ServeHTTP(w, r)
				return
			}
			if blocked, lists, _ := manager.CheckIP(ip); blocked {
				manager.RecordBlocked()
				if s.config.Server.Security.Blocklists.LogBlocked {
					s.log.Security.Printf("blocklist blocked ip=%s sources=%s", ip.String(), strings.Join(lists, ","))
				}
				if s.config.Server.Security.Blocklists.Action == "drop" {
					if hj, ok := w.(http.Hijacker); ok {
						conn, _, e := hj.Hijack()
						if e == nil {
							_ = conn.Close()
						}
						return
					}
					panic(http.ErrAbortHandler)
				}
				w.Header().Set("Cache-Control", "no-store")
				message := s.config.Server.Security.Blocklists.RejectMessage
				if message == "" {
					message = "Forbidden"
				}
				http.Error(w, message, http.StatusForbidden)
				return
			}
		}
		for _, target := range blocklistDomainTargets(r) {
			if blocked, lists := manager.CheckDomain(target); blocked {
				manager.RecordBlocked()
				if s.config.Server.Security.Blocklists.LogBlocked {
					s.log.Security.Printf("blocklist blocked domain=%s sources=%s", target, strings.Join(lists, ","))
				}
				w.Header().Set("Cache-Control", "no-store")
				message := s.config.Server.Security.Blocklists.RejectMessage
				if message == "" {
					message = "Forbidden"
				}
				http.Error(w, message, http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) blocklistAllowlisted(ip netip.Addr) bool {
	value, found, err := s.store.GetConfigValue("security.allowlist_ips")
	if err != nil || !found {
		return false
	}
	var entries []trustedIPEntry
	if json.Unmarshal([]byte(value), &entries) != nil {
		for _, raw := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' ' }) {
			if address, e := netip.ParseAddr(raw); e == nil && address == ip {
				return true
			}
		}
		return false
	}
	for _, entry := range entries {
		if prefix, e := netip.ParsePrefix(entry.CIDR); e == nil && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func blocklistDomainTargets(r *http.Request) []string {
	var targets []string
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		origin = strings.TrimSpace(r.Header.Get("Referer"))
	}
	if origin != "" {
		targets = append(targets, origin)
	}
	for key, values := range r.URL.Query() {
		if strings.Contains(strings.ToLower(key), "url") {
			targets = append(targets, values...)
		}
	}
	if r.Body != nil && r.ContentLength <= 2<<20 {
		body, err := io.ReadAll(io.LimitReader(r.Body, (2<<20)+1))
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
		if err == nil && len(body) <= 2<<20 {
			mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			switch mediaType {
			case "application/x-www-form-urlencoded":
				if values, e := url.ParseQuery(string(body)); e == nil {
					for key, items := range values {
						if strings.Contains(strings.ToLower(key), "url") {
							targets = append(targets, items...)
						}
						if strings.Contains(strings.ToLower(key), "email") {
							for _, email := range items {
								if at := strings.LastIndex(email, "@"); at >= 0 {
									targets = append(targets, email[at+1:])
								}
							}
						}
					}
				}
			case "application/json":
				var payload any
				if json.Unmarshal(body, &payload) == nil {
					collectBlocklistTargets(payload, &targets)
				}
			}
		}
	}
	return targets
}

func collectBlocklistTargets(value any, targets *[]string) {
	switch item := value.(type) {
	case map[string]any:
		for key, value := range item {
			name := strings.ToLower(key)
			if text, ok := value.(string); ok {
				if strings.Contains(name, "url") {
					*targets = append(*targets, text)
				}
				if strings.Contains(name, "email") {
					if at := strings.LastIndex(text, "@"); at >= 0 {
						*targets = append(*targets, text[at+1:])
					}
				}
			}
			collectBlocklistTargets(value, targets)
		}
	case []any:
		for _, value := range item {
			collectBlocklistTargets(value, targets)
		}
	}
}
