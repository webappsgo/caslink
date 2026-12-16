package server

import (
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/webappsgo/caslink/src/geoip"
)

func (s *Server) geoIPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.geoip == nil {
			next.ServeHTTP(w, r)
			return
		}
		ipText, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ipText = r.RemoteAddr
		}
		address, err := netip.ParseAddr(strings.Trim(ipText, "[]"))
		if err == nil && s.blocklistAllowlisted(address) {
			next.ServeHTTP(w, r)
			return
		}
		if s.requestTargetsTorService(r) {
			if !s.geoip.TorAllowed() {
				s.rejectGeoIPRequest(w, r, "tor")
				return
			}
			next.ServeHTTP(w, r.WithContext(geoip.WithTorRequest(r.Context())))
			return
		}
		ip := net.ParseIP(strings.Trim(ipText, "[]"))
		if !s.geoip.CountryAllowed(ip) {
			s.rejectGeoIPRequest(w, r, "country")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requestTargetsTorService(r *http.Request) bool {
	if s.torManager == nil {
		return false
	}
	onion := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.torManager.OnionAddress())), ".")
	if onion == "" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Host)), ".")
	if hostOnly, _, err := net.SplitHostPort(host); err == nil {
		host = hostOnly
	}
	return host == onion
}

func (s *Server) rejectGeoIPRequest(w http.ResponseWriter, r *http.Request, reason string) {
	if s.log != nil && s.log.Security != nil {
		s.log.Security.Printf("geoip denied ip=%s reason=%s", r.RemoteAddr, reason)
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
}
