package config

import (
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"strings"
)

var clientIPHeaders = []string{
	"X-Forwarded-For",
	"Forwarded",
	"CF-Connecting-IP",
	"True-Client-IP",
	"X-Real-IP",
	"X-Client-IP",
}

// NormalizeProxyHeader returns the canonical supported proxy header name.
func NormalizeProxyHeader(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "auto") {
		return "auto"
	}
	if len(value) == 0 || len(value) > 64 {
		return ""
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && !strings.ContainsRune("!#$%&'*+-.^_`|~", char) {
			return ""
		}
	}
	return textproto.CanonicalMIMEHeaderKey(value)
}

// ResolveClientIP resolves a client address from a trusted proxy chain.
func ResolveClientIP(r *http.Request, resolver *TrustedProxyResolver, pinnedHeader string) string {
	peer := normalizeClientIP(PeerIP(r.RemoteAddr))
	if resolver == nil || !resolver.IsTrusted(peer) {
		return peer
	}
	var header string
	pinnedHeader = NormalizeProxyHeader(pinnedHeader)
	if pinnedHeader != "auto" {
		header = pinnedHeader
	} else {
		for _, candidate := range clientIPHeaders {
			if len(r.Header.Values(candidate)) > 0 {
				header = candidate
				break
			}
		}
	}
	if header == "" {
		return peer
	}
	values := r.Header.Values(header)
	if header == "X-Forwarded-For" || header == "Forwarded" {
		hops := proxyHops(values, header == "Forwarded")
		if len(hops) > 32 {
			hops = hops[len(hops)-32:]
		}
		client := peer
		for i := len(hops) - 1; i >= 0; i-- {
			address := normalizeClientIP(hops[i])
			if address == "" {
				return client
			}
			client = address
			if !resolver.IsTrusted(address) {
				return address
			}
		}
		if len(hops) > 0 {
			return client
		}
		return peer
	}
	for _, value := range values {
		if address := normalizeClientIP(value); address != "" {
			return address
		}
	}
	return peer
}

func proxyHops(values []string, forwarded bool) []string {
	var hops []string
	for _, value := range values {
		for _, item := range splitHeaderValues(value, ',') {
			if !forwarded {
				hops = append(hops, strings.TrimSpace(item))
				continue
			}
			for _, parameter := range splitHeaderValues(item, ';') {
				key, value, ok := strings.Cut(strings.TrimSpace(parameter), "=")
				if ok && strings.EqualFold(key, "for") {
					hops = append(hops, strings.Trim(strings.TrimSpace(value), `"`))
					break
				}
			}
		}
	}
	return hops
}

func splitHeaderValues(value string, separator rune) []string {
	var values []string
	start := 0
	quoted := false
	for i, character := range value {
		switch character {
		case '"':
			quoted = !quoted
		case separator:
			if !quoted {
				values = append(values, value[start:i])
				start = i + 1
			}
		}
	}
	return append(values, value[start:])
}

func normalizeClientIP(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "unknown") || strings.HasPrefix(value, "_") {
		return ""
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	} else {
		value = strings.Trim(value, "[]")
	}
	if zone := strings.LastIndexByte(value, '%'); zone >= 0 {
		value = value[:zone]
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return ""
	}
	return address.Unmap().String()
}

// NormalizeClientIP returns the canonical address form, or an empty string if
// value is not an IP address.
func NormalizeClientIP(value string) string { return normalizeClientIP(value) }

// NormalizeTrustedProxyEntries validates and canonicalizes a proxy IP/CIDR list.
func NormalizeTrustedProxyEntries(entries []string) ([]string, bool) {
	normalized := make([]string, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if address, err := netip.ParseAddr(entry); err == nil && address.Zone() == "" {
			entry = address.Unmap().String()
		} else if prefix, err := netip.ParsePrefix(entry); err == nil && prefix.Addr().Zone() == "" {
			entry = prefix.Masked().String()
		} else {
			return nil, false
		}
		if _, ok := seen[entry]; ok {
			continue
		}
		seen[entry] = struct{}{}
		normalized = append(normalized, entry)
	}
	return normalized, true
}
