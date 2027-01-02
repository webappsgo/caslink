package config

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"
)

type proxyTrustContextKey struct{}

type proxyTrustContext struct {
	peer               string
	trusted            bool
	requestURL         string
	resolvedHost       string
	overlayHost        string
	onionAdvertisement string
}

// WithResolvedHost records a host that middleware has already accepted as
// either the primary application host or an active custom domain.
func WithResolvedHost(ctx context.Context, host string) context.Context {
	value, _ := ctx.Value(proxyTrustContextKey{}).(proxyTrustContext)
	value.resolvedHost = validRequestHost(host)
	return context.WithValue(ctx, proxyTrustContextKey{}, value)
}

// RequestHostCandidate returns the host presented by the request, honoring a
// forwarded host only when the original peer is trusted. It never supplies a
// configured fallback, so callers can safely decide whether a host is known.
func RequestHostCandidate(r *http.Request) string {
	if r == nil {
		return ""
	}
	if IsTrustedRequest(r) {
		for _, name := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			if host := validRequestHost(strings.Split(r.Header.Get(name), ",")[0]); host != "" {
				return host
			}
		}
	}
	return validRequestHost(r.Host)
}

var domainLearning = struct {
	sync.Mutex
	observations                    map[string][]time.Time
	learned                         map[string]map[string][]time.Time
	domains                         []string
	enabled, liveReload, logChanges bool
	minSamples                      int
	window                          time.Duration
	lastPrimary                     string
	lastObservedBase                string
	lastObservedIP                  bool
	lastObserved                    bool
	lastProxyHost                   string
	lastProxyScheme                 string
	persistProxyScheme              func(string, string, time.Time) error
}{observations: make(map[string][]time.Time), learned: make(map[string]map[string][]time.Time), enabled: true, liveReload: true, logChanges: true, minSamples: 3, window: 5 * time.Minute}

// ConfigureURLDetection applies the validated process-level live domain policy.
func ConfigureURLDetection(settings URLDetectionConfig, domains ...string) {
	domainLearning.Lock()
	defer domainLearning.Unlock()
	domainLearning.domains = append(domainLearning.domains[:0], domains...)
	domainLearning.enabled = settings.Learning
	domainLearning.liveReload = settings.LiveReload
	domainLearning.logChanges = settings.LogChanges
	domainLearning.minSamples = settings.MinSamples
	if window, err := time.ParseDuration(settings.SampleWindow); err == nil && window > 0 {
		domainLearning.window = window
	}
}

// ConfigureLearnedOriginScheme restores the latest trusted proxy observation
// and installs its durable writer.
func ConfigureLearnedOriginScheme(host, scheme string, persist func(string, string, time.Time) error) {
	domainLearning.Lock()
	defer domainLearning.Unlock()
	domainLearning.lastProxyHost = strings.ToLower(strings.TrimSpace(host))
	if scheme == "http" || scheme == "https" {
		domainLearning.lastProxyScheme = scheme
	} else {
		domainLearning.lastProxyScheme = ""
	}
	domainLearning.persistProxyScheme = persist
}

func rememberProxyOrigin(host, scheme string) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || (scheme != "http" && scheme != "https") {
		return
	}
	domainLearning.Lock()
	changed := host != domainLearning.lastProxyHost || scheme != domainLearning.lastProxyScheme
	domainLearning.lastProxyHost = host
	domainLearning.lastProxyScheme = scheme
	persist := domainLearning.persistProxyScheme
	domainLearning.Unlock()
	if changed && persist != nil {
		if persist(host, scheme, time.Now().UTC()) != nil {
			log.Printf("url detection: could not persist trusted proxy scheme")
		}
	}
}

// GetBaseDomain returns the base of the first configured DOMAIN or the
// currently learned primary hostname.
func GetBaseDomain() string {
	domainLearning.Lock()
	if len(domainLearning.domains) > 0 {
		domain := domainLearning.domains[0]
		domainLearning.Unlock()
		return learnedBase(domain)
	}
	primary := domainLearning.lastPrimary
	domainLearning.Unlock()
	return learnedBase(primary)
}

// GetWildcardDomain returns the configured or learned wildcard when the
// sampling rules establish one.
func GetWildcardDomain() string {
	domainLearning.Lock()
	defer domainLearning.Unlock()
	if len(domainLearning.domains) >= 2 {
		base := learnedBase(domainLearning.domains[0])
		for _, domain := range domainLearning.domains[1:] {
			if learnedBase(domain) != base {
				return ""
			}
		}
		if base != "" {
			return "*." + base
		}
		return ""
	}
	cutoff := time.Now().Add(-domainLearning.window)
	if len(domainLearning.domains) == 1 {
		domain := domainLearning.domains[0]
		count := 0
		for _, at := range domainLearning.observations[domain] {
			if at.After(cutoff) {
				count++
			}
		}
		base := learnedBase(domain)
		if learningLiveLocked() && count >= domainLearning.minSamples && base != "" {
			return "*." + base
		}
		return ""
	}
	for base, hosts := range domainLearning.learned {
		count, distinct := 0, 0
		for _, samples := range hosts {
			active := 0
			for _, at := range samples {
				if at.After(cutoff) {
					active++
				}
			}
			if active > 0 {
				distinct++
				count += active
			}
		}
		if learningLiveLocked() && count >= domainLearning.minSamples && distinct >= 2 {
			return "*." + base
		}
	}
	return ""
}

// WithTrustedProxy records the trust decision made from the original TCP peer.
func WithTrustedProxy(ctx context.Context, trusted bool) context.Context {
	return WithOriginalPeer(ctx, "", trusted)
}

// WithOriginalPeer preserves the original TCP peer and its trust decision.
func WithOriginalPeer(ctx context.Context, peer string, trusted bool) context.Context {
	value, _ := ctx.Value(proxyTrustContextKey{}).(proxyTrustContext)
	value.peer = peer
	value.trusted = trusted
	return context.WithValue(ctx, proxyTrustContextKey{}, value)
}

// OriginalPeer returns the TCP peer captured before RemoteAddr is rewritten.
func OriginalPeer(r *http.Request) string {
	value, _ := r.Context().Value(proxyTrustContextKey{}).(proxyTrustContext)
	return value.peer
}

// WithResolvedBaseURL stores the request's prefix after proxy/config
// precedence has been applied.
func WithResolvedBaseURL(ctx context.Context, baseURL string) context.Context {
	value, _ := ctx.Value(proxyTrustContextKey{}).(proxyTrustContext)
	value.requestURL = cleanBaseURL(baseURL)
	return context.WithValue(ctx, proxyTrustContextKey{}, value)
}

// WithOverlayHost marks a request whose incoming Host matched a running Tor
// or I2P listener. The server sets this only after matching its live address.
func WithOverlayHost(ctx context.Context, host string) context.Context {
	value, _ := ctx.Value(proxyTrustContextKey{}).(proxyTrustContext)
	value.overlayHost = strings.TrimSpace(host)
	return context.WithValue(ctx, proxyTrustContextKey{}, value)
}

// WithOnionAdvertisement marks a clearnet request eligible for the configured
// Onion-Location advertisement using the active hidden-service address.
func WithOnionAdvertisement(ctx context.Context, host string) context.Context {
	value, _ := ctx.Value(proxyTrustContextKey{}).(proxyTrustContext)
	value.onionAdvertisement = strings.TrimSpace(host)
	return context.WithValue(ctx, proxyTrustContextKey{}, value)
}

// IsTrustedRequest reports the trust decision made before RemoteAddr rewriting.
func IsTrustedRequest(r *http.Request) bool {
	value, _ := r.Context().Value(proxyTrustContextKey{}).(proxyTrustContext)
	return value.trusted
}

// RequestBaseURL resolves the request path prefix, honoring proxy headers only
// when the middleware recorded a trusted original peer.
func RequestBaseURL(r *http.Request, configured string) string {
	if value, ok := r.Context().Value(proxyTrustContextKey{}).(proxyTrustContext); ok && value.requestURL != "" {
		return value.requestURL
	}
	if IsTrustedRequest(r) {
		for _, name := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
			if value := cleanBaseURL(r.Header.Get(name)); value != "" {
				return value
			}
		}
	}
	if value := cleanBaseURL(configured); value != "" {
		return value
	}
	return "/"
}

// RequestProto resolves the external request scheme, honoring forwarding
// headers only when the middleware trusted the original TCP peer.
func RequestProto(r *http.Request) string {
	host := strings.ToLower(requestHostName(validRequestHost(r.Host)))
	if overlayHost := requestOverlayHost(r); overlayHost != "" {
		host = strings.ToLower(requestHostName(overlayHost))
	}
	if strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") {
		return "http"
	}
	if IsTrustedRequest(r) {
		if value := trustedForwardedScheme(r); value != "" {
			domainLearning.Lock()
			domainLearning.lastProxyScheme = value
			domainLearning.Unlock()
			return value
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func trustedForwardedScheme(r *http.Request) string {
	if value := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])); value == "http" || value == "https" {
		return value
	}
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl"))) {
	case "on":
		return "https"
	case "off":
		return "http"
	}
	if value := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Url-Scheme"), ",")[0])); value == "http" || value == "https" {
		return value
	}
	return ""
}

// SchemeWithoutRequest resolves an external link scheme without trusting a
// request Host header. A trusted proxy observation is the runtime fallback.
func SchemeWithoutRequest(settings ServerSettings) string {
	if validPublicOrigin(settings.PublicOrigin) {
		parsed, _ := url.Parse(strings.TrimSpace(settings.PublicOrigin))
		return parsed.Scheme
	}
	if settings.SSL.Enabled || settings.Port == 443 || settings.HTTPSPort > 0 || settings.TLSListenPort > 0 {
		return "https"
	}
	domainLearning.Lock()
	defer domainLearning.Unlock()
	if domainLearning.lastProxyScheme == "http" || domainLearning.lastProxyScheme == "https" {
		return domainLearning.lastProxyScheme
	}
	return "http"
}

// ActivationBaseURL builds links only from the fixed public origin or DOMAIN.
func ActivationBaseURL(cfg *ServerConfig) string {
	if cfg == nil {
		return ""
	}
	basePath := strings.TrimRight(NormalizeBaseURL(cfg.Server.BaseURL), "/")
	if basePath == "/" {
		basePath = ""
	}
	if cfg.Server.PublicOrigin != "" {
		if !validPublicOrigin(cfg.Server.PublicOrigin) {
			return ""
		}
		return strings.TrimRight(cfg.Server.PublicOrigin, "/") + basePath
	}
	devMode := cfg.Server.Mode == "development" || cfg.Server.Mode == "debug"
	for _, domain := range cfg.Server.Domains {
		domain = strings.ToLower(strings.TrimSpace(domain))
		if !IsValidDomain(domain, devMode, "caslink") || isLocalhost(domain) {
			continue
		}
		scheme := SchemeWithoutRequest(cfg.Server)
		host := domain
		port := cfg.Server.EffectivePortForProto(scheme)
		isDefaultPort := (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
		if port > 0 && !isDefaultPort {
			host = net.JoinHostPort(domain, strconv.Itoa(port))
		}
		return scheme + "://" + host + basePath
	}
	return ""
}

// StartupOrigin resolves the startup origin used by URL-bound protocols.
func StartupOrigin(cfg *ServerConfig) string {
	if cfg == nil {
		return ""
	}
	if startupURL := ActivationBaseURL(cfg); startupURL != "" {
		if parsed, err := url.Parse(startupURL); err == nil && parsed.Scheme != "" && parsed.Host != "" {
			return parsed.Scheme + "://" + parsed.Host
		}
	}
	scheme := SchemeWithoutRequest(cfg.Server)
	host := StartupFQDN(cfg.Server.Domains, cfg.Server.Mode)
	if host == "" {
		return ""
	}
	port := cfg.Server.EffectivePortForProto(scheme)
	if port > 0 && (scheme != "https" || port != 443) && (scheme != "http" || port != 80) {
		host = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return scheme + "://" + host
}

func cleanBaseURL(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "?#\\") {
		return ""
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "." || segment == ".." {
			return ""
		}
	}
	value = strings.TrimRight(value, "/")
	if value == "" {
		return "/"
	}
	return value
}

// NormalizeBaseURL validates a configured URL path prefix and returns "/" for
// an empty or malformed value.
func NormalizeBaseURL(value string) string {
	if clean := cleanBaseURL(value); clean != "" {
		return clean
	}
	return "/"
}

// PathWithBaseURL prefixes a same-origin absolute path with the resolved
// request prefix, preserving paths that are already prefixed.
func PathWithBaseURL(r *http.Request, configured, requestPath string) string {
	prefix := RequestBaseURL(r, configured)
	if !strings.HasPrefix(requestPath, "/") || strings.HasPrefix(requestPath, "//") || prefix == "/" {
		return requestPath
	}
	if requestPath == prefix || strings.HasPrefix(requestPath, prefix+"/") {
		return requestPath
	}
	return prefix + requestPath
}

// RequestFQDN resolves a validated host from trusted proxy headers, the
// request host when it matches the configured hostname, or configuration.
func RequestFQDN(r *http.Request, configured string) string {
	return RequestFQDNMode(r, configured, "development")
}

// StartupFQDN resolves the public host for startup output when no request
// exists, using configured domains and validated runtime fallbacks.
func StartupFQDN(domains []string, appMode string) string {
	devMode := appMode == "development" || appMode == "debug"
	for _, domain := range domains {
		if IsValidDomain(domain, devMode, "caslink") && !isLocalhost(domain) {
			return strings.ToLower(strings.TrimSpace(domain))
		}
	}
	for _, candidate := range []string{systemHostname(), os.Getenv("HOSTNAME")} {
		if IsValidHost(candidate, devMode, "caslink") && !isLocalhost(candidate) {
			return strings.ToLower(strings.TrimSpace(candidate))
		}
	}
	return publicIP()
}

// RequestFQDNMode resolves a request hostname against the explicit DOMAIN
// allowlist; the configured argument contains DOMAIN input.
func RequestFQDNMode(r *http.Request, configured, appMode string) string {
	return requestFQDNMode(r, configured, appMode, "")
}

func requestFQDNMode(r *http.Request, configured, appMode, publicOrigin string) string {
	if resolvedHost := resolvedRequestHost(r); resolvedHost != "" {
		return resolvedHost
	}
	devMode := appMode == "development" || appMode == "debug"
	domains := splitDomainsMode(configured, devMode)
	publicDomains := domains[:0]
	for _, domain := range domains {
		if !isLocalhost(domain) && !isLoopbackHost(domain) {
			publicDomains = append(publicDomains, domain)
		}
	}
	domains = publicDomains
	if IsTrustedRequest(r) {
		for _, name := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			if value := validRequestHost(strings.Split(r.Header.Get(name), ",")[0]); value != "" && !isLocalhost(requestHostName(value)) && validForwardedHost(value, devMode) {
				if scheme := trustedForwardedScheme(r); scheme != "" {
					rememberProxyOrigin(requestHostName(value), scheme)
				}
				if len(domains) == 0 {
					recordHostTransition(requestHostName(value))
					recordObservedHost(requestHostName(value))
				}
				if len(domains) == 1 && requestHostName(value) != domains[0] && strings.HasSuffix(requestHostName(value), "."+domains[0]) {
					recordLearnedDomain(domains[0])
					if !DomainAllowed(requestHostName(value), domains, devMode) {
						return domains[0]
					}
				}
				if len(domains) == 0 {
					if learningLive() {
						if primary := learnedPrimary(requestHostName(value)); primary != "" {
							return primary
						}
					}
					return value
				}
				return value
			}
		}
	}
	host := validRequestHost(r.Host)
	if host != "" && !isLocalhost(requestHostName(host)) && !isLoopbackHost(requestHostName(host)) && IsValidHost(requestHostName(host), devMode, "caslink") && isOwnRequestHost(requestHostName(host), domains, publicOrigin, devMode) {
		return host
	}
	if len(domains) > 0 {
		return domains[0]
	}
	for _, candidate := range []string{systemHostname(), os.Getenv("HOSTNAME")} {
		if IsValidHost(candidate, appMode == "development" || appMode == "debug", "caslink") && !isLocalhost(candidate) {
			return candidate
		}
	}
	if candidate := publicIP(); candidate != "" {
		return validRequestHost(candidate)
	}
	return ""
}

func isOwnRequestHost(host string, domains []string, publicOrigin string, devMode bool) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	if DomainAllowed(host, domains, devMode) || learnedHostAllowed(host) {
		return true
	}
	if publicOrigin != "" {
		origin, err := url.Parse(publicOrigin)
		return err == nil && strings.EqualFold(host, origin.Hostname())
	}
	return len(domains) == 0 && isNodeSelfHost(host)
}

func isNodeSelfHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		if systemHost := validRequestHost(systemHostname()); systemHost != "" && strings.EqualFold(host, requestHostName(systemHost)) {
			return true
		}
		return false
	}
	address = address.WithZone("").Unmap()
	if address.IsLoopback() {
		return true
	}
	snapshot, err := cachedNetworkAddressSnapshot.get()
	if err != nil {
		return false
	}
	for _, ownAddress := range snapshot.addresses {
		if ownAddress == address {
			return true
		}
	}
	return false
}

const networkAddressCacheTTL = 15 * time.Second

type networkAddressSnapshot struct {
	addresses  []netip.Addr
	publicIPv4 string
	publicIPv6 string
}

type networkAddressCache struct {
	mu     sync.Mutex
	value  atomic.Pointer[networkAddressCacheEntry]
	lookup func() (networkAddressSnapshot, error)
}

type networkAddressCacheEntry struct {
	expires  time.Time
	snapshot networkAddressSnapshot
	err      error
}

func (cache *networkAddressCache) get() (networkAddressSnapshot, error) {
	now := time.Now()
	if entry := cache.value.Load(); entry != nil && now.Before(entry.expires) {
		return entry.snapshot, entry.err
	}

	cache.mu.Lock()
	defer cache.mu.Unlock()
	now = time.Now()
	if entry := cache.value.Load(); entry != nil && now.Before(entry.expires) {
		return entry.snapshot, entry.err
	}

	snapshot, err := cache.lookup()
	ttl := networkAddressCacheTTL
	if err != nil {
		ttl = time.Second
	}
	cache.value.Store(&networkAddressCacheEntry{expires: now.Add(ttl), snapshot: snapshot, err: err})
	return snapshot, err
}

var cachedNetworkAddressSnapshot = networkAddressCache{lookup: lookupNetworkAddressSnapshot}

func lookupNetworkAddressSnapshot() (networkAddressSnapshot, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return networkAddressSnapshot{}, err
	}

	snapshot := networkAddressSnapshot{}
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil {
				continue
			}
			ip := prefix.Addr().WithZone("").Unmap()
			snapshot.addresses = append(snapshot.addresses, ip)
			if iface.Flags&net.FlagUp == 0 || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			if ip.Is6() {
				if snapshot.publicIPv6 == "" {
					snapshot.publicIPv6 = ip.String()
				}
			} else if snapshot.publicIPv4 == "" {
				snapshot.publicIPv4 = ip.String()
			}
		}
	}
	return snapshot, nil
}

func isLocalhost(host string) bool {
	return strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(host), "."), "localhost")
}

func isLoopbackHost(host string) bool {
	address, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]"))
	return err == nil && address.IsLoopback()
}

// DomainAllowed enforces explicit DOMAIN entries and the learned single-domain wildcard.
func DomainAllowed(host string, domains []string, devMode bool) bool {
	host = strings.ToLower(host)
	if isLocalhost(host) || !IsValidHost(host, devMode, "caslink") {
		return false
	}
	for _, domain := range domains {
		if host == domain {
			return true
		}
	}
	if len(domains) == 0 {
		return learnedHostAllowed(host)
	}
	if len(domains) > 1 {
		base := learnedBase(domains[0])
		sameBase := base != ""
		for _, domain := range domains[1:] {
			if learnedBase(domain) != base {
				sameBase = false
				break
			}
		}
		return sameBase && strings.HasSuffix(host, "."+base)
	}
	if !strings.HasSuffix(host, "."+domains[0]) {
		return false
	}
	domainLearning.Lock()
	defer domainLearning.Unlock()
	cutoff := time.Now().Add(-domainLearning.window)
	seen := domainLearning.observations[domains[0]]
	kept := seen[:0]
	for _, at := range seen {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
	}
	domainLearning.observations[domains[0]] = kept
	return learningLiveLocked() && len(kept) >= domainLearning.minSamples
}

// LearnedOriginsExist reports whether trusted proxy observations currently
// produce a live wildcard allow-list entry.
func LearnedOriginsExist() bool {
	return GetWildcardDomain() != ""
}

// LearnedPublicHosts returns the currently sampled public hostnames. A host
// is included only after the configured trusted-proxy sample threshold.
func LearnedPublicHosts() []string {
	domainLearning.Lock()
	defer domainLearning.Unlock()
	if !learningLiveLocked() {
		return nil
	}
	cutoff := time.Now().Add(-domainLearning.window)
	var hosts []string
	for _, candidates := range domainLearning.learned {
		for host, samples := range candidates {
			active := samples[:0]
			for _, at := range samples {
				if at.After(cutoff) {
					active = append(active, at)
				}
			}
			candidates[host] = active
			if len(active) >= domainLearning.minSamples && net.ParseIP(host) == nil && !isLocalhost(host) {
				hosts = append(hosts, host)
			}
		}
	}
	sort.Strings(hosts)
	return hosts
}

func learnedHostAllowed(host string) bool {
	if !learningLive() {
		return false
	}
	if wildcard := GetWildcardDomain(); strings.HasPrefix(wildcard, "*.") && strings.HasSuffix(host, wildcard[1:]) {
		return true
	}
	base := learnedBase(host)
	domainLearning.Lock()
	defer domainLearning.Unlock()
	if base == "" {
		return false
	}
	cutoff := time.Now().Add(-domainLearning.window)
	count := 0
	for _, at := range domainLearning.learned[base][host] {
		if at.After(cutoff) {
			count++
		}
	}
	return count >= domainLearning.minSamples
}

func learningLive() bool {
	domainLearning.Lock()
	defer domainLearning.Unlock()
	return learningLiveLocked()
}
func learningLiveLocked() bool { return domainLearning.enabled && domainLearning.liveReload }

func validForwardedHost(host string, devMode bool) bool {
	host = requestHostName(host)
	if address, err := netip.ParseAddr(host); err == nil {
		return address.IsGlobalUnicast() && !address.IsPrivate() && !address.IsLoopback() && !address.IsLinkLocalUnicast()
	}
	return IsValidHost(host, devMode, "caslink")
}

func learnedBase(host string) string {
	base, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return base
}

func recordObservedHost(host string) {
	base := learnedBase(host)
	if base == "" {
		return
	}
	domainLearning.Lock()
	defer domainLearning.Unlock()
	if !learningLiveLocked() {
		return
	}
	if domainLearning.learned[base] == nil {
		domainLearning.learned[base] = make(map[string][]time.Time)
	}
	domainLearning.learned[base][host] = append(domainLearning.learned[base][host], time.Now())
}

func recordHostTransition(host string) {
	address, addressErr := netip.ParseAddr(host)
	isIP := addressErr == nil && address.IsValid()
	base := learnedBase(host)
	domainLearning.Lock()
	defer domainLearning.Unlock()
	if !learningLiveLocked() {
		return
	}
	if base == "" && !isIP {
		return
	}
	if domainLearning.lastObserved && domainLearning.logChanges {
		if domainLearning.lastObservedIP && !isIP {
			log.Printf("url detection: public hostname %q replaced an earlier IP host", host)
		} else if !isIP && domainLearning.lastObservedBase != base {
			log.Printf("url detection: conflicting host %q; using the most recently observed domain", host)
		}
	}
	if !isIP {
		domainLearning.lastObservedBase = base
	}
	domainLearning.lastObservedIP = isIP
	domainLearning.lastObserved = true
}

func learnedPrimary(host string) string {
	base := learnedBase(host)
	if base == "" {
		return ""
	}
	domainLearning.Lock()
	defer domainLearning.Unlock()
	cutoff := time.Now().Add(-domainLearning.window)
	var primary string
	best, total := 0, 0
	for candidate, samples := range domainLearning.learned[base] {
		kept := samples[:0]
		for _, at := range samples {
			if at.After(cutoff) {
				kept = append(kept, at)
			}
		}
		domainLearning.learned[base][candidate] = kept
		total += len(kept)
		if len(kept) > 0 {
			count := len(kept)
			if strings.HasPrefix(candidate, "www.") {
				count--
			}
			if count > best || count == best && (candidate == base || primary != base && candidate < primary) {
				primary, best = candidate, count
			}
		}
	}
	if total < domainLearning.minSamples {
		return ""
	}
	if primary != "" && primary != domainLearning.lastPrimary {
		if domainLearning.logChanges {
			log.Printf("url detection: learned primary hostname %q", primary)
		}
		domainLearning.lastPrimary = primary
	}
	return primary
}

func recordLearnedDomain(domain string) {
	domainLearning.Lock()
	defer domainLearning.Unlock()
	if !learningLiveLocked() {
		return
	}
	domainLearning.observations[domain] = append(domainLearning.observations[domain], time.Now())
}

var publicIPLookup = lookupPublicIP

func publicIP() string { return publicIPLookup() }

func lookupPublicIP() string {
	snapshot, err := cachedNetworkAddressSnapshot.get()
	if err != nil {
		return ""
	}
	if snapshot.publicIPv6 != "" {
		return snapshot.publicIPv6
	}
	return snapshot.publicIPv4
}

var systemHostnameLookup = func() string { value, _ := os.Hostname(); return value }

func systemHostname() string { return systemHostnameLookup() }

func splitDomainsMode(value string, devMode bool) []string {
	return normalizeDomainEntries(strings.Split(value, ","), devMode, false)
}

// NormalizeDomainEntry removes URL details that DOMAIN does not own and
// returns the canonical lowercase hostname.
func NormalizeDomainEntry(value string) (string, error) {
	original := strings.TrimSpace(value)
	if original == "" || strings.ContainsAny(original, " \t\r\n") {
		return "", fmt.Errorf("DOMAIN entry is empty or contains whitespace")
	}
	lower := strings.ToLower(original)
	host := ""
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		parsed, err := url.Parse(original)
		if err != nil || parsed.User != nil || parsed.Hostname() == "" {
			return "", fmt.Errorf("DOMAIN entry is not a valid HTTP(S) URL")
		}
		if port := parsed.Port(); port != "" && !validPort(port) {
			return "", fmt.Errorf("DOMAIN entry has an invalid port")
		}
		host = parsed.Hostname()
	} else {
		if strings.Contains(lower, "://") {
			return "", fmt.Errorf("DOMAIN entry uses an unsupported scheme")
		}
		end := strings.IndexAny(original, "/?#")
		if end >= 0 {
			original = original[:end]
		}
		if original == "" {
			return "", fmt.Errorf("DOMAIN entry has no hostname")
		}
		if strings.Contains(original, "@") {
			return "", fmt.Errorf("DOMAIN entry contains user information")
		}
		host = original
		if strings.Contains(host, ":") {
			name, port, err := net.SplitHostPort(host)
			if err != nil {
				if strings.Count(host, ":") != 1 {
					return "", fmt.Errorf("DOMAIN entry has an invalid host or port")
				}
				name, port, _ = strings.Cut(host, ":")
			}
			if name == "" || !validPort(port) {
				return "", fmt.Errorf("DOMAIN entry has an invalid port")
			}
			host = name
		}
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return "", fmt.Errorf("DOMAIN entry has no hostname")
	}
	return host, nil
}

func normalizeDomainEntries(entries []string, devMode, logChanges bool) []string {
	result := make([]string, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		clean, err := NormalizeDomainEntry(entry)
		if err == nil && !IsValidDomain(clean, devMode, "caslink") {
			err = fmt.Errorf("hostname is not valid for this mode")
		}
		if err != nil {
			if logChanges && strings.TrimSpace(entry) != "" {
				log.Printf("WARN config: invalid DOMAIN entry %q — ignoring", strings.TrimSpace(entry))
			}
			continue
		}
		if _, exists := seen[clean]; exists {
			if logChanges {
				log.Printf("INFO config: duplicate DOMAIN entry %q normalized to %q and collapsed", strings.TrimSpace(entry), clean)
			}
			continue
		}
		seen[clean] = struct{}{}
		if logChanges && clean != strings.TrimSpace(entry) {
			log.Printf("INFO config: normalized DOMAIN entry %q to %q", strings.TrimSpace(entry), clean)
		}
		result = append(result, clean)
	}
	return result
}

// IsValidDomain validates a public DOMAIN entry. Overlay addresses are
// generated and published through their dedicated Tor/I2P controls.
func IsValidDomain(domain string, devMode bool, projectName string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if strings.HasSuffix(domain, ".onion") || strings.HasSuffix(domain, ".i2p") || strings.HasSuffix(domain, ".exit") {
		return false
	}
	return IsValidHost(domain, devMode, projectName)
}

// IsValidHost validates a DNS hostname using public suffix data and mode rules.
func IsValidHost(host string, devMode bool, projectName string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	if host == "localhost" {
		return devMode
	}
	if strings.ContainsAny(host, ":/@?#\\") || strings.HasSuffix(host, ".") {
		return false
	}
	if strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") || strings.HasSuffix(host, ".exit") {
		return true
	}
	if !strings.Contains(host, ".") {
		return devMode && projectName != "" && host == strings.ToLower(projectName)
	}
	if strings.HasSuffix(host, ".home.arpa") {
		return devMode
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	for _, tld := range []string{"localhost", "test", "example", "invalid", "local", "lan", "internal", "home", "localdomain", "intranet", "corp", "private"} {
		if suffix == tld || strings.HasSuffix(suffix, ".home.arpa") {
			return devMode
		}
	}
	if projectName != "" && suffix == strings.ToLower(projectName) {
		return devMode
	}
	if !devMode && !icann {
		return false
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil
}

// RequestAuthority resolves the public host and port using trusted proxy
// metadata, the request Host, the listen port, then the scheme default.
func RequestAuthority(r *http.Request, configured string, listenPort int) string {
	return RequestAuthorityMode(r, configured, "development", listenPort)
}

// RequestFQDNConfigured resolves a request host using public DOMAIN settings
// and runtime detection.
func RequestFQDNConfigured(r *http.Request, cfg *ServerConfig) string {
	if cfg == nil {
		return ""
	}
	if resolvedHost := resolvedRequestHost(r); resolvedHost != "" {
		return resolvedHost
	}
	if overlayHost := requestOverlayHost(r); overlayHost != "" {
		return overlayHost
	}
	return requestFQDNMode(r, strings.Join(cfg.Server.Domains, ","), cfg.Server.Mode, cfg.Server.PublicOrigin)
}

// RequestAuthorityConfigured resolves the request host and effective port
// from the public DOMAIN settings in a server configuration.
func RequestAuthorityConfigured(r *http.Request, cfg *ServerConfig, listenPort int) string {
	if cfg == nil {
		return ""
	}
	if resolvedHost := resolvedRequestHost(r); resolvedHost != "" {
		return authorityForResolvedHost(r, resolvedHost, listenPort)
	}
	if overlayHost := requestOverlayHost(r); overlayHost != "" {
		return overlayHost
	}
	return requestAuthorityMode(r, strings.Join(cfg.Server.Domains, ","), cfg.Server.Mode, listenPort, cfg.Server.PublicOrigin)
}

func resolvedRequestHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	value, _ := r.Context().Value(proxyTrustContextKey{}).(proxyTrustContext)
	return value.resolvedHost
}

func authorityForResolvedHost(r *http.Request, host string, listenPort int) string {
	hostname, port := host, ""
	if parsedHost, parsedPort, err := net.SplitHostPort(host); err == nil {
		hostname, port = parsedHost, parsedPort
	}
	if strings.HasSuffix(strings.ToLower(hostname), ".onion") || strings.HasSuffix(strings.ToLower(hostname), ".i2p") {
		return hostname
	}
	if IsTrustedRequest(r) {
		if forwardedPort := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Port"), ",")[0]); validPort(forwardedPort) {
			port = forwardedPort
		}
	}
	if port == "" && listenPort > 0 && listenPort <= 65535 {
		port = strconv.Itoa(listenPort)
	}
	if port == "" {
		port = "80"
		if RequestProto(r) == "https" {
			port = "443"
		}
	}
	if port == "80" && RequestProto(r) == "http" || port == "443" && RequestProto(r) == "https" {
		return hostname
	}
	if strings.Contains(hostname, ":") {
		return net.JoinHostPort(strings.Trim(hostname, "[]"), port)
	}
	return hostname + ":" + port
}

// IsOwnOrigin reports whether an Origin belongs to the configured server
// origins, independent of the request Host header.
func IsOwnOrigin(r *http.Request, cfg *ServerConfig, rawOrigin string) bool {
	if cfg == nil {
		return false
	}
	scheme, host, port, ok := parseOrigin(rawOrigin)
	if !ok {
		return false
	}
	if publicScheme, publicHost, publicPort, valid := parseOrigin(cfg.Server.PublicOrigin); valid && scheme == publicScheme && host == publicHost && port == publicPort {
		return true
	}
	if overlayHost := requestOverlayHost(r); overlayHost != "" && strings.EqualFold(host, requestHostName(overlayHost)) {
		return scheme == "http" && port == "80"
	}
	devMode := cfg.Server.Mode == "development" || cfg.Server.Mode == "debug"
	if !isOwnRequestHost(host, splitDomainsMode(strings.Join(cfg.Server.Domains, ","), devMode), cfg.Server.PublicOrigin, devMode) {
		return false
	}
	if listenerPort := cfg.Server.EffectivePortForProto(scheme); listenerPort > 0 && port == strconv.Itoa(listenerPort) {
		return true
	}
	if r != nil && IsTrustedRequest(r) && scheme == RequestProto(r) {
		forwardedPort := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Port"), ",")[0])
		if validPort(forwardedPort) && port == forwardedPort {
			return true
		}
		if port == defaultOriginPort(scheme) {
			return true
		}
	}
	return false
}

func parseOrigin(raw string) (scheme, host, port string, ok bool) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.User != nil || parsed.Host == "" || parsed.Path != "" && parsed.Path != "/" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", "", false
	}
	scheme = strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", "", false
	}
	host = validRequestHost(parsed.Hostname())
	if host == "" {
		return "", "", "", false
	}
	port = parsed.Port()
	if port == "" {
		port = defaultOriginPort(scheme)
	}
	if !validPort(port) {
		return "", "", "", false
	}
	return scheme, requestHostName(host), port, true
}

func defaultOriginPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

func requestOverlayHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	value, _ := r.Context().Value(proxyTrustContextKey{}).(proxyTrustContext)
	return value.overlayHost
}

// RequestOverlayHost returns the active Tor or I2P hostname matched by the
// server's overlay middleware, or empty for clearnet requests.
func RequestOverlayHost(r *http.Request) string { return requestOverlayHost(r) }

// RequestOnionAdvertisement returns the active hidden-service address that
// may be advertised on a clearnet HTML response.
func RequestOnionAdvertisement(r *http.Request) string {
	if r == nil {
		return ""
	}
	value, _ := r.Context().Value(proxyTrustContextKey{}).(proxyTrustContext)
	return value.onionAdvertisement
}

// GetURLVars returns the resolved request scheme, hostname, and non-default
// port using an explicit server configuration rather than process globals.
func GetURLVars(r *http.Request, cfg *ServerConfig) (proto, fqdn, port string) {
	if r == nil || cfg == nil {
		return "", "", ""
	}
	proto = RequestProto(r)
	authority := RequestAuthorityConfigured(r, cfg, cfg.Server.EffectivePortForProto(proto))
	if authority == "" {
		return proto, "", ""
	}
	fqdn = authority
	if hostname, resolvedPort, err := net.SplitHostPort(authority); err == nil {
		fqdn, port = hostname, resolvedPort
	}
	if address, err := netip.ParseAddr(strings.Trim(fqdn, "[]")); err == nil && address.Is6() {
		fqdn = "[" + address.String() + "]"
	}
	return proto, fqdn, port
}

// BuildURL creates an absolute URL from the current request and explicit
// server configuration. It returns empty when no safe host can be resolved.
func BuildURL(r *http.Request, requestPath string, cfg *ServerConfig) string {
	proto, fqdn, port := GetURLVars(r, cfg)
	if proto == "" || fqdn == "" {
		return ""
	}
	if requestPath == "" {
		requestPath = "/"
	} else if !strings.HasPrefix(requestPath, "/") {
		requestPath = "/" + requestPath
	}
	requestPath = PathWithBaseURL(r, cfg.Server.BaseURL, requestPath)
	base := proto + "://" + fqdn
	if port != "" {
		base += ":" + port
	}
	return base + requestPath
}

func RequestAuthorityMode(r *http.Request, configured, appMode string, listenPort int) string {
	return requestAuthorityMode(r, configured, appMode, listenPort, "")
}

func requestAuthorityMode(r *http.Request, configured, appMode string, listenPort int, publicOrigin string) string {
	host := requestFQDNMode(r, configured, appMode, publicOrigin)
	if host == "" {
		return ""
	}
	hostname, port := host, ""
	if parsedHost, parsedPort, err := net.SplitHostPort(host); err == nil {
		hostname, port = parsedHost, parsedPort
	}
	if strings.HasSuffix(strings.ToLower(hostname), ".onion") || strings.HasSuffix(strings.ToLower(hostname), ".i2p") {
		return hostname
	}
	if IsTrustedRequest(r) {
		if forwardedPort := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Port"), ",")[0]); validPort(forwardedPort) {
			port = forwardedPort
		}
	}
	if port == "" && listenPort > 0 && listenPort <= 65535 {
		port = strconv.Itoa(listenPort)
	}
	if port == "" {
		port = "80"
		if RequestProto(r) == "https" {
			port = "443"
		}
	} else if parsedPort, err := strconv.Atoi(port); err == nil {
		port = strconv.Itoa(parsedPort)
	}
	if port == "80" && RequestProto(r) == "http" || port == "443" && RequestProto(r) == "https" {
		return hostname
	}
	if strings.Contains(hostname, ":") {
		return net.JoinHostPort(strings.Trim(hostname, "[]"), port)
	}
	return hostname + ":" + port
}

func validPort(value string) bool {
	port, err := strconv.Atoi(value)
	return err == nil && port > 0 && port <= 65535
}

func requestHostName(host string) string {
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		return strings.Trim(parsedHost, "[]")
	}
	return strings.Trim(host, "[]")
}

func validRequestHost(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "/\\?#@ \t\r\n") {
		return ""
	}
	host, port := value, ""
	if parsedHost, parsedPort, err := net.SplitHostPort(value); err == nil {
		host, port = parsedHost, parsedPort
	} else if strings.HasPrefix(value, "[") {
		return ""
	}
	if address, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		host = address.String()
		if address.Is6() {
			host = "[" + host + "]"
		}
	} else {
		if len(host) > 253 {
			return ""
		}
		for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return ""
			}
			for _, character := range label {
				if (character < 'a' || character > 'z') &&
					(character < 'A' || character > 'Z') &&
					(character < '0' || character > '9') && character != '-' {
					return ""
				}
			}
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
	}
	if port != "" {
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return ""
		}
		if strings.HasPrefix(host, "[") {
			return net.JoinHostPort(strings.Trim(host, "[]"), port)
		}
		return net.JoinHostPort(host, port)
	}
	return host
}
