package extauth

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/webappsgo/caslink/src/config"
)

// LDAPIdentity contains a directory-authenticated user and the configured
// identity/group attributes. Application roles and sessions belong to the
// caller.
type LDAPIdentity struct {
	DN         string
	ExternalID string
	Username   string
	Email      string
	Name       string
	Groups     []string
}

var errLDAPServiceBind = errors.New("LDAP service-account bind failed")
var errLDAPInvalidCredentials = errors.New("LDAP user credentials were rejected")
var errLDAPUserBindUnavailable = errors.New("LDAP user bind is unavailable")

// LDAPProviderConfigurationError reports an invalid provider mapping or
// directory response that prevents identity-safe authentication.
type LDAPProviderConfigurationError struct {
	Attribute string
	Reason    string
}

func (e *LDAPProviderConfigurationError) Error() string {
	return fmt.Sprintf("LDAP provider configuration error: %s attribute %q", e.Reason, e.Attribute)
}

// LDAPAuthenticator performs service-account search followed by an
// end-user bind over a fresh TLS-protected connection.
type LDAPAuthenticator struct {
	Provider         config.LDAPProvider
	AllowInsecureTLS bool
	Dialer           *net.Dialer
	Failures         *LDAPFailureLimiter
	BindBackoff      *LDAPBindBackoff
}

var defaultLDAPFailureLimiter = NewLDAPFailureLimiter(5, 15*time.Minute)
var defaultLDAPBindBackoff = NewLDAPBindBackoff(3, 30*time.Second)

const ldapFailureEntryLimit = 100_000

// LDAPFailureLimiter throttles repeated end-user bind failures by provider and
// normalized identity without retaining the submitted username in its keys.
type LDAPFailureLimiter struct {
	mu        sync.Mutex
	threshold int
	window    time.Duration
	blocked   time.Duration
	entries   map[string]ldapFailureState
}

type ldapFailureState struct {
	count       int
	windowStart time.Time
	blockedTill time.Time
}

// NewLDAPFailureLimiter creates a bounded per-identity failure limiter.
func NewLDAPFailureLimiter(threshold int, window time.Duration) *LDAPFailureLimiter {
	if threshold < 1 {
		threshold = 5
	}
	if window <= 0 {
		window = 15 * time.Minute
	}
	return &LDAPFailureLimiter{threshold: threshold, window: window, blocked: window, entries: make(map[string]ldapFailureState)}
}

func (l *LDAPFailureLimiter) key(provider, username string) string {
	hash := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(provider)) + ":" + strings.ToLower(strings.TrimSpace(username))))
	return hex.EncodeToString(hash[:])
}

func (l *LDAPFailureLimiter) Allow(provider, username string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := l.key(provider, username)
	state := l.entries[key]
	if state.blockedTill.After(now) {
		return false
	}
	if !state.windowStart.IsZero() && !state.windowStart.Add(l.window).After(now) {
		delete(l.entries, key)
	}
	return true
}

func (l *LDAPFailureLimiter) Failure(provider, username string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.prune(now)
	key := l.key(provider, username)
	state := l.entries[key]
	if state.windowStart.IsZero() || !state.windowStart.Add(l.window).After(now) {
		state = ldapFailureState{windowStart: now}
	}
	state.count++
	if state.count >= l.threshold {
		state.blockedTill = now.Add(l.blocked)
	}
	if _, exists := l.entries[key]; exists || len(l.entries) < ldapFailureEntryLimit {
		l.entries[key] = state
	}
}

func (l *LDAPFailureLimiter) prune(now time.Time) {
	for key, state := range l.entries {
		if !state.blockedTill.After(now) && !state.windowStart.Add(l.window).After(now) {
			delete(l.entries, key)
		}
	}
}

func (l *LDAPFailureLimiter) Success(provider, username string) {
	l.mu.Lock()
	delete(l.entries, l.key(provider, username))
	l.mu.Unlock()
}

// LDAPBindBackoff temporarily blocks repeated service-account bind failures.
type LDAPBindBackoff struct {
	mu        sync.Mutex
	threshold int
	duration  time.Duration
	entries   map[string]ldapFailureState
}

// NewLDAPBindBackoff creates a bounded service-account bind backoff.
func NewLDAPBindBackoff(threshold int, duration time.Duration) *LDAPBindBackoff {
	if threshold < 1 {
		threshold = 3
	}
	if duration <= 0 {
		duration = 30 * time.Second
	}
	return &LDAPBindBackoff{threshold: threshold, duration: duration, entries: make(map[string]ldapFailureState)}
}

func (b *LDAPBindBackoff) Allow(provider, server string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := strings.ToLower(strings.TrimSpace(provider)) + ":" + strings.ToLower(strings.TrimSpace(server))
	state := b.entries[key]
	return !state.blockedTill.After(now)
}

func (b *LDAPBindBackoff) Failure(provider, server string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for oldKey, oldState := range b.entries {
		if !oldState.blockedTill.After(now) && !oldState.windowStart.Add(b.duration).After(now) {
			delete(b.entries, oldKey)
		}
	}
	key := strings.ToLower(strings.TrimSpace(provider)) + ":" + strings.ToLower(strings.TrimSpace(server))
	state := b.entries[key]
	state.windowStart = now
	state.count++
	if state.count >= b.threshold {
		state.blockedTill = now.Add(b.duration)
		state.count = 0
	}
	if _, exists := b.entries[key]; exists || len(b.entries) < ldapFailureEntryLimit {
		b.entries[key] = state
	}
}

func (b *LDAPBindBackoff) Success(provider, server string) {
	b.mu.Lock()
	delete(b.entries, strings.ToLower(strings.TrimSpace(provider))+":"+strings.ToLower(strings.TrimSpace(server)))
	b.mu.Unlock()
}

// Authenticate performs a bounded user search, rejects ambiguous matches,
// binds as the matched user, and returns mapped identity/group attributes.
func (a LDAPAuthenticator) Authenticate(ctx context.Context, username, password string) (LDAPIdentity, error) {
	if strings.TrimSpace(username) == "" || password == "" {
		return LDAPIdentity{}, errors.New("LDAP username and password are required")
	}
	provider := a.Provider
	provider.Normalize()
	limiter := a.Failures
	if limiter == nil {
		limiter = defaultLDAPFailureLimiter
	}
	backoff := a.BindBackoff
	if backoff == nil {
		backoff = defaultLDAPBindBackoff
	}
	if !limiter.Allow(provider.Name, username, time.Now()) {
		return LDAPIdentity{}, errors.New("LDAP authentication failed")
	}
	if provider.BindDN == "" || provider.BindPassword == "" || provider.BaseDN == "" {
		return LDAPIdentity{}, errors.New("LDAP service bind credentials and base DN are required")
	}
	filter, err := ldapUserFilter(provider.UserFilter, username)
	if err != nil {
		return LDAPIdentity{}, err
	}
	attrs := ldapIdentityAttributes(provider.Attributes)
	var lastErr error
	for _, server := range ldapServers(provider) {
		if !backoff.Allow(provider.Name, server, time.Now()) {
			lastErr = errors.New("LDAP service bind is temporarily unavailable")
			continue
		}
		identity, err := a.authenticateServer(ctx, provider, server, filter, attrs, password)
		if err == nil {
			limiter.Success(provider.Name, username)
			return identity, nil
		}
		var providerConfigErr *LDAPProviderConfigurationError
		if errors.As(err, &providerConfigErr) {
			return LDAPIdentity{}, err
		}
		if errors.Is(err, errLDAPServiceBind) {
			backoff.Failure(provider.Name, server, time.Now())
		}
		if errors.Is(err, errLDAPInvalidCredentials) {
			limiter.Failure(provider.Name, username, time.Now())
		}
		lastErr = err
		if ctx.Err() != nil {
			return LDAPIdentity{}, ctx.Err()
		}
	}
	if ctx.Err() != nil {
		return LDAPIdentity{}, ctx.Err()
	}
	if lastErr == nil {
		return LDAPIdentity{}, errors.New("LDAP authentication failed")
	}
	return LDAPIdentity{}, errors.New("LDAP authentication failed")
}

// TestConnection binds with the service account and looks up one sample
// identity without performing an end-user bind or creating a session.
func (a LDAPAuthenticator) TestConnection(ctx context.Context) ([]string, error) {
	provider := a.Provider
	provider.Normalize()
	if provider.BindDN == "" || provider.BindPassword == "" || provider.BaseDN == "" {
		return nil, errors.New("LDAP service bind credentials and base DN are required")
	}
	filter, err := ldapSampleFilter(provider.UserFilter)
	if err != nil {
		return nil, err
	}
	attrs := ldapIdentityAttributes(provider.Attributes)
	var lastErr error
	for _, server := range ldapServers(provider) {
		backoff := a.BindBackoff
		if backoff == nil {
			backoff = defaultLDAPBindBackoff
		}
		if !backoff.Allow(provider.Name, server, time.Now()) {
			lastErr = errors.New("LDAP service bind is temporarily unavailable")
			continue
		}
		conn, err := a.connect(ctx, provider, server)
		if err != nil {
			lastErr = err
			continue
		}
		stop := closeLDAPOnContext(ctx, conn)
		err = conn.Bind(provider.BindDN, provider.BindPassword)
		var groups []string
		serviceBound := err == nil
		if serviceBound {
			result, searchErr := conn.Search(ldap.NewSearchRequest(
				provider.BaseDN,
				ldap.ScopeWholeSubtree,
				ldap.NeverDerefAliases,
				1,
				ldapSearchTimeLimit(requestTimeout(provider)),
				false,
				filter,
				attrs,
				nil,
			))
			if searchErr != nil {
				err = searchErr
			} else if len(result.Entries) == 1 {
				groups = entryAttributeValues(result.Entries[0], provider.Attributes.Groups)
				if _, uniqueErr := ldapUniqueIDValue(result.Entries[0], provider.Attributes.UniqueID); uniqueErr != nil {
					err = uniqueErr
				}
			} else {
				err = errors.New("LDAP sample search did not return exactly one entry")
			}
		}
		stop()
		_ = conn.Close()
		if err == nil {
			backoff.Success(provider.Name, server)
			return groups, nil
		}
		if !serviceBound {
			backoff.Failure(provider.Name, server, time.Now())
		} else {
			backoff.Success(provider.Name, server)
		}
		lastErr = err
		var providerConfigErr *LDAPProviderConfigurationError
		if errors.As(err, &providerConfigErr) {
			return nil, err
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if lastErr == nil {
		return nil, errors.New("LDAP test bind/search failed")
	}
	return nil, errors.New("LDAP test bind/search failed")
}

func (a LDAPAuthenticator) authenticateServer(ctx context.Context, provider config.LDAPProvider, server, filter string, attrs []string, password string) (LDAPIdentity, error) {
	conn, err := a.connect(ctx, provider, server)
	if err != nil {
		return LDAPIdentity{}, err
	}
	stop := closeLDAPOnContext(ctx, conn)
	defer func() {
		stop()
		_ = conn.Close()
	}()
	if err := conn.Bind(provider.BindDN, provider.BindPassword); err != nil {
		return LDAPIdentity{}, fmt.Errorf("%w: %v", errLDAPServiceBind, err)
	}
	backoff := a.BindBackoff
	if backoff == nil {
		backoff = defaultLDAPBindBackoff
	}
	backoff.Success(provider.Name, server)
	search := ldap.NewSearchRequest(provider.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, ldapSearchTimeLimit(requestTimeout(provider)), false, filter, attrs, nil)
	pageSize := provider.PageSize
	if pageSize < 1 {
		pageSize = 500
	}
	result, err := conn.SearchWithPaging(search, uint32(pageSize))
	if err != nil {
		return LDAPIdentity{}, fmt.Errorf("LDAP user search failed: %w", err)
	}
	if len(result.Entries) != 1 {
		return LDAPIdentity{}, errors.New("LDAP user search did not return exactly one entry")
	}
	entry := result.Entries[0]
	externalID, err := ldapUniqueIDValue(entry, provider.Attributes.UniqueID)
	if err != nil {
		return LDAPIdentity{}, err
	}
	userConn, err := a.connect(ctx, provider, server)
	if err != nil {
		return LDAPIdentity{}, err
	}
	stopUser := closeLDAPOnContext(ctx, userConn)
	defer func() {
		stopUser()
		_ = userConn.Close()
	}()
	if err := userConn.Bind(entry.DN, password); err != nil {
		var ldapErr *ldap.Error
		if errors.As(err, &ldapErr) && ldapErr.ResultCode == ldap.LDAPResultInvalidCredentials {
			return LDAPIdentity{}, errLDAPInvalidCredentials
		}
		return LDAPIdentity{}, fmt.Errorf("%w: %v", errLDAPUserBindUnavailable, err)
	}
	return LDAPIdentity{
		DN:         entry.DN,
		ExternalID: externalID,
		Username:   firstEntryAttribute(entry, provider.Attributes.Username),
		Email:      firstEntryAttribute(entry, provider.Attributes.Email),
		Name:       firstEntryAttribute(entry, provider.Attributes.Name),
		Groups:     entryAttributeValues(entry, provider.Attributes.Groups),
	}, nil
}

func (a LDAPAuthenticator) connect(ctx context.Context, provider config.LDAPProvider, server string) (*ldap.Conn, error) {
	mode := strings.ToLower(strings.TrimSpace(provider.TLSMode))
	if mode == "" {
		mode = "starttls"
	}
	if mode != "starttls" && mode != "ldaps" && mode != "none" {
		return nil, errors.New("LDAP tls_mode must be starttls, ldaps, or none")
	}
	address, host, err := ldapAddress(server, mode)
	if err != nil {
		return nil, err
	}
	if mode == "none" && !isLocalLDAPHost(ctx, host) {
		return nil, errors.New("plaintext LDAP is allowed only for localhost or loopback addresses")
	}
	if !provider.EffectiveTLSVerify() && !a.AllowInsecureTLS {
		return nil, errors.New("LDAP TLS certificate verification cannot be disabled")
	}
	connectLimit := connectTimeout(provider)
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, ctx.Err()
		}
		if remaining < connectLimit {
			connectLimit = remaining
		}
	}
	dialer := a.Dialer
	if dialer == nil {
		dialer = &net.Dialer{Timeout: connectLimit}
	} else {
		copy := *dialer
		copy.Timeout = connectLimit
		dialer = &copy
	}
	options := []ldap.DialOpt{ldap.DialWithDialer(dialer)}
	if mode == "ldaps" {
		options = append(options, ldap.DialWithTLSConfig(ldapTLSConfig(host, provider.EffectiveTLSVerify())))
	}
	conn, err := ldap.DialURL(address, options...)
	if err != nil {
		return nil, fmt.Errorf("connect to LDAP server: %w", err)
	}
	conn.SetTimeout(requestTimeout(provider))
	if mode == "starttls" {
		if err := conn.StartTLS(ldapTLSConfig(host, provider.EffectiveTLSVerify())); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("upgrade LDAP connection with StartTLS: %w", err)
		}
	}
	if ctx.Err() != nil {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	return conn, nil
}

func ldapAddress(server, mode string) (address, host string, err error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return "", "", errors.New("LDAP server is required")
	}
	u, parseErr := url.Parse(server)
	if parseErr == nil && u.Host != "" {
		if u.Scheme != "ldap" && u.Scheme != "ldaps" {
			return "", "", errors.New("LDAP server URL must use ldap:// or ldaps://")
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
			return "", "", errors.New("LDAP server URL cannot contain credentials, path, query, or fragment")
		}
		server = u.Host
	}
	hostname, port, splitErr := net.SplitHostPort(server)
	if splitErr != nil {
		hostname = strings.Trim(server, "[]")
		if mode == "ldaps" {
			port = "636"
		} else {
			port = "389"
		}
	}
	if hostname == "" {
		return "", "", errors.New("LDAP server host is empty")
	}
	scheme := "ldap"
	if mode == "ldaps" {
		scheme = "ldaps"
		if port == "389" {
			port = "636"
		}
	}
	return scheme + "://" + net.JoinHostPort(hostname, port), hostname, nil
}

func ldapTLSConfig(host string, verify bool) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, InsecureSkipVerify: !verify}
}

func ldapServers(provider config.LDAPProvider) []string {
	servers := make([]string, 0, len(provider.FailoverServers)+1)
	if provider.Server != "" {
		servers = append(servers, provider.Server)
	}
	servers = append(servers, provider.FailoverServers...)
	return servers
}

func ldapUserFilter(pattern, username string) (string, error) {
	if !strings.Contains(pattern, "{username}") {
		return "", errors.New("LDAP user_filter must contain {username}")
	}
	return strings.ReplaceAll(pattern, "{username}", ldap.EscapeFilter(username)), nil
}

func ldapSampleFilter(pattern string) (string, error) {
	if !strings.Contains(pattern, "{username}") {
		return "", errors.New("LDAP user_filter must contain {username}")
	}
	return strings.ReplaceAll(pattern, "{username}", "*"), nil
}

func ldapIdentityAttributes(mapping config.LDAPAttributes) []string {
	attrs := []string{mapping.Username, mapping.Email, mapping.Name, mapping.Groups, mapping.UniqueID}
	out := make([]string, 0, len(attrs))
	seen := make(map[string]struct{}, len(attrs))
	for _, attr := range attrs {
		attr = strings.TrimSpace(attr)
		if attr == "" {
			continue
		}
		key := strings.ToLower(attr)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, attr)
	}
	return out
}

func ldapUniqueIDValue(entry *ldap.Entry, attribute string) (string, error) {
	attribute = strings.TrimSpace(attribute)
	if attribute == "" {
		return "", &LDAPProviderConfigurationError{Attribute: attribute, Reason: "unique ID mapping is missing for"}
	}
	if entry == nil {
		return "", &LDAPProviderConfigurationError{Attribute: attribute, Reason: "directory response is missing"}
	}
	if strings.EqualFold(attribute, "objectGUID") {
		rawValues := entry.GetEqualFoldRawAttributeValues(attribute)
		if len(rawValues) > 0 {
			if len(rawValues[0]) != 16 {
				return "", &LDAPProviderConfigurationError{Attribute: attribute, Reason: "directory returned an invalid binary value for"}
			}
			value := rawValues[0]
			return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
				binary.LittleEndian.Uint32(value[0:4]), binary.LittleEndian.Uint16(value[4:6]), binary.LittleEndian.Uint16(value[6:8]),
				value[8], value[9], value[10], value[11], value[12], value[13], value[14], value[15]), nil
		}
	}
	values := entry.GetEqualFoldAttributeValues(attribute)
	if len(values) == 0 || strings.TrimSpace(values[0]) == "" {
		return "", &LDAPProviderConfigurationError{Attribute: attribute, Reason: "directory did not return the configured unique ID"}
	}
	return strings.TrimSpace(values[0]), nil
}

func firstEntryAttribute(entry *ldap.Entry, name string) string {
	values := entryAttributeValues(entry, name)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func entryAttributeValues(entry *ldap.Entry, name string) []string {
	if entry == nil || strings.TrimSpace(name) == "" {
		return nil
	}
	return append([]string(nil), entry.GetAttributeValues(name)...)
}

func connectTimeout(provider config.LDAPProvider) time.Duration {
	d, err := time.ParseDuration(provider.ConnectTimeout)
	if err != nil || d <= 0 {
		return 5 * time.Second
	}
	return d
}

func requestTimeout(provider config.LDAPProvider) time.Duration {
	d, err := time.ParseDuration(provider.RequestTimeout)
	if err != nil || d <= 0 {
		return 10 * time.Second
	}
	return d
}

func ldapSearchTimeLimit(timeout time.Duration) int {
	seconds := int(timeout / time.Second)
	if timeout%time.Second != 0 {
		seconds++
	}
	if seconds < 1 {
		return 1
	}
	return seconds
}

func closeLDAPOnContext(ctx context.Context, conn *ldap.Conn) func() {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stop:
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}

func isLocalLDAPHost(ctx context.Context, host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return false
	}
	for _, address := range addresses {
		if !address.IP.IsLoopback() {
			return false
		}
	}
	return true
}
