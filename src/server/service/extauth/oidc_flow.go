package extauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/caslink/src/common/httpretry"
)

const oidcResponseLimit = 1 << 20

// OIDCTransaction is short-lived state that the caller must bind to the
// initiating browser session and consume exactly once on the callback.
type OIDCTransaction struct {
	State        string
	Nonce        string
	CodeVerifier string
}

// OIDCIdentity contains verified claims from an OIDC ID token. Claim mapping
// and account/session creation remain the responsibility of the caller.
type OIDCIdentity struct {
	Issuer   string
	Subject  string
	Audience []string
	Claims   map[string]any
	IDToken  string
}

type oidcDiscovery struct {
	Issuer                   string   `json:"issuer"`
	AuthorizationEndpoint    string   `json:"authorization_endpoint"`
	TokenEndpoint            string   `json:"token_endpoint"`
	JWKSURI                  string   `json:"jwks_uri"`
	EndSessionEndpoint       string   `json:"end_session_endpoint"`
	IDTokenSigningAlgorithms []string `json:"id_token_signing_alg_values_supported"`
}

// OIDCBackchannelLogoutClaims contains only the verified claims needed to
// revoke local browser sessions and prevent token replay.
type OIDCBackchannelLogoutClaims struct {
	JTI string
	SID string
	Sub string
}

type oidcJWKSet struct {
	Keys []oidcJWK `json:"keys"`
}

type oidcJWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type oidcJWTHeader struct {
	Alg  string   `json:"alg"`
	Kid  string   `json:"kid"`
	Typ  string   `json:"typ"`
	Crit []string `json:"crit"`
	B64  *bool    `json:"b64"`
}

// OIDCClient implements the authorization-code flow with mandatory PKCE S256,
// state, nonce, discovery/JWKS caching, and ID-token signature/claim checks.
type OIDCClient struct {
	HTTPClient *http.Client
	CacheTTL   time.Duration
	ClockSkew  time.Duration
	Now        func() time.Time

	mu          sync.Mutex
	discoveries map[string]cachedDiscovery
	jwks        map[string]cachedJWKS
}

type cachedDiscovery struct {
	value   oidcDiscovery
	expires time.Time
}

type cachedJWKS struct {
	value   oidcJWKSet
	expires time.Time
}

// NewOIDCClient returns a client with the PART 34 defaults.
func NewOIDCClient() *OIDCClient {
	return &OIDCClient{
		HTTPClient: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		CacheTTL:    time.Hour,
		ClockSkew:   2 * time.Minute,
		Now:         time.Now,
		discoveries: make(map[string]cachedDiscovery),
		jwks:        make(map[string]cachedJWKS),
	}
}

// NewOIDCTransaction generates unpredictable CSRF state, replay nonce, and
// PKCE verifier. The verifier is returned only so the caller can persist it in
// the same protected, short-lived browser-bound state as State and Nonce.
func NewOIDCTransaction() (OIDCTransaction, error) {
	state, err := randomURLToken(32)
	if err != nil {
		return OIDCTransaction{}, err
	}
	nonce, err := randomURLToken(32)
	if err != nil {
		return OIDCTransaction{}, err
	}
	verifier, err := randomURLToken(32)
	if err != nil {
		return OIDCTransaction{}, err
	}
	return OIDCTransaction{State: state, Nonce: nonce, CodeVerifier: verifier}, nil
}

func randomURLToken(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate OIDC transaction value: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// AuthorizationURL creates an authorization-code request and never permits
// callers to turn off state, nonce, or S256 PKCE.
func (c *OIDCClient) AuthorizationURL(ctx context.Context, issuer, clientID, redirectURI string, scopes []string, tx OIDCTransaction) (string, error) {
	if tx.State == "" || tx.Nonce == "" || !validPKCEVerifier(tx.CodeVerifier) {
		return "", errors.New("OIDC transaction is incomplete")
	}
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(redirectURI) == "" {
		return "", errors.New("OIDC client ID and redirect URI are required")
	}
	d, err := c.discovery(ctx, issuer)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(d.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("invalid OIDC authorization endpoint: %w", err)
	}
	if err := validateOIDCEndpoint(issuer, u); err != nil {
		return "", err
	}
	challenge := sha256.Sum256([]byte(tx.CodeVerifier))
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", strings.Join(uniqueScopes(scopes), " "))
	q.Set("state", tx.State)
	q.Set("nonce", tx.Nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// EndSessionURL builds an RP-Initiated Logout request from the provider's
// validated discovery document and a fixed application return URI.
func (c *OIDCClient) EndSessionURL(ctx context.Context, issuer, clientID, idTokenHint, postLogoutRedirectURI, state string) (string, error) {
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(postLogoutRedirectURI) == "" || strings.TrimSpace(state) == "" {
		return "", errors.New("OIDC logout request is incomplete")
	}
	returnURL, err := url.Parse(postLogoutRedirectURI)
	if err != nil || validateOIDCEndpoint(issuer, returnURL) != nil || returnURL.RawQuery != "" {
		return "", errors.New("OIDC post-logout return URI is unsafe")
	}
	d, err := c.discovery(ctx, issuer)
	if err != nil {
		return "", err
	}
	if d.EndSessionEndpoint == "" {
		return "", nil
	}
	u, err := url.Parse(d.EndSessionEndpoint)
	if err != nil || validateOIDCEndpoint(issuer, u) != nil {
		return "", errors.New("OIDC end-session endpoint is unsafe")
	}
	q := u.Query()
	q.Set("client_id", clientID)
	if strings.TrimSpace(idTokenHint) != "" {
		q.Set("id_token_hint", idTokenHint)
	}
	q.Set("post_logout_redirect_uri", postLogoutRedirectURI)
	q.Set("state", state)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// Exchange validates callback state, exchanges the code with the stored PKCE
// verifier, and returns only after verifying the signed ID token.
func (c *OIDCClient) Exchange(ctx context.Context, issuer, clientID, clientSecret, redirectURI, code, returnedState string, tx OIDCTransaction) (OIDCIdentity, error) {
	if subtle.ConstantTimeCompare([]byte(tx.State), []byte(returnedState)) != 1 || tx.State == "" {
		return OIDCIdentity{}, errors.New("OIDC state validation failed")
	}
	if tx.Nonce == "" || !validPKCEVerifier(tx.CodeVerifier) || strings.TrimSpace(code) == "" {
		return OIDCIdentity{}, errors.New("OIDC transaction or authorization code is invalid")
	}
	d, err := c.discovery(ctx, issuer)
	if err != nil {
		return OIDCIdentity{}, err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {tx.CodeVerifier},
	}
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return OIDCIdentity{}, fmt.Errorf("create OIDC token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := httpretry.DoRequest(c.httpClient(), req, 3, time.Second)
	if err != nil {
		return OIDCIdentity{}, fmt.Errorf("exchange OIDC authorization code: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return OIDCIdentity{}, fmt.Errorf("OIDC token endpoint returned status %d", resp.StatusCode)
	}
	var tokenReply struct {
		IDToken string `json:"id_token"`
	}
	if err := decodeBoundedJSON(resp.Body, &tokenReply); err != nil {
		return OIDCIdentity{}, fmt.Errorf("decode OIDC token response: %w", err)
	}
	if tokenReply.IDToken == "" {
		return OIDCIdentity{}, errors.New("OIDC token response has no ID token")
	}
	return c.verifyIDToken(ctx, d, issuer, clientID, tx.Nonce, tokenReply.IDToken)
}

// VerifyBackchannelLogout validates a signed OIDC back-channel logout token.
func (c *OIDCClient) VerifyBackchannelLogout(ctx context.Context, issuer, clientID, raw string) (OIDCBackchannelLogoutClaims, error) {
	if raw == "" || len(raw) > 4<<10 {
		return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token size is invalid")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token is not a compact signed JWT")
	}
	discovery, err := c.discovery(ctx, issuer)
	if err != nil {
		return OIDCBackchannelLogoutClaims{}, err
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token header is malformed")
	}
	var header oidcJWTHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Kid == "" || header.Alg == "" || len(header.Crit) != 0 || (header.B64 != nil && !*header.B64) || !containsString(discovery.IDTokenSigningAlgorithms, header.Alg) {
		return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token algorithm is not allowed by discovery")
	}
	claimBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token claims are malformed")
	}
	var claims map[string]any
	if err := json.Unmarshal(claimBytes, &claims); err != nil {
		return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token claims are malformed")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token signature is malformed")
	}
	key, err := c.signingKey(ctx, discovery.JWKSURI, header.Kid, header.Alg, false)
	if err != nil {
		return OIDCBackchannelLogoutClaims{}, err
	}
	if err := verifyOIDCSignature(header.Alg, key, []byte(parts[0]+"."+parts[1]), signature); err != nil {
		return OIDCBackchannelLogoutClaims{}, err
	}
	if claims["iss"] != issuer {
		return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token issuer does not match")
	}
	audiences, ok := claimAudiences(claims["aud"])
	if !ok || !containsString(audiences, clientID) {
		return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token audience does not include this client")
	}
	now := c.now()
	iat, ok := numericDate(claims["iat"])
	if !ok || iat.After(now) || now.Sub(iat) > c.clockSkew() {
		return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token issued-at time is invalid")
	}
	if expValue, exists := claims["exp"]; exists {
		exp, valid := numericDate(expValue)
		if !valid || now.After(exp) {
			return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token is expired")
		}
	}
	events, ok := claims["events"].(map[string]any)
	if !ok {
		return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token has no logout event")
	}
	if _, ok := events["http://schemas.openid.net/event/backchannel-logout"]; !ok {
		return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token has no logout event")
	}
	if _, exists := claims["nonce"]; exists {
		return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token must not contain a nonce")
	}
	jti, _ := claims["jti"].(string)
	sid, _ := claims["sid"].(string)
	sub, _ := claims["sub"].(string)
	if strings.TrimSpace(jti) == "" || (strings.TrimSpace(sid) == "" && strings.TrimSpace(sub) == "") {
		return OIDCBackchannelLogoutClaims{}, errors.New("OIDC logout token is missing required session claims")
	}
	return OIDCBackchannelLogoutClaims{JTI: jti, SID: sid, Sub: sub}, nil
}

func (c *OIDCClient) verifyIDToken(ctx context.Context, d oidcDiscovery, issuer, clientID, nonce, raw string) (OIDCIdentity, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return OIDCIdentity{}, errors.New("OIDC ID token is not a compact signed JWT")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return OIDCIdentity{}, errors.New("OIDC ID token header is malformed")
	}
	var header oidcJWTHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Kid == "" || header.Alg == "" || len(header.Crit) != 0 || (header.B64 != nil && !*header.B64) {
		return OIDCIdentity{}, errors.New("OIDC ID token header is invalid")
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return OIDCIdentity{}, errors.New("OIDC ID token claims are malformed")
	}
	var claims map[string]any
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return OIDCIdentity{}, errors.New("OIDC ID token claims are malformed")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return OIDCIdentity{}, errors.New("OIDC ID token signature is malformed")
	}
	key, err := c.signingKey(ctx, d.JWKSURI, header.Kid, header.Alg, false)
	if err != nil {
		return OIDCIdentity{}, err
	}
	if err := verifyOIDCSignature(header.Alg, key, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return OIDCIdentity{}, err
	}
	if err := validateOIDCClaims(claims, d.Issuer, issuer, clientID, nonce, c.now(), c.clockSkew()); err != nil {
		return OIDCIdentity{}, err
	}
	audiences, _ := claimAudiences(claims["aud"])
	return OIDCIdentity{Issuer: d.Issuer, Subject: claims["sub"].(string), Audience: audiences, Claims: claims, IDToken: raw}, nil
}

func validateOIDCClaims(claims map[string]any, discoveryIssuer, configuredIssuer, clientID, nonce string, now time.Time, skew time.Duration) error {
	issuer, _ := claims["iss"].(string)
	if issuer == "" || issuer != discoveryIssuer || issuer != configuredIssuer {
		return errors.New("OIDC ID token issuer does not match configured issuer")
	}
	subject, _ := claims["sub"].(string)
	if subject == "" {
		return errors.New("OIDC ID token has no subject")
	}
	audiences, ok := claimAudiences(claims["aud"])
	if !ok || len(audiences) == 0 || !containsString(audiences, clientID) {
		return errors.New("OIDC ID token audience does not include this client")
	}
	if len(audiences) > 1 {
		azp, _ := claims["azp"].(string)
		if azp != clientID {
			return errors.New("OIDC ID token authorized party does not match this client")
		}
	}
	if azp, exists := claims["azp"].(string); exists && azp != clientID {
		return errors.New("OIDC ID token authorized party does not match this client")
	}
	if exp, ok := numericDate(claims["exp"]); !ok || now.After(exp.Add(skew)) {
		return errors.New("OIDC ID token is expired or has no valid expiry")
	}
	if nbfValue, ok := claims["nbf"]; ok {
		if nbf, valid := numericDate(nbfValue); !valid || now.Add(skew).Before(nbf) {
			return errors.New("OIDC ID token is not yet valid")
		}
	}
	if iat, ok := numericDate(claims["iat"]); !ok || now.Add(skew).Before(iat) {
		return errors.New("OIDC ID token has an invalid issued-at time")
	}
	gotNonce, _ := claims["nonce"].(string)
	if subtle.ConstantTimeCompare([]byte(nonce), []byte(gotNonce)) != 1 {
		return errors.New("OIDC ID token nonce validation failed")
	}
	return nil
}

func (c *OIDCClient) discovery(ctx context.Context, issuer string) (oidcDiscovery, error) {
	issuer = strings.TrimSpace(issuer)
	issuerURL, err := url.Parse(issuer)
	if err != nil || issuerURL.Host == "" || issuerURL.RawQuery != "" || issuerURL.Fragment != "" {
		return oidcDiscovery{}, errors.New("OIDC issuer must be an absolute URL without query or fragment")
	}
	if err := validateOIDCEndpoint(issuer, issuerURL); err != nil {
		return oidcDiscovery{}, err
	}
	now := c.now()
	c.mu.Lock()
	if cached, ok := c.discoveries[issuer]; ok && now.Before(cached.expires) {
		c.mu.Unlock()
		return cached.value, nil
	}
	c.mu.Unlock()
	wellKnown := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	var d oidcDiscovery
	if err := c.getJSON(ctx, wellKnown, &d); err != nil {
		return oidcDiscovery{}, fmt.Errorf("load OIDC discovery document: %w", err)
	}
	if d.Issuer != issuer || d.AuthorizationEndpoint == "" || d.TokenEndpoint == "" || d.JWKSURI == "" {
		return oidcDiscovery{}, errors.New("OIDC discovery document is incomplete or has a mismatched issuer")
	}
	for _, endpoint := range []string{d.AuthorizationEndpoint, d.TokenEndpoint, d.JWKSURI} {
		u, err := url.Parse(endpoint)
		if err != nil || validateOIDCEndpoint(issuer, u) != nil {
			return oidcDiscovery{}, errors.New("OIDC discovery document contains an unsafe endpoint")
		}
	}
	if d.EndSessionEndpoint != "" {
		u, err := url.Parse(d.EndSessionEndpoint)
		if err != nil || validateOIDCEndpoint(issuer, u) != nil {
			return oidcDiscovery{}, errors.New("OIDC discovery document contains an unsafe end-session endpoint")
		}
	}
	c.mu.Lock()
	if c.discoveries == nil {
		c.discoveries = make(map[string]cachedDiscovery)
	}
	c.discoveries[issuer] = cachedDiscovery{value: d, expires: now.Add(c.cacheTTL())}
	c.mu.Unlock()
	return d, nil
}

func (c *OIDCClient) signingKey(ctx context.Context, jwksURI, kid, algorithm string, force bool) (any, error) {
	now := c.now()
	c.mu.Lock()
	cached, ok := c.jwks[jwksURI]
	if !force && ok && now.Before(cached.expires) {
		if key := findJWK(cached.value, kid, algorithm); key != nil {
			c.mu.Unlock()
			return key, nil
		}
	}
	c.mu.Unlock()
	var set oidcJWKSet
	if err := c.getJSON(ctx, jwksURI, &set); err != nil {
		return nil, fmt.Errorf("load OIDC signing keys: %w", err)
	}
	if len(set.Keys) == 0 {
		return nil, errors.New("OIDC JWKS has no signing keys")
	}
	c.mu.Lock()
	if c.jwks == nil {
		c.jwks = make(map[string]cachedJWKS)
	}
	c.jwks[jwksURI] = cachedJWKS{value: set, expires: now.Add(c.cacheTTL())}
	c.mu.Unlock()
	if key := findJWK(set, kid, algorithm); key != nil {
		return key, nil
	}
	if !force {
		return c.signingKey(ctx, jwksURI, kid, algorithm, true)
	}
	return nil, errors.New("OIDC ID token signing key was not found")
}

func findJWK(set oidcJWKSet, kid, algorithm string) any {
	for _, jwk := range set.Keys {
		if jwk.Kid != kid || (jwk.Use != "" && jwk.Use != "sig") || (jwk.Alg != "" && jwk.Alg != algorithm) {
			continue
		}
		switch jwk.Kty {
		case "RSA":
			n, errN := base64.RawURLEncoding.DecodeString(jwk.N)
			e, errE := base64.RawURLEncoding.DecodeString(jwk.E)
			if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 || len(n) == 0 {
				continue
			}
			exponent := 0
			for _, b := range e {
				exponent = exponent<<8 | int(b)
			}
			if exponent < 3 || exponent%2 == 0 {
				continue
			}
			return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exponent}
		case "EC":
			if jwk.Crv != "P-256" {
				continue
			}
			x, errX := base64.RawURLEncoding.DecodeString(jwk.X)
			y, errY := base64.RawURLEncoding.DecodeString(jwk.Y)
			if errX != nil || errY != nil || len(x) != 32 || len(y) != 32 {
				continue
			}
			point := make([]byte, 1, 65)
			point[0] = 4
			point = append(point, x...)
			point = append(point, y...)
			spki := append([]byte{0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00}, point...)
			key, err := x509.ParsePKIXPublicKey(spki)
			if err == nil {
				if publicKey, ok := key.(*ecdsa.PublicKey); ok {
					return publicKey
				}
			}
		case "OKP":
			if jwk.Crv != "Ed25519" {
				continue
			}
			key, err := base64.RawURLEncoding.DecodeString(jwk.X)
			if err == nil && len(key) == ed25519.PublicKeySize {
				return ed25519.PublicKey(key)
			}
		}
	}
	return nil
}

func verifyOIDCSignature(alg string, key any, message, signature []byte) error {
	hash := sha256.Sum256(message)
	switch alg {
	case "RS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok || rsa.VerifyPKCS1v15(pub, crypto.SHA256, hash[:], signature) != nil {
			return errors.New("OIDC ID token signature is invalid")
		}
	case "PS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok || rsa.VerifyPSS(pub, crypto.SHA256, hash[:], signature, &rsa.PSSOptions{SaltLength: sha256.Size, Hash: crypto.SHA256}) != nil {
			return errors.New("OIDC ID token signature is invalid")
		}
	case "ES256":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || len(signature) != 64 || !ecdsa.Verify(pub, hash[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
			return errors.New("OIDC ID token signature is invalid")
		}
	case "EdDSA":
		pub, ok := key.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(pub, message, signature) {
			return errors.New("OIDC ID token signature is invalid")
		}
	default:
		return fmt.Errorf("unsupported OIDC ID token signing algorithm %q", alg)
	}
	return nil
}

func (c *OIDCClient) getJSON(ctx context.Context, target string, out any) error {
	u, err := url.Parse(target)
	if err != nil || validateOIDCEndpoint("", u) != nil {
		return errors.New("OIDC URL must use HTTPS (HTTP is allowed only for loopback)")
	}
	var body []byte
	err = httpretry.DoWithResponse(ctx, c.httpClient(), 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		return req, nil
	}, func(resp *http.Response) error {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return httpretry.StatusError(resp)
		}
		var readErr error
		body, readErr = io.ReadAll(io.LimitReader(resp.Body, oidcResponseLimit+1))
		if readErr == nil && len(body) > oidcResponseLimit {
			return errors.New("OIDC response exceeds size limit")
		}
		return readErr
	})
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

func decodeBoundedJSON(reader io.Reader, out any) error {
	data, err := io.ReadAll(io.LimitReader(reader, oidcResponseLimit+1))
	if err != nil {
		return err
	}
	if len(data) > oidcResponseLimit {
		return errors.New("OIDC response exceeds size limit")
	}
	return json.Unmarshal(data, out)
}

func validateOIDCEndpoint(issuer string, u *url.URL) error {
	if u == nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("OIDC endpoint must be an absolute URL without userinfo or fragment")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme != "http" {
		return errors.New("OIDC endpoints must use HTTPS")
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return nil
	}
	return errors.New("OIDC endpoints must use HTTPS outside loopback")
}

func validPKCEVerifier(verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for _, r := range verifier {
		if (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (r < '0' || r > '9') && !strings.ContainsRune("-._~", r) {
			return false
		}
	}
	return true
}

func (c *OIDCClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return NewOIDCClient().HTTPClient
}

func (c *OIDCClient) cacheTTL() time.Duration {
	if c.CacheTTL <= 0 {
		return time.Hour
	}
	return c.CacheTTL
}

func (c *OIDCClient) clockSkew() time.Duration {
	if c.ClockSkew < 0 {
		return 2 * time.Minute
	}
	if c.ClockSkew == 0 {
		return 2 * time.Minute
	}
	return c.ClockSkew
}

func (c *OIDCClient) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func claimAudiences(v any) ([]string, bool) {
	switch aud := v.(type) {
	case string:
		if aud == "" {
			return nil, false
		}
		return []string{aud}, true
	case []any:
		out := make([]string, 0, len(aud))
		for _, value := range aud {
			item, ok := value.(string)
			if !ok || item == "" {
				return nil, false
			}
			out = append(out, item)
		}
		return out, len(out) > 0
	default:
		return nil, false
	}
}

func numericDate(v any) (time.Time, bool) {
	n, ok := v.(float64)
	if !ok || n < 0 {
		return time.Time{}, false
	}
	seconds, fraction := math.Modf(n)
	return time.Unix(int64(seconds), int64(fraction*float64(time.Second))), true
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func uniqueScopes(scopes []string) []string {
	seen := map[string]struct{}{"openid": {}}
	out := []string{"openid"}
	for _, scope := range scopes {
		scope = strings.TrimSpace(scope)
		if scope == "" {
			continue
		}
		if _, ok := seen[scope]; ok {
			continue
		}
		seen[scope] = struct{}{}
		out = append(out, scope)
	}
	return out
}
