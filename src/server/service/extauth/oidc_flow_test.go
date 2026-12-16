package extauth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func TestNewOIDCTransactionAndAuthorizationURL(t *testing.T) {
	tx, err := NewOIDCTransaction()
	if err != nil {
		t.Fatal(err)
	}
	if tx.State == "" || tx.Nonce == "" || !validPKCEVerifier(tx.CodeVerifier) {
		t.Fatalf("generated incomplete OIDC transaction: %+v", tx)
	}

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(oidcDiscovery{
			Issuer:                server.URL,
			AuthorizationEndpoint: server.URL + "/authorize",
			TokenEndpoint:         server.URL + "/token",
			JWKSURI:               server.URL + "/keys",
		})
	}))
	defer server.Close()
	client := NewOIDCClient()
	client.HTTPClient = server.Client()
	got, err := client.AuthorizationURL(context.Background(), server.URL, "client", "http://localhost/callback", []string{"profile", "openid"}, tx)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("state") != tx.State || q.Get("nonce") != tx.Nonce || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorization URL missing mandatory parameters: %s", got)
	}
	wantChallenge := sha256.Sum256([]byte(tx.CodeVerifier))
	if q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(wantChallenge[:]) {
		t.Fatalf("authorization URL has incorrect PKCE challenge")
	}
	if q.Get("scope") != "openid profile" {
		t.Fatalf("authorization scope = %q, want openid profile", q.Get("scope"))
	}
	logoutURL, err := client.EndSessionURL(context.Background(), server.URL, "client", "id-token", "http://localhost/server/auth/login", "state")
	if err != nil || logoutURL != "" {
		t.Fatalf("EndSessionURL without discovery endpoint = %q, err=%v; want local-only logout", logoutURL, err)
	}
}

func TestOIDCEndSessionURLUsesDiscoveredEndpointAndFixedReturn(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(oidcDiscovery{
			Issuer: server.URL, AuthorizationEndpoint: server.URL + "/authorize",
			TokenEndpoint: server.URL + "/token", JWKSURI: server.URL + "/keys",
			EndSessionEndpoint: server.URL + "/logout",
		})
	}))
	defer server.Close()
	client := NewOIDCClient()
	client.HTTPClient = server.Client()
	got, err := client.EndSessionURL(context.Background(), server.URL, "client", "signed.id.token", server.URL+"/server/auth/login", "logout-state")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Path != "/logout" || q.Get("client_id") != "client" || q.Get("id_token_hint") != "signed.id.token" || q.Get("post_logout_redirect_uri") != server.URL+"/server/auth/login" || q.Get("state") != "logout-state" {
		t.Fatalf("end-session URL = %q", got)
	}
}

func TestValidateOIDCClaims(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	valid := map[string]any{
		"iss":   "https://id.invalid",
		"sub":   "user-123",
		"aud":   []any{"client"},
		"exp":   float64(now.Add(time.Minute).Unix()),
		"iat":   float64(now.Unix()),
		"nonce": "nonce-value",
	}
	if err := validateOIDCClaims(valid, "https://id.invalid", "https://id.invalid", "client", "nonce-value", now, time.Minute); err != nil {
		t.Fatalf("valid claims rejected: %v", err)
	}

	bad := make(map[string]any, len(valid))
	for key, value := range valid {
		bad[key] = value
	}
	bad["nonce"] = "wrong"
	if err := validateOIDCClaims(bad, "https://id.invalid", "https://id.invalid", "client", "nonce-value", now, time.Minute); err == nil {
		t.Fatal("claims with a mismatched nonce were accepted")
	}
}

func TestVerifyOIDCRS256Signature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("header.payload")
	digest := sha256.Sum256(message)
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyOIDCSignature("RS256", &key.PublicKey, message, signature); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := verifyOIDCSignature("HS256", &key.PublicKey, message, signature); err == nil {
		t.Fatal("unsupported HMAC algorithm was accepted")
	}
}

func TestVerifyOIDCBackchannelLogoutToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize",
				"token_endpoint": server.URL + "/token", "jwks_uri": server.URL + "/keys",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/keys":
			_ = json.NewEncoder(w).Encode(oidcJWKSet{Keys: []oidcJWK{{
				Kty: "RSA", Use: "sig", Alg: "RS256", Kid: "key-1",
				N: base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	now := time.Unix(1_800_000_000, 0).UTC()
	client := NewOIDCClient()
	client.HTTPClient = server.Client()
	client.Now = func() time.Time { return now }
	client.ClockSkew = 2 * time.Minute
	claims := map[string]any{
		"iss": server.URL, "aud": []string{"caslink"}, "iat": now.Add(-time.Minute).Unix(),
		"exp": now.Add(time.Minute).Unix(), "jti": "logout-1", "sid": "idp-session-1",
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}
	raw := signedOIDCTestToken(t, key, "RS256", claims)
	got, err := client.VerifyBackchannelLogout(context.Background(), server.URL, "caslink", raw)
	if err != nil || got.JTI != "logout-1" || got.SID != "idp-session-1" {
		t.Fatalf("verified logout claims = %+v, err=%v", got, err)
	}

	claims["nonce"] = "unexpected"
	if _, err := client.VerifyBackchannelLogout(context.Background(), server.URL, "caslink", signedOIDCTestToken(t, key, "RS256", claims)); err == nil {
		t.Fatal("logout token with a nonce was accepted")
	}
	delete(claims, "nonce")
	claims["iat"] = now.Add(-3 * time.Minute).Unix()
	if _, err := client.VerifyBackchannelLogout(context.Background(), server.URL, "caslink", signedOIDCTestToken(t, key, "RS256", claims)); err == nil {
		t.Fatal("logout token outside clock skew was accepted")
	}
	claims["iat"] = now.Unix()
	if _, err := client.VerifyBackchannelLogout(context.Background(), server.URL, "caslink", signedOIDCTestToken(t, key, "none", claims)); err == nil {
		t.Fatal("logout token with an algorithm outside discovery was accepted")
	}
}

func signedOIDCTestToken(t *testing.T, key *rsa.PrivateKey, algorithm string, claims map[string]any) string {
	t.Helper()
	encode := func(value any) string {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(data)
	}
	header := encode(map[string]string{"alg": algorithm, "kid": "key-1"})
	payload := encode(claims)
	message := header + "." + payload
	digest := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return message + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func TestNumericDate(t *testing.T) {
	got, ok := numericDate(float64(1_700_000_000) + 0.5)
	if !ok || got.Unix() != 1_700_000_000 || got.Nanosecond() != 500_000_000 {
		t.Fatalf("numericDate() = %v, %v", got, ok)
	}
	if _, ok := numericDate(strconv.Itoa(1_700_000_000)); ok {
		t.Fatal("string NumericDate was accepted")
	}
}
