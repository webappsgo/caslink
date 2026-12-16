package extauth

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"

	dsig "github.com/russellhaering/goxmldsig"
	"github.com/supatype/saml"
	"github.com/webappsgo/caslink/src/config"
)

const samlMetadataLimit = 2 << 20
const samlResponseLimit = 1 << 20
const samlReplayEntryLimit = 100_000

// GenerateSAMLSPKeyPair creates a self-signed SP signing certificate and its
// PKCS#8 private key for one provider lifecycle.
func GenerateSAMLSPKeyPair(providerName, entityID string, lifetimeDays int) (string, string, error) {
	if lifetimeDays <= 0 {
		lifetimeDays = 3650
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", fmt.Errorf("generate RSA key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", fmt.Errorf("generate certificate serial: %w", err)
	}
	now := time.Now().UTC()
	certificate := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: providerName},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(lifetimeDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if parsed, parseErr := url.Parse(entityID); parseErr == nil && parsed.Hostname() != "" {
		certificate.DNSNames = []string{parsed.Hostname()}
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		return "", "", fmt.Errorf("create self-signed certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", fmt.Errorf("marshal private key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return string(certPEM), string(keyPEM), nil
}

// SAMLReplayCache atomically records a response/assertion ID until its
// validity window ends. Cluster deployments must provide a shared, durable
// implementation; a per-process cache is not sufficient across nodes.
type SAMLReplayCache interface {
	Consume(assertionID string, expiresAt time.Time) error
}

// SAMLAuthnRequest is the browser redirect and request ID to bind to a
// short-lived, browser-specific server-side transaction.
type SAMLAuthnRequest struct {
	RequestID   string
	RedirectURL string
}

// SAMLIdentity contains the verified NameID and raw assertion attributes.
// Mapping to local identity, roles, and sessions belongs to the caller.
type SAMLIdentity struct {
	Issuer       string
	ExternalID   string
	NameID       string
	SessionIndex string
	Attributes   map[string][]string
}

// MemorySAMLReplayCache provides atomic replay protection for a single
// process. Use a shared database-backed implementation when the server can
// run in cluster mode.
type MemorySAMLReplayCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
	Now     func() time.Time
}

type samlProviderInstance struct {
	revision string
	provider *saml.ServiceProvider
}

// SAMLProviderService owns the active SP instance for each configured
// provider and replaces it when any of its effective inputs change.
type SAMLProviderService struct {
	mu        sync.Mutex
	providers map[string]samlProviderInstance
}

func NewSAMLProviderService() *SAMLProviderService {
	return &SAMLProviderService{providers: make(map[string]samlProviderInstance)}
}

func (s *SAMLProviderService) GetOrBuild(provider config.SAMLProvider, idp *saml.EntityDescriptor, signingKey crypto.Signer, certificate *x509.Certificate, replayCache SAMLReplayCache) (*saml.ServiceProvider, error) {
	if s == nil {
		return nil, errors.New("SAML provider service is unavailable")
	}
	revision, err := samlProviderRevision(provider, idp, signingKey, certificate)
	if err != nil {
		return nil, err
	}
	name := strings.ToLower(strings.TrimSpace(provider.Name))
	if name == "" {
		return nil, errors.New("SAML provider name is required")
	}
	return s.getOrBuild(name, revision, func() (*saml.ServiceProvider, error) {
		return BuildSAMLServiceProvider(provider, idp, signingKey, certificate, replayCache)
	})
}

func (s *SAMLProviderService) getOrBuild(name, revision string, build func() (*saml.ServiceProvider, error)) (*saml.ServiceProvider, error) {
	if s == nil || build == nil || name == "" || revision == "" {
		return nil, errors.New("SAML provider identity and builder are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.providers[name]; ok && existing.revision == revision {
		return existing.provider, nil
	}
	delete(s.providers, name)
	instance, err := build()
	if err != nil {
		return nil, err
	}
	if s.providers == nil {
		s.providers = make(map[string]samlProviderInstance)
	}
	s.providers[name] = samlProviderInstance{revision: revision, provider: instance}
	return instance, nil
}

func (s *SAMLProviderService) Remove(name string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.providers, strings.ToLower(strings.TrimSpace(name)))
	s.mu.Unlock()
}

func (s *SAMLProviderService) Retain(names []string) {
	if s == nil {
		return
	}
	keep := make(map[string]struct{}, len(names))
	for _, name := range names {
		keep[strings.ToLower(strings.TrimSpace(name))] = struct{}{}
	}
	s.mu.Lock()
	for name := range s.providers {
		if _, ok := keep[name]; !ok {
			delete(s.providers, name)
		}
	}
	s.mu.Unlock()
}

func (s *SAMLProviderService) Clear() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.providers = make(map[string]samlProviderInstance)
	s.mu.Unlock()
}

func samlProviderRevision(provider config.SAMLProvider, idp *saml.EntityDescriptor, signingKey crypto.Signer, certificate *x509.Certificate) (string, error) {
	providerBytes, err := json.Marshal(provider)
	if err != nil {
		return "", fmt.Errorf("encode SAML provider revision: %w", err)
	}
	metadataBytes, err := xml.Marshal(idp)
	if err != nil {
		return "", fmt.Errorf("encode SAML metadata revision: %w", err)
	}
	if signingKey == nil || signingKey.Public() == nil || certificate == nil {
		return "", errors.New("SAML SP signing key and certificate are required")
	}
	publicKey, err := x509.MarshalPKIXPublicKey(signingKey.Public())
	if err != nil {
		return "", fmt.Errorf("encode SAML SP public key revision: %w", err)
	}
	hash := sha256.New()
	for _, part := range [][]byte{providerBytes, metadataBytes, certificate.Raw, publicKey} {
		_, _ = hash.Write([]byte{0})
		_, _ = hash.Write(part)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// Consume rejects any assertion ID that remains inside its validity window.
func (c *MemorySAMLReplayCache) Consume(id string, expires time.Time) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("SAML assertion ID is empty")
	}
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	if !expires.After(now) {
		return errors.New("SAML assertion replay entry has already expired")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]time.Time)
	}
	for key, expiry := range c.entries {
		if !expiry.After(now) {
			delete(c.entries, key)
		}
	}
	if expiry, exists := c.entries[id]; exists && expiry.After(now) {
		return saml.ErrAssertionReplayed
	}
	if len(c.entries) >= samlReplayEntryLimit {
		return errors.New("SAML replay cache is full")
	}
	c.entries[id] = expires
	return nil
}

// ParseSAMLIDPMetadata parses bounded IdP metadata and requires an entity ID,
// at least one SSO endpoint, and signing material. Metadata must be fetched
// over HTTPS by the caller or supplied as trusted operator configuration.
func ParseSAMLIDPMetadata(data []byte) (*saml.EntityDescriptor, error) {
	if len(data) == 0 || len(data) > samlMetadataLimit {
		return nil, errors.New("SAML IdP metadata is empty or exceeds the size limit")
	}
	var metadata saml.EntityDescriptor
	if err := xml.Unmarshal(data, &metadata); err != nil {
		return nil, fmt.Errorf("parse SAML IdP metadata: %w", err)
	}
	if metadata.EntityID == "" || len(metadata.IDPSSODescriptors) == 0 {
		return nil, errors.New("SAML IdP metadata requires an entity ID and IDPSSODescriptor")
	}
	if !hasSAMLSSOEndpoint(&metadata) {
		return nil, errors.New("SAML IdP metadata contains no supported SSO endpoint")
	}
	if !hasSAMLSigningCertificate(&metadata) {
		return nil, errors.New("SAML IdP metadata contains no signing certificate")
	}
	if !metadata.ValidUntil.IsZero() && !time.Now().Before(metadata.ValidUntil) {
		return nil, errors.New("SAML IdP metadata has expired")
	}
	return &metadata, nil
}

func hasSAMLSSOEndpoint(metadata *saml.EntityDescriptor) bool {
	for _, descriptor := range metadata.IDPSSODescriptors {
		for _, endpoint := range descriptor.SingleSignOnServices {
			u, err := url.Parse(endpoint.Location)
			if err == nil && (endpoint.Binding == saml.HTTPRedirectBinding || endpoint.Binding == saml.HTTPPostBinding) && safeSAMLURL(u) {
				return true
			}
		}
	}
	return false
}

func hasSAMLSigningCertificate(metadata *saml.EntityDescriptor) bool {
	for _, descriptor := range metadata.IDPSSODescriptors {
		for _, keyDescriptor := range descriptor.KeyDescriptors {
			if keyDescriptor.Use != "" && keyDescriptor.Use != "signing" {
				continue
			}
			for _, certificate := range keyDescriptor.KeyInfo.X509Data.X509Certificates {
				if data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(certificate.Data)); err == nil && len(data) > 0 {
					if cert, err := x509.ParseCertificate(data); err == nil {
						now := time.Now()
						if now.Before(cert.NotAfter) && !now.Before(cert.NotBefore) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// BuildSAMLServiceProvider creates an SP that signs AuthnRequests when
// requested, accepts only signed responses/assertions, and validates
// audience, ACS destination, recipient, time conditions, request correlation,
// and assertion replay. The caller supplies a replay cache and the SP keypair.
func BuildSAMLServiceProvider(provider config.SAMLProvider, idp *saml.EntityDescriptor, signingKey crypto.Signer, certificate *x509.Certificate, replayCache SAMLReplayCache) (*saml.ServiceProvider, error) {
	if provider.SPEntityID == "" || provider.ACSURL == "" {
		return nil, errors.New("SAML SP entity ID and ACS URL are required")
	}
	entityURL, err := url.Parse(provider.SPEntityID)
	if err != nil || !safeSAMLURL(entityURL) {
		return nil, errors.New("SAML SP entity ID must be an absolute HTTPS URL (HTTP only on loopback)")
	}
	acsURL, err := url.Parse(provider.ACSURL)
	if err != nil || !safeSAMLURL(acsURL) {
		return nil, errors.New("SAML ACS URL must be an absolute HTTPS URL (HTTP only on loopback)")
	}
	sloURL := *acsURL
	sloURL.Path = strings.TrimSuffix(sloURL.Path, "/acs") + "/slo/callback"
	if idp == nil || idp.EntityID == "" || len(idp.IDPSSODescriptors) == 0 || !hasSAMLSigningCertificate(idp) {
		return nil, errors.New("validated SAML IdP metadata is required")
	}
	if replayCache == nil {
		return nil, errors.New("SAML replay cache is required")
	}
	if signingKey == nil || certificate == nil {
		return nil, errors.New("SAML SP signing key and certificate are required")
	}
	if !keyMatchesCertificate(signingKey, certificate) {
		return nil, errors.New("SAML SP signing key does not match its certificate")
	}
	nameIDFormat, err := parseSAMLNameIDFormat(provider.NameIDFormat)
	if err != nil {
		return nil, err
	}
	sp := &saml.ServiceProvider{
		EntityID:              provider.SPEntityID,
		MetadataURL:           *entityURL,
		AcsURL:                *acsURL,
		SloURL:                sloURL,
		Key:                   signingKey,
		Certificate:           certificate,
		IDPMetadata:           idp,
		AuthnNameIDFormat:     nameIDFormat,
		AllowIDPInitiated:     provider.AllowIDPInitiated,
		ReplayCache:           replayCache,
		MetadataValidDuration: 48 * time.Hour,
	}
	switch signingKey.(type) {
	case *rsa.PrivateKey:
		if provider.SignRequests == nil || *provider.SignRequests {
			sp.SignatureMethod = dsig.RSASHA256SignatureMethod
		}
	default:
		return nil, errors.New("SAML SP signing currently requires an RSA private key")
	}
	return sp, nil
}

// StartSAMLAuthentication constructs a signed or unsigned Redirect-binding
// AuthnRequest and returns its request ID and identity-provider redirect URL.
func StartSAMLAuthentication(sp *saml.ServiceProvider, relayState string) (SAMLAuthnRequest, error) {
	if sp == nil || sp.IDPMetadata == nil {
		return SAMLAuthnRequest{}, errors.New("SAML service provider is not initialized")
	}
	if relayState == "" || len(relayState) > 80 {
		return SAMLAuthnRequest{}, errors.New("SAML RelayState must be between 1 and 80 bytes")
	}
	redirectURL, err := sp.MakeRedirectAuthenticationRequest(relayState)
	if err != nil {
		return SAMLAuthnRequest{}, fmt.Errorf("create SAML authentication request: %w", err)
	}
	requestID := redirectURL.Query().Get("SAMLRequest")
	decoded, err := decodeSAMLRedirectRequest(requestID)
	if err != nil {
		return SAMLAuthnRequest{}, err
	}
	var request saml.AuthnRequest
	if err := xml.Unmarshal(decoded, &request); err != nil || request.ID == "" {
		return SAMLAuthnRequest{}, errors.New("SAML authentication request has no request ID")
	}
	return SAMLAuthnRequest{RequestID: request.ID, RedirectURL: redirectURL.String()}, nil
}

// ParseSAMLAssertion validates a base64-encoded SAMLResponse against the
// provider's SP metadata and consumes its assertion ID in the configured
// replay cache before returning mapped raw attributes.
func ParseSAMLAssertion(sp *saml.ServiceProvider, encodedResponse string, possibleRequestIDs []string, currentURL url.URL) (SAMLIdentity, error) {
	return ParseSAMLAssertionWithMapping(sp, encodedResponse, possibleRequestIDs, currentURL, "external_id", parseSAMLClockSkew())
}

// ParseSAMLAssertionWithMapping validates an assertion using the configured
// stable external-ID attribute and provider clock-skew window.
func ParseSAMLAssertionWithMapping(sp *saml.ServiceProvider, encodedResponse string, possibleRequestIDs []string, currentURL url.URL, externalIDAttribute string, clockSkew time.Duration) (SAMLIdentity, error) {
	if sp == nil || sp.IDPMetadata == nil || sp.ReplayCache == nil {
		return SAMLIdentity{}, errors.New("SAML service provider and replay cache are required")
	}
	if len(encodedResponse) == 0 || len(encodedResponse) > base64.StdEncoding.EncodedLen(samlResponseLimit) {
		return SAMLIdentity{}, errors.New("SAML response is empty or exceeds the size limit")
	}
	if !sp.AllowIDPInitiated && len(possibleRequestIDs) == 0 {
		return SAMLIdentity{}, errors.New("unsolicited SAML responses are disabled")
	}
	decoded, err := base64.StdEncoding.DecodeString(encodedResponse)
	if err != nil || len(decoded) > samlResponseLimit {
		return SAMLIdentity{}, errors.New("SAML response encoding is invalid or exceeds the size limit")
	}
	assertion, err := sp.ParseXMLResponse(decoded, possibleRequestIDs, currentURL)
	if err != nil {
		return SAMLIdentity{}, fmt.Errorf("validate SAML response: %w", err)
	}
	if assertion == nil || assertion.Subject == nil || assertion.Subject.NameID == nil || assertion.ID == "" || assertion.Signature == nil {
		return SAMLIdentity{}, errors.New("SAML assertion has no stable subject NameID or ID")
	}
	if err := validateSAMLAssertionWindow(assertion, sp.AcsURL, time.Now(), clockSkew); err != nil {
		return SAMLIdentity{}, err
	}
	attributes := make(map[string][]string)
	for _, statement := range assertion.AttributeStatements {
		for _, attribute := range statement.Attributes {
			values := make([]string, 0, len(attribute.Values))
			for _, value := range attribute.Values {
				if value.Value != "" {
					values = append(values, value.Value)
				}
			}
			if attribute.Name != "" && len(values) > 0 {
				attributes[attribute.Name] = append(attributes[attribute.Name], values...)
			}
		}
	}
	nameID := assertion.Subject.NameID.Value
	externalID := nameID
	if assertion.Subject.NameID.Format == string(saml.TransientNameIDFormat) {
		externalIDAttribute = strings.TrimSpace(externalIDAttribute)
		if externalIDAttribute == "" {
			return SAMLIdentity{}, errors.New("transient SAML NameID requires a configured stable external ID attribute")
		}
		externalID = firstSAMLAttribute(attributes, externalIDAttribute)
		if externalID == "" {
			return SAMLIdentity{}, errors.New("transient SAML NameID requires a stable external_id attribute")
		}
	}
	sessionIndex := ""
	if len(assertion.AuthnStatements) > 0 {
		sessionIndex = assertion.AuthnStatements[0].SessionIndex
	}
	return SAMLIdentity{Issuer: assertion.Issuer.Value, ExternalID: externalID, NameID: nameID, SessionIndex: sessionIndex, Attributes: attributes}, nil
}

func firstSAMLAttribute(attributes map[string][]string, name string) string {
	values := attributes[name]
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func keyMatchesCertificate(key crypto.Signer, certificate *x509.Certificate) bool {
	if key == nil || certificate == nil {
		return false
	}
	keyDER, errKey := x509.MarshalPKIXPublicKey(key.Public())
	certDER, errCert := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	return errKey == nil && errCert == nil && string(keyDER) == string(certDER)
}

func parseSAMLNameIDFormat(value string) (saml.NameIDFormat, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return saml.PersistentNameIDFormat, nil
	}
	format := saml.NameIDFormat(value)
	switch format {
	case saml.PersistentNameIDFormat, saml.EmailAddressNameIDFormat, saml.TransientNameIDFormat, saml.UnspecifiedNameIDFormat:
		return format, nil
	default:
		return "", errors.New("unsupported SAML NameID format")
	}
}

func parseSAMLClockSkew() time.Duration {
	// The response parser validates signatures, audience, and request IDs;
	// this tighter check applies the PART 34 two-minute condition window.
	return 2 * time.Minute
}

func validateSAMLAssertionWindow(assertion *saml.Assertion, acsURL url.URL, now time.Time, skew time.Duration) error {
	if assertion.Conditions == nil {
		return errors.New("SAML assertion has no conditions")
	}
	conditions := assertion.Conditions
	if !conditions.NotBefore.IsZero() && now.Add(skew).Before(conditions.NotBefore) {
		return errors.New("SAML assertion is not yet valid")
	}
	if !conditions.NotOnOrAfter.IsZero() && !now.Before(conditions.NotOnOrAfter.Add(skew)) {
		return errors.New("SAML assertion has expired")
	}
	if assertion.Subject == nil || len(assertion.Subject.SubjectConfirmations) == 0 {
		return errors.New("SAML assertion has no subject confirmation")
	}
	validConfirmation := false
	for _, confirmation := range assertion.Subject.SubjectConfirmations {
		data := confirmation.SubjectConfirmationData
		if data == nil || data.Recipient != acsURL.String() {
			continue
		}
		if !data.NotBefore.IsZero() && now.Add(skew).Before(data.NotBefore) {
			continue
		}
		if !data.NotOnOrAfter.IsZero() && !now.Before(data.NotOnOrAfter.Add(skew)) {
			continue
		}
		validConfirmation = true
		break
	}
	if !validConfirmation {
		return errors.New("SAML subject confirmation recipient or validity window does not match the ACS")
	}
	return nil
}

func safeSAMLURL(u *url.URL) bool {
	if u == nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	return u.Scheme == "http" && (strings.EqualFold(u.Hostname(), "localhost") || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
}

func decodeSAMLRedirectRequest(encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, errors.New("SAML redirect URL has no authentication request")
	}
	compressed, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		compressed, err = base64.StdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return nil, errors.New("SAML redirect request encoding is invalid")
	}
	return inflateSAML(compressed, samlResponseLimit)
}

// DecodeSAMLRedirectMessage inflates a bounded HTTP-Redirect SAML protocol message.
func DecodeSAMLRedirectMessage(encoded string) ([]byte, error) {
	return decodeSAMLRedirectRequest(encoded)
}

func inflateSAML(compressed []byte, max int64) ([]byte, error) {
	reader := flate.NewReader(bytes.NewReader(compressed))
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(io.LimitReader(reader, max+1))
	if err != nil {
		return nil, fmt.Errorf("inflate SAML request: %w", err)
	}
	if int64(len(data)) > max {
		return nil, errors.New("inflated SAML request exceeds the size limit")
	}
	return data, nil
}

func randomSAMLRelayState() (string, error) {
	data := make([]byte, 24)
	if _, err := rand.Read(data); err != nil {
		return "", fmt.Errorf("generate SAML RelayState: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

// NewSAMLRelayState creates an unpredictable browser-bound transaction value.
func NewSAMLRelayState() (string, error) { return randomSAMLRelayState() }

// Ensure the in-memory replay cache satisfies the protocol library interface.
var _ saml.AssertionReplayCache = (*MemorySAMLReplayCache)(nil)
