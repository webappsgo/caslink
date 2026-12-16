package extauth

import (
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

type memorySAMLRotationStore struct {
	provider config.SAMLProvider
	writes   []string
}

func (s *memorySAMLRotationStore) LoadSAMLProvider(name string) (config.SAMLProvider, error) {
	return s.provider, nil
}

func (s *memorySAMLRotationStore) SaveSAMLProviderSecret(_ string, field, value string) error {
	s.writes = append(s.writes, "secret:"+field)
	switch field {
	case samlCurrentKeyField:
		s.provider.SPPrivateKey = value
	case samlNextKeyField:
		s.provider.SPPrivateKeyNext = value
	}
	return nil
}

func (s *memorySAMLRotationStore) SaveSAMLProviderConfig(_ string, values map[string]string) error {
	for field, value := range values {
		s.writes = append(s.writes, "config:"+field)
		switch field {
		case samlCurrentCert:
			s.provider.SPCertificate = value
		case samlNextCert:
			s.provider.SPCertificateNext = value
		case samlPromoteAt:
			s.provider.SPPromoteAt = value
		}
	}
	return nil
}

func TestAdvanceSAMLProviderRotationStagesBeforePromotion(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	_, key, err := GenerateSAMLSPKeyPair("example", "https://app.example.test/saml", 1)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := samlRotationCertificate("example", "https://app.example.test/saml", key, now.Add(-2*24*time.Hour), 1)
	if err != nil {
		t.Fatal(err)
	}
	store := &memorySAMLRotationStore{provider: config.SAMLProvider{
		Name: "example", Enabled: boolPointer(true), AutoGenerateCert: boolPointer(true),
		CertExpiryDays: 1, SPEntityID: "https://app.example.test/saml", SPCertificate: cert, SPPrivateKey: key,
	}}
	changed, err := AdvanceSAMLProviderRotation(store, "example", now)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("expected certificate to be staged")
	}
	want := []string{"secret:" + samlNextKeyField, "config:" + samlNextCert, "config:" + samlPromoteAt}
	if !equalStrings(store.writes, want) {
		t.Fatalf("stage writes = %v, want %v", store.writes, want)
	}
	if store.provider.SPPrivateKey == store.provider.SPPrivateKeyNext {
		t.Fatal("staging replaced the active signing key")
	}
	if store.provider.SPPromoteAt != now.Add(samlCertOverlap).Format(time.RFC3339) {
		t.Fatalf("promotion time = %q", store.provider.SPPromoteAt)
	}

	stagedKey := store.provider.SPPrivateKeyNext
	store.writes = nil
	changed, err = AdvanceSAMLProviderRotation(store, "example", now.Add(samlCertOverlap+time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("expected staged pair to be promoted")
	}
	want = []string{"secret:" + samlCurrentKeyField, "config:" + samlCurrentCert, "config:" + samlNextCert, "config:" + samlPromoteAt, "secret:" + samlNextKeyField}
	if !equalStrings(store.writes, want) {
		t.Fatalf("promotion writes = %v, want %v", store.writes, want)
	}
	if store.provider.SPPrivateKey != stagedKey {
		t.Fatal("promotion did not set the active private key")
	}
	if store.provider.SPPrivateKeyNext != "" || store.provider.SPCertificateNext != "" || store.provider.SPPromoteAt != "" {
		t.Fatal("promotion did not clear staged fields")
	}
}

func TestAdvanceSAMLProviderRotationRecoversKeyWithoutCertificate(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	_, stagedKey, err := GenerateSAMLSPKeyPair("example", "https://app.example.test/saml", 3650)
	if err != nil {
		t.Fatal(err)
	}
	store := &memorySAMLRotationStore{provider: config.SAMLProvider{
		Name: "example", Enabled: boolPointer(true), AutoGenerateCert: boolPointer(true),
		CertExpiryDays: 3650, SPEntityID: "https://app.example.test/saml", SPPrivateKey: "current-key",
		SPPrivateKeyNext: stagedKey,
	}}
	changed, err := AdvanceSAMLProviderRotation(store, "example", now)
	if err != nil {
		t.Fatal(err)
	}
	if !changed || store.provider.SPCertificateNext == "" {
		t.Fatal("staged key was not used to recover its certificate")
	}
	if store.provider.SPPrivateKeyNext != stagedKey {
		t.Fatal("recovery changed the staged private key")
	}
	if got, want := store.writes, []string{"config:" + samlNextCert, "config:" + samlPromoteAt}; !equalStrings(got, want) {
		t.Fatalf("recovery writes = %v, want %v", got, want)
	}
}

func TestAdvanceSAMLProviderRotationRecoversCertificateWithoutPromotionTime(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cert, key, err := GenerateSAMLSPKeyPair("example", "https://app.example.test/saml", 3650)
	if err != nil {
		t.Fatal(err)
	}
	store := &memorySAMLRotationStore{provider: config.SAMLProvider{
		Name: "example", Enabled: boolPointer(true), AutoGenerateCert: boolPointer(true),
		CertExpiryDays: 3650, SPCertificate: cert, SPPrivateKey: "current-key",
		SPPrivateKeyNext: key, SPCertificateNext: cert,
	}}
	changed, err := AdvanceSAMLProviderRotation(store, "example", now)
	if err != nil {
		t.Fatal(err)
	}
	if !changed || store.provider.SPPromoteAt != now.Add(samlCertOverlap).Format(time.RFC3339) {
		t.Fatal("staged certificate without promotion time was not recovered")
	}
	if got, want := store.writes, []string{"config:" + samlPromoteAt}; !equalStrings(got, want) {
		t.Fatalf("recovery writes = %v, want %v", got, want)
	}
}

func TestAdvanceSAMLProviderRotationSkipsManualProvider(t *testing.T) {
	store := &memorySAMLRotationStore{provider: config.SAMLProvider{
		Name: "example", Enabled: boolPointer(true), AutoGenerateCert: boolPointer(false),
	}}
	changed, err := AdvanceSAMLProviderRotation(store, "example", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if changed || len(store.writes) != 0 {
		t.Fatalf("manual provider changed: changed=%t writes=%v", changed, store.writes)
	}
}

func boolPointer(value bool) *bool { return &value }

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}
