package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestDatabaseClusterMemberOrderAndRoundTrip(t *testing.T) {
	var cfg DatabaseConfig
	input := `cluster:
  3:
    postgres:
      host: first.example
      user: app
      tls:
        mode: verify-full
        ca: /etc/caslink/ssl/ca.pem
  2:
    mysql:
      host: second.example
      user: app
  1:
    postgres:
      host: numbered.example
      user: app
`
	if err := yaml.Unmarshal([]byte(input), &cfg); err != nil {
		t.Fatalf("decode database cluster: %v", err)
	}
	if len(cfg.Cluster) != 3 {
		t.Fatalf("cluster member count = %d, want 3", len(cfg.Cluster))
	}
	if cfg.Cluster[0].Number != 1 || cfg.Cluster[1].Number != 2 || cfg.Cluster[2].Type != "postgres" || cfg.Cluster[2].Host != "first.example" {
		t.Fatalf("cluster member order = %+v", cfg.Cluster)
	}
	if cfg.Cluster[2].TLS.Mode != "verify-full" || cfg.Cluster[2].Username != "app" {
		t.Fatalf("member connection settings = %+v", cfg.Cluster[2])
	}
	encoded, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("encode database cluster: %v", err)
	}
	var roundTrip DatabaseConfig
	if err := yaml.Unmarshal(encoded, &roundTrip); err != nil {
		t.Fatalf("decode encoded database cluster: %v", err)
	}
	if len(roundTrip.Cluster) != len(cfg.Cluster) || roundTrip.Cluster[0].Number != 1 || roundTrip.Cluster[1].Number != 2 {
		t.Fatalf("round-trip cluster member order = %+v", roundTrip.Cluster)
	}
}

func TestDatabaseClusterRejectsAmbiguousUnnumberedMembers(t *testing.T) {
	for _, input := range []string{
		"cluster:\n  postgres: {host: one}\n  postgresql: {host: two}\n",
		"cluster:\n  postgres: {host: one}\n  1:\n    postgres: {host: two}\n",
		"cluster:\n  0:\n    postgres: {host: one}\n",
	} {
		var cfg DatabaseConfig
		if err := yaml.Unmarshal([]byte(input), &cfg); err == nil || !strings.Contains(err.Error(), "db.cluster") {
			t.Fatalf("decode ambiguous cluster %q error = %v", input, err)
		}
	}
}
