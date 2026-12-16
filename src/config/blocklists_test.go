package config

import "testing"

func TestValidateBlocklistsNormalizesAndFiltersSources(t *testing.T) {
	enabled := false
	policy := BlocklistsConfig{
		Action: "reject",
		ExtraSources: []BlocklistExtraSource{
			{ID: "valid_list", Type: "IP", URL: "https://example.com/list", Enabled: &enabled},
			{ID: "invalid", Type: "mixed", URL: "http://example.com/list"},
			{ID: "firehol_level1", Type: "ip", URL: "https://example.com/list"},
		},
	}
	validateBlocklists(&policy)
	if len(policy.ExtraSources) != 1 {
		t.Fatalf("source count = %d, want 1", len(policy.ExtraSources))
	}
	source := policy.ExtraSources[0]
	if source.Type != "ip" || source.Format != "auto" || source.IsEnabled() {
		t.Fatalf("normalized source = %#v", source)
	}
}

func TestValidateBlocklistsBoundsRejectMessage(t *testing.T) {
	policy := BlocklistsConfig{Action: "drop", RejectMessage: string(make([]byte, 513))}
	validateBlocklists(&policy)
	if policy.RejectMessage != "" {
		t.Fatal("oversized reject message was retained")
	}
}

func TestMigrateLegacyBlocklistsSkipsAmbiguousMixedSources(t *testing.T) {
	legacy := BlocklistConfig{Sources: []BlocklistSource{
		{Name: "trusted-feed", Type: "ip", URL: "https://example.com/ip.txt", Enabled: true},
		{Name: "mixed-feed", Type: "mixed", URL: "https://example.com/mixed.txt", Enabled: true},
	}}
	migrated := migrateLegacyBlocklists(legacy)
	if len(migrated) != 1 || migrated[0].ID != "trusted-feed" || migrated[0].Type != "ip" || !migrated[0].IsEnabled() {
		t.Fatalf("migrated sources = %#v", migrated)
	}
}
