package handler

import (
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestSeedFirstAdminContactEmailReplacesOnlyGeneratedDefault(t *testing.T) {
	cfg := config.DefaultConfig()
	defaultEmail := cfg.Server.Contact.Admin.Email
	var persisted string
	persist := func(value string) error {
		persisted = value
		return nil
	}
	previous, changed, err := seedFirstAdminContactEmail(cfg, "owner@example.test", persist)
	if err != nil || !changed || previous != defaultEmail || persisted != "owner@example.test" || cfg.Server.Contact.Admin.Email != persisted {
		t.Fatalf("seed first admin contact email = (%q, %t, %v), persisted=%q config=%q", previous, changed, err, persisted, cfg.Server.Contact.Admin.Email)
	}
	if err := restoreFirstAdminContactEmail(cfg, previous, persist); err != nil || persisted != previous || cfg.Server.Contact.Admin.Email != previous {
		t.Fatalf("restore contact email = persisted %q, config %q, err %v", persisted, cfg.Server.Contact.Admin.Email, err)
	}
}

func TestSeedFirstAdminContactEmailPreservesOperatorValue(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Contact.Admin.Email = "operator@example.test"
	called := false
	previous, changed, err := seedFirstAdminContactEmail(cfg, "owner@example.test", func(string) error {
		called = true
		return nil
	})
	if err != nil || changed || called || previous != "operator@example.test" || cfg.Server.Contact.Admin.Email != previous {
		t.Fatalf("operator contact email was replaced: previous=%q changed=%t called=%t err=%v", previous, changed, called, err)
	}
}
