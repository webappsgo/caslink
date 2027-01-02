package handler

import (
	"github.com/webappsgo/caslink/src/config"
)

func seedFirstAdminContactEmail(cfg *config.ServerConfig, email string, persist func(string) error) (string, bool, error) {
	if cfg == nil {
		return "", false, nil
	}
	previous := cfg.Server.Contact.Admin.Email
	defaultEmail := config.DefaultConfig().Server.Contact.Admin.Email
	if previous != "" && previous != defaultEmail {
		return previous, false, nil
	}
	if previous == email {
		return previous, false, nil
	}
	if err := persist(email); err != nil {
		return previous, false, err
	}
	applyFirstAdminContactEmail(cfg, email)
	return previous, true, nil
}

func applyFirstAdminContactEmail(cfg *config.ServerConfig, email string) {
	cfg.Server.Contact.Admin.Email = email
}

func restoreFirstAdminContactEmail(cfg *config.ServerConfig, email string, persist func(string) error) error {
	if err := persist(email); err != nil {
		return err
	}
	applyFirstAdminContactEmail(cfg, email)
	return nil
}
