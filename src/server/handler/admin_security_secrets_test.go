package handler

import (
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestValidRootSecretRotationName(t *testing.T) {
	for _, name := range []string{"installation_secret", "encryption_key"} {
		if !validRootSecretRotationName(name) {
			t.Errorf("validRootSecretRotationName(%q) = false", name)
		}
	}
	for _, name := range []string{"", "server.token", "cookie_signing_key", "ENCRYPTION_KEY", "../encryption_key"} {
		if validRootSecretRotationName(name) {
			t.Errorf("validRootSecretRotationName(%q) = true", name)
		}
	}
}

func TestAdminPageMetadataIncludesEncryptionKeyPage(t *testing.T) {
	pages := AdminPageMetadata(&config.ServerConfig{}, "admin")
	for _, page := range pages {
		if page.Path == "/server/admin/security/encryption" {
			if page.Title != "admin.security_encryption.title" || page.Section != "security" {
				t.Fatalf("encryption page metadata = %#v", page)
			}
			return
		}
	}
	t.Fatal("encryption key admin page metadata missing")
}
