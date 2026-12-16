package service

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func testStringFromBytes(values ...byte) string {
	return string(values)
}

func TestValidateNodePublicURLRejectsUnsafeDestinations(t *testing.T) {
	for _, value := range []string{
		"http://node.example.com",
		"https://127.0.0.1",
		"https://node.local",
		"https://node.example.com/path",
		"https://user:" + testStringFromBytes(0x70, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72, 0x64) + "@node.example.com",
		"https://node.example.com:8443",
	} {
		if err := ValidateNodePublicURL(context.Background(), value); !errors.Is(err, ErrInvalidNodeIdentity) {
			t.Errorf("ValidateNodePublicURL(%q) error = %v, want invalid identity", value, err)
		}
	}
}

func TestPublicUnicastRejectsReservedRanges(t *testing.T) {
	for _, value := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "192.0.2.1", "198.51.100.1", "2001:db8::1", "fe80::1"} {
		if publicUnicast(net.ParseIP(value)) {
			t.Errorf("publicUnicast(%q) = true, want false", value)
		}
	}
	for _, value := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !publicUnicast(net.ParseIP(value)) {
			t.Errorf("publicUnicast(%q) = false, want true", value)
		}
	}
}

func TestSaveLocalIdentityPersistsCompleteIdentity(t *testing.T) {
	dir := t.TempDir()
	if err := config.Save(dir, config.DefaultConfig()); err != nil {
		t.Fatalf("save initial config: %v", err)
	}
	service := NewClusterService(nil)
	service.SetConfigDir(dir)
	identity := NodeIdentity{ID: "edge-1", DisplayName: "Edge One", PublicURL: "https://edge.example.com"}
	if err := service.SaveLocalIdentity(identity); err != nil {
		t.Fatalf("SaveLocalIdentity(): %v", err)
	}
	loaded, err := config.LoadServerConfigFromDir(dir)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if loaded.Server.Cluster.NodeID != identity.ID || loaded.Server.Cluster.DisplayName != identity.DisplayName || loaded.Server.Cluster.PublicURL != identity.PublicURL {
		t.Fatalf("loaded identity = %+v, want %+v", loaded.Server.Cluster, identity)
	}
	if service.LocalIdentity() != identity {
		t.Fatalf("runtime identity = %+v, want %+v", service.LocalIdentity(), identity)
	}
	info, err := os.Stat(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatalf("stat server.yml: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("server.yml mode = %o, want 600", info.Mode().Perm())
	}
}
