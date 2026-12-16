package service

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestAvatarURLsRenderConfiguredVariants(t *testing.T) {
	gravatar := AvatarURLs(AvatarSettings{Type: "gravatar"}, " User@Example.test ", "user", 17)
	if !strings.Contains(gravatar["256"], "gravatar.com/avatar/") || !strings.Contains(gravatar["256"], "s=256") || gravatar["32"] == "" {
		t.Fatalf("Gravatar variants = %#v", gravatar)
	}
	upload := AvatarURLs(AvatarSettings{Type: "upload"}, "", "user", 17)
	if upload["original"] != "/uploads/avatars/user_17_original.png" || upload["128"] != "/uploads/avatars/user_17_128.png" {
		t.Fatalf("upload variants = %#v", upload)
	}
	external := "https://images.example.test/avatar.png"
	urlVariants := AvatarURLs(AvatarSettings{Type: "url", URL: &external}, "", "org", 5)
	if len(urlVariants) != 4 || urlVariants["64"] != external {
		t.Fatalf("external URL variants = %#v", urlVariants)
	}
}

func TestValidateAvatarURLRequiresPublicHTTPSImage(t *testing.T) {
	if err := ValidateAvatarURL(context.Background(), "http://images.example.test/avatar.png"); err == nil {
		t.Fatal("HTTP avatar URL was accepted")
	}
	if isPublicAvatarIP(net.ParseIP("127.0.0.1")) || isPublicAvatarIP(net.ParseIP("192.0.2.1")) || isPublicAvatarIP(net.ParseIP("::1")) {
		t.Fatal("non-public IP address was accepted for avatar URL")
	}
	if !isPublicAvatarIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("public IP address was rejected")
	}
}
