package banner

import (
	"strings"
	"testing"
)

func TestBuildPreservesServerLineOrderAndDisclosures(t *testing.T) {
	banner := Build(ServerBannerInfo{
		AppName:         "caslink",
		Version:         "1.2.3",
		AppMode:         "production",
		StartupDatetime: "December 05, 2026 at 13:14:15 EST",
		URLs:            []string{"https://links.example", "http://links.example:8080"},
		OnionURL:        "http://example.onion",
		I2PURL:          "http://example.b32.i2p",
		AdminToken:      "adm_once",
		SetupURL:        "https://links.example/server/admin/setup",
		Lang:            "en",
	})
	if len(banner.Groups) != 4 {
		t.Fatalf("banner groups = %d, want 4", len(banner.Groups))
	}
	if len(banner.Groups[0]) != 1 || banner.Groups[0][0].Plain != "caslink · 1.2.3" {
		t.Fatalf("header group = %#v", banner.Groups[0])
	}
	if len(banner.Groups[1]) != 1 || banner.Groups[1][0].Plain != "Running in mode: production" {
		t.Fatalf("mode group = %#v", banner.Groups[1])
	}
	if got := []string{banner.Groups[2][0].Plain, banner.Groups[2][1].Plain}; !strings.HasPrefix(got[0], "Tor:") || !strings.HasPrefix(got[1], "I2P:") {
		t.Fatalf("overlay group = %#v", got)
	}
	if len(banner.Groups[3]) != 3 || !strings.HasPrefix(banner.Groups[3][0].Plain, "Listening on https://links.example") || !strings.HasPrefix(banner.Groups[2][0].Plain, "Tor:") {
		t.Fatalf("tail groups = %#v", banner.Groups[3])
	}
	if len(banner.After) != 2 || !strings.HasPrefix(banner.After[0], "Admin token (shown once): adm_once") || !strings.HasPrefix(banner.After[1], "Setup URL: https://links.example") {
		t.Fatalf("after lines = %#v", banner.After)
	}
	if banner.Micro != "caslink https://links.example" {
		t.Fatalf("micro line = %q", banner.Micro)
	}
}

func TestBuildUsesDevelopmentIconForDebugMode(t *testing.T) {
	banner := Build(ServerBannerInfo{AppMode: "debug [debugging]", Lang: "en"})
	if len(banner.Groups) < 2 || banner.Groups[1][0].Icon != "🔧" {
		t.Fatalf("debug mode banner group = %#v", banner.Groups)
	}
}
