package server

import (
	"bytes"
	"log"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

func TestAllowlistLookupMatchesLongestIPv4AndIPv6Prefixes(t *testing.T) {
	lookup := NewAllowlistLookup()
	if err := lookup.Load([]AllowlistEntry{
		{CIDR: "10.0.0.0/8", Description: "private network", AddedBy: "config"},
		{CIDR: "192.0.2.0/24", Description: "office", AddedBy: "admin"},
		{CIDR: "192.0.2.15", Description: "monitor", AddedBy: "admin"},
		{CIDR: "2001:db8:1::/48", Description: "IPv6 office", AddedBy: "config"},
	}); err != nil {
		t.Fatalf("load allowlist: %v", err)
	}
	for _, test := range []struct {
		ip, cidr, description string
		want                  bool
	}{
		{ip: "192.0.2.15", cidr: "192.0.2.15/32", description: "monitor", want: true},
		{ip: "192.0.2.16", cidr: "192.0.2.0/24", description: "office", want: true},
		{ip: "10.1.2.3", cidr: "10.0.0.0/8", description: "private network", want: true},
		{ip: "2001:db8:1::5", cidr: "2001:db8:1::/48", description: "IPv6 office", want: true},
		{ip: "2001:db8:2::5", want: false},
	} {
		address := netip.MustParseAddr(test.ip)
		entry, found := lookup.Match(address)
		if found != test.want {
			t.Errorf("Match(%s) found=%t, want %t", test.ip, found, test.want)
			continue
		}
		if found && (entry.CIDR != test.cidr || entry.Description != test.description) {
			t.Errorf("Match(%s) = %+v, want cidr=%s description=%s", test.ip, entry, test.cidr, test.description)
		}
	}
	if lookup.Count() != 4 {
		t.Fatalf("allowlist count = %d, want 4", lookup.Count())
	}
}

func TestAllowlistPrefixRejectsOverlyBroadNetworks(t *testing.T) {
	for _, value := range []string{"0.0.0.0/0", "10.0.0.0/7", "::/0", "fd00::/15"} {
		if _, err := allowlistPrefix(value); err == nil {
			t.Errorf("allowlistPrefix(%q) accepted an overly broad network", value)
		}
	}
	for _, value := range []string{"10.0.0.0/8", "fd00::/16"} {
		if _, err := allowlistPrefix(value); err != nil {
			t.Errorf("allowlistPrefix(%q) rejected a permitted network: %v", value, err)
		}
	}
}

func TestWarnInvalidAllowlistEntriesOnceAndCollapseDuplicates(t *testing.T) {
	previousOutput := log.Writer()
	var output bytes.Buffer
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previousOutput) })
	server := &Server{config: config.DefaultConfig()}
	server.config.Security.Allowlist = []config.AllowlistConfigEntry{
		{CIDR: "0.0.0.0/0"},
		{CIDR: "bad-entry"},
		{CIDR: "192.0.2.4/24"},
		{CIDR: "192.0.2.0/24"},
	}
	server.warnInvalidAllowlistEntriesFrom(server.config)
	server.warnInvalidAllowlistEntriesFrom(server.config)
	got := output.String()
	for warning, want := range map[string]int{
		"WARN invalid security.allowlist entry skipped":   2,
		"WARN duplicate security.allowlist entry skipped": 1,
	} {
		if count := strings.Count(got, warning); count != want {
			t.Errorf("warning %q count = %d, want %d, output=%q", warning, count, want, got)
		}
	}
}

func TestAllowlistLookupFailedLoadPreservesPreviousEntries(t *testing.T) {
	lookup := NewAllowlistLookup()
	if err := lookup.Load([]AllowlistEntry{{CIDR: "192.0.2.0/24", AddedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	if err := lookup.Load([]AllowlistEntry{{CIDR: "not-an-ip"}}); err == nil {
		t.Fatal("invalid CIDR load succeeded")
	}
	if !lookup.Contains(netip.MustParseAddr("192.0.2.7")) || lookup.Count() != 1 {
		t.Fatal("failed load replaced the previous allowlist")
	}
}

func TestAllowlistRefreshPicksUpSharedTableChanges(t *testing.T) {
	st := newSchemaTestStore(t)
	server := &Server{store: st, config: config.DefaultConfig(), allowlist: NewAllowlistLookup()}
	if err := server.reloadAllowlist(); err != nil {
		t.Fatalf("load initial allowlist: %v", err)
	}
	if _, err := st.ServerDB.Exec(`INSERT INTO security_allowlist (cidr,description,added_at,added_by) VALUES (?,?,?,?)`, "192.0.2.7/32", "monitor", time.Now().UTC().Format(time.RFC3339Nano), "admin"); err != nil {
		t.Fatalf("insert shared allowlist row: %v", err)
	}
	address := netip.MustParseAddr("192.0.2.7")
	if server.allowlist.Contains(address) {
		t.Fatal("shared table mutation changed the local cache before refresh")
	}
	atomic.StoreInt64(&server.allowlistRefreshedAt, time.Now().Add(-3*time.Second).UnixNano())
	server.refreshSharedAllowlistIfStale()
	if !server.allowlist.Contains(address) {
		t.Fatal("stale local cache did not refresh from the shared server-list table")
	}
}
