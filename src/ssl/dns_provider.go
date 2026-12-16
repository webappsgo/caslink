package ssl

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/providers/dns"
)

var dnsEnvironmentMu sync.Mutex

func DNSProviderCodes() []string {
	codes := dns.GetProviderCodes()
	sort.Strings(codes)
	return codes
}

func NewDNSProvider(name string, variables map[string]string) (challenge.Provider, error) {
	dnsEnvironmentMu.Lock()
	defer dnsEnvironmentMu.Unlock()

	previous := os.Environ()
	os.Clearenv()
	defer func() {
		os.Clearenv()
		for _, item := range previous {
			key, value, ok := strings.Cut(item, "=")
			if ok {
				_ = os.Setenv(key, value)
			}
		}
	}()

	keys := make([]string, 0, len(variables))
	for key := range variables {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := os.Setenv(key, variables[key]); err != nil {
			return nil, fmt.Errorf("set DNS provider environment: %w", err)
		}
	}
	provider, err := dns.NewDNSChallengeProviderByName(name)
	if err != nil {
		return nil, fmt.Errorf("initialize DNS provider: %w", err)
	}
	return provider, nil
}

func CommonDNSProviderVariables(provider string) []string {
	fields := map[string][]string{
		"cloudflare":   {"CF_DNS_API_TOKEN", "CF_API_EMAIL", "CF_API_KEY"},
		"route53":      {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"},
		"digitalocean": {"DO_AUTH_TOKEN"},
		"godaddy":      {"GODADDY_API_KEY", "GODADDY_API_SECRET"},
		"godaddyv3":    {"GODADDY_API_KEY", "GODADDY_API_SECRET"},
		"namecheap":    {"NAMECHEAP_API_USER", "NAMECHEAP_API_KEY"},
		"rfc2136":      {"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET", "DNSUPDATE_TSIG_ALGORITHM"},
		"dnsupdate":    {"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_SECRET", "DNSUPDATE_TSIG_ALGORITHM"},
	}
	return append([]string(nil), fields[provider]...)
}

func DNSProviderMissingVariables(err error) []string {
	if err == nil {
		return []string{}
	}
	message := err.Error()
	prefix := "some credentials information are missing: "
	index := strings.LastIndex(message, prefix)
	if index < 0 {
		prefix = "DNS provider credentials are missing variables: "
		index = strings.LastIndex(message, prefix)
	}
	if index < 0 {
		return []string{}
	}
	var names []string
	for _, name := range strings.Split(message[index+len(prefix):], ",") {
		name = strings.TrimSpace(name)
		if len(name) == 0 || len(name) > 64 || name[0] < 'A' || name[0] > 'Z' {
			continue
		}
		valid := true
		for _, char := range name[1:] {
			if (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '_' {
				valid = false
				break
			}
		}
		if valid {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}
