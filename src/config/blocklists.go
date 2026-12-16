package config

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
)

var blocklistIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func validateBlocklists(policy *BlocklistsConfig) {
	if policy.Action != "reject" && policy.Action != "drop" {
		fmt.Fprintln(os.Stderr, "config: server.security.blocklists.action is invalid — defaulting to reject")
		policy.Action = "reject"
	}
	if len(policy.RejectMessage) > 512 {
		fmt.Fprintln(os.Stderr, "config: server.security.blocklists.reject_message exceeds 512 bytes — clearing it")
		policy.RejectMessage = ""
	}
	if policy.ExtraSources == nil {
		policy.ExtraSources = []BlocklistExtraSource{}
	}
	seen := make(map[string]struct{}, len(policy.ExtraSources))
	valid := make([]BlocklistExtraSource, 0, len(policy.ExtraSources))
	for _, source := range policy.ExtraSources {
		source.ID = strings.TrimSpace(source.ID)
		source.Type = strings.ToLower(strings.TrimSpace(source.Type))
		source.URL = strings.TrimSpace(source.URL)
		source.Format = strings.ToLower(strings.TrimSpace(source.Format))
		if source.Format == "" {
			source.Format = "auto"
		}
		parsed, err := url.Parse(source.URL)
		if !blocklistIDPattern.MatchString(source.ID) || source.ID == "firehol_level1" || source.Type != "ip" && source.Type != "domain" || err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || !validBlocklistFormat(source.Format) || (source.Format == "cidr" || source.Format == "hosts") && source.Type != "ip" {
			fmt.Fprintln(os.Stderr, "config: invalid server.security.blocklists.extra_sources entry — skipping")
			continue
		}
		if _, exists := seen[source.ID]; exists {
			fmt.Fprintf(os.Stderr, "config: duplicate blocklist source %q — keeping the first entry\n", source.ID)
			continue
		}
		seen[source.ID] = struct{}{}
		valid = append(valid, source)
	}
	policy.ExtraSources = valid
}

func validBlocklistFormat(format string) bool {
	switch format {
	case "auto", "plain", "cidr", "hosts":
		return true
	default:
		return false
	}
}

func migrateLegacyBlocklists(legacy BlocklistConfig) []BlocklistExtraSource {
	var migrated []BlocklistExtraSource
	seen := map[string]bool{}
	for _, old := range legacy.Sources {
		if old.Type != "ip" && old.Type != "domain" {
			fmt.Fprintln(os.Stderr, "config: legacy mixed blocklist source cannot be migrated safely — retaining it as legacy configuration")
			continue
		}
		id := strings.ToLower(strings.TrimSpace(old.Name))
		id = strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
				return r
			}
			return '_'
		}, id)
		id = strings.Trim(id, "_-")
		if !blocklistIDPattern.MatchString(id) || id == "firehol_level1" || seen[id] {
			fmt.Fprintln(os.Stderr, "config: legacy blocklist source has an invalid or duplicate name — retaining it as legacy configuration")
			continue
		}
		seen[id] = true
		enabled := old.Enabled
		migrated = append(migrated, BlocklistExtraSource{ID: id, Type: old.Type, URL: old.URL, Format: "auto", Enabled: &enabled})
	}
	return migrated
}
