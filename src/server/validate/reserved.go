package validate

import (
	"fmt"
	"strings"

	"golang.org/x/text/unicode/norm"
)

var reservedNames = map[string]struct{}{}

var reservedNameList = []string{
	"api", "server", "static", "assets", "healthz", "health", "status", "metrics", "version",
	"webhook", "webhooks", "internal", "private", "public", "well-known", "cgi-bin", "tmp", "temp",
	"backup", "backups", "debug", "test", "dev", "staging", "null", "undefined", "nil", "true",
	"false", "default", "index", "home", "main", "admin", "administrator", "administration", "root",
	"superuser", "sysadmin", "sysop", "system", "sys", "operator", "owner", "staff", "moderator", "mod",
	"manager", "management", "manage", "console", "panel", "cpanel", "backend", "config", "configuration",
	"wp-admin", "wp-login", "phpmyadmin", "adminer", "webmaster", "postmaster", "hostmaster", "abuse",
	"noreply", "no-reply", "bot", "bots", "anonymous", "guest", "everyone", "nobody", "me", "self", "www",
	"mail", "ftp", "smtp", "imap", "pop", "ns", "ns1", "ns2", "localhost", "login", "logout", "register",
	"signup", "signin", "signout", "auth", "oauth", "callback", "account", "accounts", "profile", "settings",
	"dashboard", "user", "users", "org", "orgs", "organization", "organizations", "team", "teams", "group",
	"groups", "password", "reset", "verify", "invite", "invites", "preferences", "search", "explore", "discover",
	"trending", "help", "support", "docs", "documentation", "about", "contact", "terms", "privacy", "legal",
	"security", "info", "new", "edit", "delete", "create", "update", "all", "download", "downloads", "upload",
	"billing", "sales", "hello", "graphql", "mcp", "swagger", "rest", "rpc", "ws", "websocket", "cdn", "media",
	"uploads", "files", "images", "css", "js", "fonts", "img", ".well-known", "robots.txt", "sitemap.xml",
	"feed.xml", "rss.xml", "atom.xml", "favicon.ico", "manifest.json", "humans.txt", "security.txt", "llms.txt",
	"ads.txt", "feed", "rss", "atom", "sitemap", "robots", "favicon", "manifest", "browserconfig.xml", "sw.js",
	"service-worker.js", "caslink", "webappsgo",
}

var privilegedReservedNames = []string{
	"admin", "administrator", "administration", "root", "superuser", "sysadmin", "sysop", "system", "sys",
	"operator", "owner", "staff", "moderator", "mod", "manager", "management", "manage", "console", "panel",
	"cpanel", "backend", "config", "configuration", "wp-admin", "wp-login", "phpmyadmin", "adminer", "webmaster",
	"postmaster", "hostmaster", "abuse", "noreply", "no-reply",
}

var reservedFileExtensions = []string{
	".xml", ".txt", ".json", ".ico", ".tmpl", ".htm", ".php", ".js", ".css", ".map", ".webmanifest", ".png",
	".jpg", ".svg", ".zip",
}

func init() {
	for _, name := range reservedNameList {
		reservedNames[name] = struct{}{}
	}
}

// NormalizeNameCandidate applies AI.md's shared name normalization for storage
// and namespace lookups. Reserved-name matching additionally removes one @.
func NormalizeNameCandidate(value string) string {
	return strings.ToLower(norm.NFKC.String(strings.TrimSpace(value)))
}

// ValidateReservedName enforces AI.md's shared reserved-name rules before a
// value can become an account name or public route.
func ValidateReservedName(value string) error {
	value = strings.TrimPrefix(NormalizeNameCandidate(value), "@")
	if value == "" || strings.HasPrefix(value, ".") || strings.HasPrefix(value, "_") {
		return fmt.Errorf("name is reserved")
	}
	if _, ok := reservedNames[value]; ok {
		return fmt.Errorf("name is reserved")
	}
	for _, extension := range reservedFileExtensions {
		if strings.HasSuffix(value, extension) {
			return fmt.Errorf("name is reserved")
		}
	}
	for _, privileged := range privilegedReservedNames {
		if strings.HasPrefix(value, privileged) {
			suffix := strings.TrimPrefix(value, privileged)
			if suffix != "" && allDigits(suffix) {
				return fmt.Errorf("name is reserved")
			}
		}
	}
	return nil
}

func allDigits(value string) bool {
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return value != ""
}
