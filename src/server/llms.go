package server

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/caslink/src/swagger"
)

var markdownLinkPattern = regexp.MustCompile(`\[([^\]]+)\]\(([^)]+)\)`)

// llmsTxt serves the per-request AI discovery document. The optional file
// override is restricted to the single allowlisted llms.txt entry.
func (s *Server) llmsTxt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	if body, ok := s.llmsOverride(); ok {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(s.buildLLMS(r)))
}

func (s *Server) llmsOverride() ([]byte, bool) {
	if s.dataDir == "" {
		return nil, false
	}
	root := filepath.Join(s.dataDir, "web", ".well-known")
	candidate := filepath.Join(root, "llms.txt")
	rel, err := filepath.Rel(root, candidate)
	if err != nil || rel != "llms.txt" {
		return nil, false
	}
	directoryInfo, err := os.Lstat(root)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return nil, false
	}
	rootHandle, err := os.OpenRoot(root)
	if err != nil {
		return nil, false
	}
	defer func() { _ = rootHandle.Close() }()
	openedDirectoryInfo, err := rootHandle.Stat(".")
	if err != nil || !openedDirectoryInfo.IsDir() || !os.SameFile(directoryInfo, openedDirectoryInfo) {
		return nil, false
	}
	info, err := os.Lstat(candidate)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, false
	}
	file, err := rootHandle.Open("llms.txt")
	if err != nil {
		return nil, false
	}
	defer func() { _ = file.Close() }()
	openedInfo, err := file.Stat()
	postOpenInfo, pathErr := os.Lstat(candidate)
	if err != nil || pathErr != nil || postOpenInfo.Mode()&os.ModeSymlink != 0 || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) || !os.SameFile(postOpenInfo, openedInfo) {
		return nil, false
	}
	const maxOverrideBytes = 1 << 20
	body, err := io.ReadAll(io.LimitReader(file, maxOverrideBytes+1))
	if err != nil || len(body) > maxOverrideBytes || !utf8.Valid(body) {
		return nil, false
	}
	return body, true
}

func (s *Server) buildLLMS(r *http.Request) string {
	baseURL := s.baseURL(r)
	if baseURL == "" {
		baseURL = strings.TrimRight(s.config.Server.BaseURL, "/")
	}
	apiBase := baseURL + s.config.Server.APIBasePath()
	name := strings.TrimSpace(s.config.Server.Branding.Title)
	if name == "" {
		name = "Caslink"
	}
	description := strings.TrimSpace(s.config.Server.Branding.Description)
	if description == "" {
		description = "A secure, self-hosted URL shortener with analytics, user accounts, and API access."
	}
	var out strings.Builder
	fmt.Fprintf(&out, "# %s\n> %s\n\n", name, description)
	fmt.Fprintf(&out, "## API\nBase URL: %s\nAuthentication: Bearer token (create via POST %s/users/tokens)\n", apiBase, apiBase)
	fmt.Fprintf(&out, "Rate limits: read %d/%ds, write %d/%ds, health %d/%ds; authenticated requests are limited per token and anonymous requests per client IP.\n",
		s.config.Server.RateLimit.Read.Requests, s.config.Server.RateLimit.Read.Window,
		s.config.Server.RateLimit.Write.Requests, s.config.Server.RateLimit.Write.Window,
		s.config.Server.RateLimit.Health.Requests, s.config.Server.RateLimit.Health.Window)
	fmt.Fprintf(&out, "MCP: %s/mcp (Streamable HTTP; same Bearer token as the API)\n\n", baseURL)
	if s.config.Web.LLMS.IncludeEndpoints {
		out.WriteString("## Endpoints\n")
		var operations []swagger.Operation
		if s.router != nil {
			operations = swagger.DiscoveryOperations(s.router, s.config.Server.APIBasePath(), s.config.Server.AdminPath)
		}
		for _, op := range operations {
			auth := "no auth"
			if operationRequiresBearer(op.Path) {
				auth = "Bearer token required"
			}
			fmt.Fprintf(&out, "- %s %s - %s (%s)\n", op.Method, op.Path, cleanDescription(op.Description), auth)
			if s.config.Web.LLMS.IncludeSchemas {
				encoded, err := json.Marshal(op.InputSchema)
				if err == nil {
					fmt.Fprintf(&out, "  - Request schema: `%s`\n", encoded)
				}
			}
		}
		fmt.Fprintf(&out, "- POST /server/mcp - Streamable HTTP MCP endpoint exposing eligible API tools (Bearer token required)\n")
		out.WriteByte('\n')
	}
	out.WriteString("## Capabilities\n- URL shortening and redirection\n- QR code generation\n- API token authentication and user accounts\n")
	if s.config.Server.Tor.Expose || s.torManager != nil {
		out.WriteString("- Tor hidden service access\n")
	}
	if s.config.Server.Features.Federation.Enabled {
		out.WriteString("- Instance federation\n")
	}
	if s.config.Server.Orgs.Enabled {
		out.WriteString("- Organization-scoped URL management\n")
	}
	if s.config.Server.Features.CustomDomains.Enabled {
		out.WriteString("- User-managed custom domains\n")
	}
	out.WriteString("\n## Contact\nAPI issues: ")
	if s.isTorRequest(r) {
		out.WriteString(contactValue(s.config.Server.Tor.ContactEmail))
		out.WriteString("\nSecurity: ")
		out.WriteString(contactValue(s.config.Server.Tor.ContactEmail))
	} else {
		out.WriteString(contactValue(s.config.Server.Contact.General.Email))
		out.WriteString("\nSecurity: ")
		out.WriteString(contactValue(s.config.Server.Contact.Security.Email))
	}
	out.WriteByte('\n')
	sections := s.config.Web.LLMS.CustomSections
	if len(sections) > 10 {
		log.Printf("llms.txt: web.llms.custom_sections exceeds 10 entries; ignoring entries after the first 10")
		sections = sections[:10]
	}
	for _, section := range sections {
		if len([]rune(section.Title)) == 0 || len([]rune(section.Title)) > 80 || len([]rune(section.Content)) > 4096 {
			log.Printf("llms.txt: skipping invalid custom section (title must be 1-80 characters; content at most 4096 characters)")
			continue
		}
		title := strings.Join(strings.Fields(section.Title), " ")
		fmt.Fprintf(&out, "\n## %s\n%s\n", html.EscapeString(title), cleanMarkdown(section.Content))
	}
	return out.String()
}

func contactValue(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "Not configured"
	}
	return value
}

func operationRequiresBearer(path string) bool {
	switch {
	case path == "/server/healthz", path == "/version", path == "/federation/announcements",
		path == "/server/about", path == "/server/help", path == "/server/help/mcp",
		path == "/server/privacy", path == "/server/terms", path == "/server/security",
		path == "/server/security/policy", path == "/server/security/thanks",
		path == "/server/contact", path == "/urls/{code}",
		strings.HasPrefix(path, "/qr/"), strings.HasPrefix(path, "/server/auth/"):
		return false
	case path == "/billing/webhooks/{provider}":
		return false
	default:
		return true
	}
}

func cleanDescription(description string) string {
	return strings.Join(strings.Fields(description), " ")
}

func cleanMarkdown(value string) string {
	indexes := markdownLinkPattern.FindAllStringSubmatchIndex(value, -1)
	if len(indexes) == 0 {
		return html.EscapeString(value)
	}
	var out strings.Builder
	previous := 0
	for _, indexes := range indexes {
		out.WriteString(html.EscapeString(value[previous:indexes[0]]))
		label := value[indexes[2]:indexes[3]]
		link := strings.TrimSpace(value[indexes[4]:indexes[5]])
		if safeMarkdownURL(link) {
			fmt.Fprintf(&out, "[%s](%s)", html.EscapeString(label), html.EscapeString(link))
		} else {
			out.WriteString(html.EscapeString(label))
		}
		previous = indexes[1]
	}
	out.WriteString(html.EscapeString(value[previous:]))
	return out.String()
}

func safeMarkdownURL(value string) bool {
	if value == "" || strings.ContainsAny(value, "\\\r\n\t") {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil {
		return false
	}
	if strings.EqualFold(parsed.Scheme, "https") {
		return parsed.Host != ""
	}
	return parsed.Scheme == "" && parsed.Host == "" && !strings.HasPrefix(value, "//")
}
