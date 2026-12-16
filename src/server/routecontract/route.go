// Package routecontract parses the route inventory rules in AI.md and IDEA.md.
package routecontract

import (
	"bufio"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// Class identifies the route inventory that contains a route.
type Class string

const (
	API      Class = "API"
	Page     Class = "PAGE"
	Internal Class = "INTERNAL"
)

// Route is one expanded method/path entry in a route contract.
type Route struct {
	Method        string
	Path          string
	OperationID   string
	Class         Class
	Prefix        bool
	Optional      bool
	Condition     string
	Auth          string
	Purpose       string
	Summary       string
	Listed        bool
	Internal      bool
	MountedWhen   string
	Request       any
	Response      any
	Primary       string
	Message       string
	Binary        string
	Handler       http.HandlerFunc
	Page          *PageMetadata
	RenderedPage  bool
	InventoryOnly bool

	mountRouter  httpRouteMount
	mountPattern string
	mountHandler http.Handler
	mountOnly    bool
}

// Options supplies project substitutions and enabled optional scopes.
type Options struct {
	APIVersion       string
	AdminPath        string
	ScopeBases       map[string]string
	EnabledOptional  map[string]bool
	InternalPrefixes []string
	InternalPaths    []string
}

var (
	methodRE        = regexp.MustCompile(`(?i)^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$`)
	pathRE          = regexp.MustCompile("^`([^`]+)`$")
	embeddedRouteRE = regexp.MustCompile("(?i)reset(?: is|:)\\s+`(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\\s+([^`]+)`")
	ideaRE          = regexp.MustCompile(`(?i)^\s*[-*]\s*(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+(\S+?)\s*:\s*(.*?)\s*$`)
	optionalRE      = regexp.MustCompile(`\[(/[^\]]+)\]`)
	conditionRE     = regexp.MustCompile(`(?i)when\s+(server\.[a-z0-9_.-]+)`)
	ideaConditionRE = regexp.MustCompile(`(?i)` + "`?" + `([a-z][a-z0-9_]*)` + "`?" + `\s+is declared in IDEA\.md`)
	parameterRE     = regexp.MustCompile(`\{[^}]+\}`)
)

// ParseTemplate reads route rows from Markdown tables by header name.
func ParseTemplate(markdown string, options Options) ([]Route, error) {
	var lines []string
	scanner := bufio.NewScanner(strings.NewReader(markdown))
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	var routes []Route
	inFence, optionalSection, apiRouteSection := false, false, false
	inWebRoutes, pageInventorySection := false, false
	methodColumn, pathColumn, webActionColumn, descriptionColumn := -1, -1, -1, -1
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if strings.HasPrefix(line, "#") {
			optionalSection = strings.Contains(strings.ToUpper(line), "OPTIONAL")
			lowerHeading := strings.ToLower(line)
			apiRouteSection = strings.Contains(lowerHeading, "api endpoints") || strings.Contains(lowerHeading, "admin - ") || strings.Contains(lowerHeading, "/api/")
			if strings.HasPrefix(line, "## ") {
				inWebRoutes = strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(line, "## ")), "Web Routes")
				pageInventorySection = false
			} else {
				pageInventorySection = inWebRoutes && isPageInventoryHeading(line)
			}
			methodColumn, pathColumn, webActionColumn, descriptionColumn = -1, -1, -1, -1
		}
		if !isTableRow(line) {
			continue
		}
		// Some AI.md versions continue an API route table after an intervening
		// web-actions table. Preserve those explicit route rows even though the
		// API header was separated from them.
		if methodColumn < 0 && apiRouteSection {
			cells := tableCells(line)
			if len(cells) >= 3 {
				if path, _, ok := markdownPath(cells[0]); ok && strings.HasPrefix(path, "/api/") {
					for _, method := range parseMethods(cells[1]) {
						paths, err := expandPath(path, options)
						if err != nil {
							return nil, fmt.Errorf("AI.md line %d path %q: %w", i+1, path, err)
						}
						for _, expanded := range paths {
							class := Classify(expanded, options)
							auth := defaultRouteAuth(expanded, class, options)
							routes = append(routes, Route{Method: method, Path: expanded, Class: class, Auth: auth, Listed: routeListed(class, auth)})
						}
					}
				}
			}
		}
		if i+1 < len(lines) && isTableSeparator(strings.TrimSpace(lines[i+1])) {
			if introducedAsExample(lines, i) {
				methodColumn, pathColumn, webActionColumn, descriptionColumn = -1, -1, -1, -1
				continue
			}
			header := tableCells(line)
			methodColumn = headerColumn(header, "method", "methods")
			pathColumn = headerColumn(header, "endpoint", "path", "route")
			webActionColumn = headerColumn(header, "web action", "page action")
			descriptionColumn = headerColumn(header, "description", "purpose")
			if webActionColumn >= 0 {
				pathColumn = webActionColumn
			}
			if pathColumn < 0 {
				methodColumn, pathColumn, webActionColumn = -1, -1, -1
			}
			continue
		}
		if pathColumn < 0 {
			continue
		}
		if methodColumn < 0 && webActionColumn < 0 && !pageInventorySection {
			continue
		}
		cells := tableCells(line)
		if len(cells) <= pathColumn || (methodColumn >= 0 && len(cells) <= methodColumn) {
			continue
		}
		path, endpointMethod, ok := markdownPath(cells[pathColumn])
		if !ok {
			continue
		}
		path = strings.SplitN(strings.SplitN(path, "?", 2)[0], "#", 2)[0]
		if path == "" {
			continue
		}
		description := routeDescription(cells, descriptionColumn, pathColumn, methodColumn)
		if pageInventorySection && methodColumn < 0 && webActionColumn < 0 && !descriptionIsRenderedPage(description) {
			continue
		}
		if looksLikeFilesystemPath(path) {
			continue
		}
		if methodColumn < 0 && webActionColumn < 0 && endpointMethod != "" {
			continue
		}
		rowMethods := []string{"GET"}
		if methodColumn >= 0 {
			rowMethods = parseMethods(cells[methodColumn])
		} else if webActionColumn >= 0 {
			if endpointMethod == "" {
				continue
			}
			rowMethods = []string{endpointMethod}
		}
		if endpointMethod != "" && (len(rowMethods) != 1 || rowMethods[0] != endpointMethod) {
			return nil, fmt.Errorf("AI.md line %d endpoint method %s does not match its method column", i+1, endpointMethod)
		}
		condition := extractCondition(strings.Join(cells, " "))
		if condition == "" && strings.Contains(strings.ToLower(strings.Join(cells, " ")), "when billing is enabled") {
			condition = "server.features.billing.enabled"
		}
		billingDescription := strings.ToLower(strings.Join(cells, " "))
		if condition == "" && pageInventorySection && strings.HasPrefix(path, "/orgs/") && strings.HasSuffix(path, "/billing") && (strings.Contains(billingDescription, "only when idea.md defines organization billing") || strings.Contains(billingDescription, "if applicable")) {
			condition = "organization_billing"
		}
		if condition == "" && optionalSection && strings.HasPrefix(path, "/debug/") {
			condition = "debug"
		}
		for _, method := range rowMethods {
			prefix := method == "ALL" && strings.HasSuffix(path, "/*")
			if method == "ALL" && !prefix {
				continue
			}
			paths, err := expandPath(path, options)
			if err != nil {
				return nil, fmt.Errorf("AI.md line %d path %q: %w", i+1, path, err)
			}
			for _, expanded := range paths {
				routeCondition := condition
				class := Classify(expanded, options)
				if methodColumn < 0 && webActionColumn < 0 && class == API {
					continue
				}
				if routeCondition == "" {
					routeCondition = providerRouteCondition(expanded)
				}
				conditional := optionalSection || routeCondition != ""
				if conditional && options.EnabledOptional != nil && !options.EnabledOptional[routeCondition] {
					continue
				}
				// PART 33 makes the agent component optional for projects that
				// do not include the companion agent binary. Its scoped route
				// table uses {base}, so filter after expanding that base.
				if strings.Contains(expanded, "/agents") && options.EnabledOptional != nil && !options.EnabledOptional["agent"] {
					continue
				}
				auth := defaultRouteAuth(expanded, class, options)
				renderedPage := class == Page && method == http.MethodGet && pageInventorySection && webActionColumn < 0 && descriptionIsRenderedPage(description)
				routes = append(routes, Route{Method: method, Path: expanded, Class: class, Prefix: prefix, Optional: conditional, Condition: routeCondition, Auth: auth, Listed: routeListed(class, auth), RenderedPage: renderedPage, InventoryOnly: pageInventorySection && methodColumn < 0 && webActionColumn < 0})
			}
		}
		embeddedColumn := pathColumn + 1
		if embeddedColumn >= len(cells) {
			continue
		}
		for _, reference := range embeddedRouteRE.FindAllStringSubmatch(cells[embeddedColumn], -1) {
			embeddedMethod := strings.ToUpper(reference[1])
			embeddedPath := strings.TrimRight(reference[2], ",.;")
			if embeddedPath == path || !methodRE.MatchString(embeddedMethod) {
				continue
			}
			paths, err := expandPath(embeddedPath, options)
			if err != nil {
				return nil, fmt.Errorf("AI.md line %d path %q: %w", i+1, embeddedPath, err)
			}
			for _, expanded := range paths {
				class := Classify(expanded, options)
				auth := defaultRouteAuth(expanded, class, options)
				routes = append(routes, Route{Method: embeddedMethod, Path: expanded, Class: class, Auth: auth, Listed: routeListed(class, auth)})
			}
		}
	}
	return uniqueSorted(routes), nil
}

func routeDescription(cells []string, descriptionColumn, pathColumn, methodColumn int) string {
	if descriptionColumn >= 0 && descriptionColumn < len(cells) {
		return cells[descriptionColumn]
	}
	for i, cell := range cells {
		if i != pathColumn && i != methodColumn && strings.TrimSpace(cell) != "" {
			return cell
		}
	}
	return ""
}

func descriptionIsRenderedPage(value string) bool {
	description := strings.ToLower(value)
	if description == "logout" || strings.HasPrefix(description, "logout ") {
		return false
	}
	for _, marker := range []string{"health check", "redirect", "assertion consumer service", "metadata xml", "protocol endpoint", "single logout", "attachment", "not a page", "download"} {
		if strings.Contains(description, marker) {
			return false
		}
	}
	return true
}

func isPageInventoryHeading(heading string) bool {
	title := strings.ToLower(strings.TrimSpace(strings.TrimLeft(heading, "#")))
	return strings.Contains(title, "required admin pages") || (!strings.Contains(title, "/api/") && title != "api routes" && title != "api endpoints")
}

func looksLikeFilesystemPath(path string) bool {
	for _, prefix := range []string{"/etc/", "/home/", "/Library/", "/mnt/", "/opt/", "/root/", "/usr/", "/var/", "/data/", "/config/", "~/", "%PROGRAMDATA%"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func providerRouteCondition(path string) string {
	switch {
	case strings.HasSuffix(path, "/server/auth/external/username"):
		return "server.auth.external.enabled"
	case strings.Contains(path, "/server/auth/oidc/"):
		return "server.auth.oidc.enabled"
	case strings.Contains(path, "/server/auth/ldap"):
		return "server.auth.ldap.enabled"
	case strings.Contains(path, "/server/auth/saml"):
		return "server.auth.saml.enabled"
	default:
		return ""
	}
}

// ParseIDEA reads the required project route inventory subsection.
func ParseIDEA(markdown string, options Options) ([]Route, error) {
	lines := strings.Split(markdown, "\n")
	section := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == "### API routes" {
			section = i + 1
			break
		}
	}
	if section < 0 {
		return nil, fmt.Errorf("IDEA.md is missing the required ### API routes subsection")
	}
	var routes []Route
	declaresEmpty := false
	for i := section; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "#") {
			break
		}
		if line == "" {
			continue
		}
		if strings.EqualFold(line, "No project-defined routes.") {
			declaresEmpty = true
			continue
		}
		match := ideaRE.FindStringSubmatch(line)
		if match == nil {
			return nil, fmt.Errorf("IDEA.md line %d is not a METHOD /path: route inventory entry", i+1)
		}
		path := strings.Trim(match[2], "`")
		if !strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "{base}") {
			return nil, fmt.Errorf("IDEA.md line %d route path %q must start with / or {base}", i+1, path)
		}
		auth, purpose, summary := parseMetadata(match[3])
		if auth == "" || purpose == "" || summary == "" {
			return nil, fmt.Errorf("IDEA.md line %d must include auth, purpose, and request/response summary", i+1)
		}
		paths, err := expandPath(path, options)
		if err != nil {
			return nil, fmt.Errorf("IDEA.md line %d path %q: %w", i+1, path, err)
		}
		for _, expanded := range paths {
			class := Classify(expanded, options)
			routes = append(routes, Route{Method: strings.ToUpper(match[1]), Path: expanded, Class: class, Auth: auth, Listed: routeListed(class, auth), Purpose: purpose, Summary: summary})
		}
	}
	if len(routes) == 0 && !declaresEmpty {
		return nil, fmt.Errorf("IDEA.md API route inventory contains no routes")
	}
	return uniqueSorted(routes), nil
}

// ParseIDEAPageRoutes reads the explicit-method server page and HTML-action inventory.
func ParseIDEAPageRoutes(markdown string, options Options) ([]Route, error) {
	lines := strings.Split(markdown, "\n")
	section := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == "### Page routes" {
			section = i + 1
			break
		}
	}
	if section < 0 {
		return nil, fmt.Errorf("IDEA.md is missing the required ### Page routes subsection")
	}
	pathColumn, methodColumn, descriptionColumn := -1, -1, -1
	var routes []Route
	for i := section; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "#") {
			break
		}
		if !isTableRow(line) {
			continue
		}
		if isTableSeparator(line) {
			continue
		}
		if i+1 < len(lines) && isTableSeparator(strings.TrimSpace(lines[i+1])) {
			header := tableCells(line)
			pathColumn = headerColumn(header, "path")
			methodColumn = headerColumn(header, "method")
			descriptionColumn = headerColumn(header, "description")
			if pathColumn < 0 || methodColumn < 0 || descriptionColumn < 0 {
				return nil, fmt.Errorf("IDEA.md line %d page route table requires Path, Method, and Description columns", i+1)
			}
			continue
		}
		if pathColumn < 0 {
			continue
		}
		cells := tableCells(line)
		if len(cells) <= maxInt(pathColumn, methodColumn, descriptionColumn) {
			return nil, fmt.Errorf("IDEA.md line %d page route row has too few columns", i+1)
		}
		path, endpointMethod, ok := markdownPath(cells[pathColumn])
		if !ok || endpointMethod != "" || !strings.HasPrefix(path, "/") {
			return nil, fmt.Errorf("IDEA.md line %d page route path must be one backticked absolute path", i+1)
		}
		methods := parseMethods(cells[methodColumn])
		if len(methods) != 1 {
			return nil, fmt.Errorf("IDEA.md line %d page route requires one explicit HTTP method", i+1)
		}
		description := strings.TrimSpace(cells[descriptionColumn])
		if description == "" {
			return nil, fmt.Errorf("IDEA.md line %d page route requires a description", i+1)
		}
		if strings.Contains(strings.ToLower(description), "only when `server.features.billing.enabled` is true") && (options.EnabledOptional == nil || !options.EnabledOptional["server.features.billing.enabled"]) {
			continue
		}
		if strings.Contains(strings.ToLower(description), "only when idea.md defines organization billing") {
			apiRoutes, err := ParseIDEA(markdown, options)
			if err != nil {
				return nil, fmt.Errorf("IDEA.md line %d conditional page route: %w", i+1, err)
			}
			billingEnabled := false
			for _, apiRoute := range apiRoutes {
				if strings.Contains(apiRoute.Path, "/orgs/{slug}/billing") {
					billingEnabled = true
					break
				}
			}
			if !billingEnabled {
				continue
			}
		}
		paths, err := expandPath(path, options)
		if err != nil {
			return nil, fmt.Errorf("IDEA.md line %d path %q: %w", i+1, path, err)
		}
		for _, expanded := range paths {
			routes = append(routes, Route{Method: methods[0], Path: expanded, Class: Page, Purpose: description, RenderedPage: methods[0] == http.MethodGet && descriptionIsRenderedPage(description)})
		}
	}
	if pathColumn < 0 {
		return nil, fmt.Errorf("IDEA.md page route inventory has no Path, Method, and Description table")
	}
	return uniqueSorted(routes), nil
}

func maxInt(values ...int) int {
	maximum := values[0]
	for _, value := range values[1:] {
		if value > maximum {
			maximum = value
		}
	}
	return maximum
}

// Compare verifies the three route-contract legs. PAGE routes are checked
// against the router and page registry, API routes against the router and
// OpenAPI, and INTERNAL routes against the router while remaining absent from
// OpenAPI. The page registry may include routes whose pages do not appear in
// an explicit-method AI.md table; those routes are permitted as router pages.
func Compare(contract, registered, openAPI, pageRegistry []Route) error {
	contract = ExpandGETRoutesWithHEAD(contract)
	contractSet := routeSet(contract)
	registeredSet := routeSet(registered)
	openAPISet := routeSet(openAPI)
	pageSet := routeSet(pageRegistry)

	var problems []string
	for _, route := range contract {
		key := routeKey(route)
		if route.InventoryOnly {
			if route.RenderedPage {
				if _, ok := pageSet[key]; !ok {
					problems = append(problems, fmt.Sprintf("%s renders a page but is missing from the page registry", key))
				}
			}
			continue
		}
		if route.Prefix {
			found := false
			for _, mounted := range registered {
				if strings.HasPrefix(mounted.Path, strings.TrimSuffix(route.Path, "*")) {
					if mounted.Method == http.MethodHead && isWebSocketPath(mounted.Path) {
						continue
					}
					found = true
					if _, declared := contractSet[routeKey(mounted)]; !declared && !containsEquivalentRoute(mounted, contract) {
						problems = append(problems, fmt.Sprintf("%s is registered under prefix %s but missing from AI.md or IDEA.md", routeKey(mounted), route.Path))
					}
				}
			}
			if !found {
				problems = append(problems, fmt.Sprintf("prefix %s is declared in AI.md but has no registered routes", route.Path))
			}
			continue
		}
		if _, ok := registeredSet[key]; !ok && !containsEquivalentRoute(route, registered) {
			problems = append(problems, fmt.Sprintf("%s is declared in AI.md or IDEA.md but missing from the router", key))
		}
		switch route.Class {
		case API:
			_, documented := openAPISet[key]
			documented = documented || containsEquivalentRoute(route, openAPI)
			if route.Listed && !documented {
				problems = append(problems, fmt.Sprintf("%s is declared in AI.md or IDEA.md but missing from OpenAPI", key))
			} else if !route.Listed && documented {
				problems = append(problems, fmt.Sprintf("%s is declared as unlisted but unexpectedly present in OpenAPI", key))
			}
		case Internal, Page:
			if _, ok := openAPISet[key]; ok {
				place := "OpenAPI"
				if route.Class == Internal {
					place = "OpenAPI (internal routes must not be published)"
				}
				problems = append(problems, fmt.Sprintf("%s is declared in AI.md or IDEA.md but unexpectedly present in %s", key, place))
			}
			if route.RenderedPage {
				if _, ok := pageSet[key]; !ok {
					problems = append(problems, fmt.Sprintf("%s renders a page but is missing from the page registry", key))
				}
			}
		}
	}

	for _, route := range registered {
		key := routeKey(route)
		if route.Prefix {
			continue
		}
		if route.Method == http.MethodHead && isWebSocketPath(route.Path) {
			continue
		}
		if route.Class == API || route.Class == Internal {
			if _, ok := contractSet[key]; !ok && !containsEquivalentRoute(route, contract) {
				problems = append(problems, fmt.Sprintf("%s is registered but missing from the AI.md/IDEA.md route contract", key))
			}
		}
	}
	for _, route := range openAPI {
		key := routeKey(route)
		if _, ok := contractSet[key]; !ok && !containsEquivalentRoute(route, contract) {
			problems = append(problems, fmt.Sprintf("%s is in OpenAPI but missing from the AI.md/IDEA.md route contract", key))
		} else if !contractRouteListed(route, contract) {
			problems = append(problems, fmt.Sprintf("%s is in OpenAPI but is not Listed in the route contract", key))
		}
		if route.Class == Internal || route.Class == Page {
			problems = append(problems, fmt.Sprintf("%s is in OpenAPI but is classified %s", key, route.Class))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("route contract drift:\n- %s", strings.Join(problems, "\n- "))
	}
	return nil
}

// ExpandGETRoutesWithHEAD adds the implicit HEAD contract for each GET route.
func ExpandGETRoutesWithHEAD(routes []Route) []Route {
	result := append([]Route(nil), routes...)
	keys := routeSet(routes)
	for _, route := range routes {
		if route.Method != http.MethodGet || route.Prefix || isWebSocketPath(route.Path) {
			continue
		}
		head := route
		head.Method = http.MethodHead
		if _, exists := keys[routeKey(head)]; exists {
			continue
		}
		head.OperationID = ""
		head.RenderedPage = false
		head.InventoryOnly = false
		head.Page = nil
		result = append(result, head)
	}
	return uniqueSorted(result)
}

func routeListed(class Class, auth string) bool {
	if class != API {
		return false
	}
	authorization := strings.ToLower(auth)
	return !strings.Contains(authorization, "admin") && !strings.Contains(authorization, "operator") && !strings.Contains(authorization, "service")
}

func contractRouteListed(route Route, contract []Route) bool {
	for _, declared := range contract {
		if declared.Class == API && declared.Listed && strings.EqualFold(route.Method, declared.Method) && (routePathMatches(declared.Path, route.Path) || routePathMatches(route.Path, declared.Path)) {
			return true
		}
	}
	return false
}

// containsEquivalentRoute accepts a parameterized router/OpenAPI path when
// it implements a concrete path explicitly allowed by the route contract.
// This preserves finite AI.md route lists such as /reports/csp while allowing
// one registered /reports/{name} handler to serve those declared values.
func containsEquivalentRoute(route Route, candidates []Route) bool {
	for _, candidate := range candidates {
		if strings.EqualFold(route.Method, candidate.Method) && (routePathMatches(candidate.Path, route.Path) || routePathMatches(route.Path, candidate.Path)) {
			return true
		}
	}
	return false
}

func routePathMatches(pattern, path string) bool {
	parts := parameterRE.Split(pattern, -1)
	parameters := parameterRE.FindAllString(pattern, -1)
	var expression strings.Builder
	expression.WriteByte('^')
	for i, part := range parts {
		expression.WriteString(regexp.QuoteMeta(part))
		if i < len(parameters) {
			expression.WriteString(`[^/]+`)
		}
	}
	expression.WriteByte('$')
	matched, err := regexp.MatchString(expression.String(), path)
	return err == nil && matched
}

// RoutePathMatches reports whether a route pattern matches a registered path.
func RoutePathMatches(pattern, path string) bool {
	return routePathMatches(pattern, path)
}

// CompareAPIRoutes applies the three-leg contract to API and INTERNAL rows.
// PAGE routes have their own conformance inventory and are not included here.
func CompareAPIRoutes(contract, registered, openAPI []Route) error {
	filter := func(routes []Route) []Route {
		filtered := make([]Route, 0, len(routes))
		for _, route := range routes {
			if route.Class == API || route.Class == Internal {
				filtered = append(filtered, route)
			}
		}
		return filtered
	}
	return Compare(filter(contract), filter(registered), filter(openAPI), nil)
}

func routeSet(routes []Route) map[string]struct{} {
	set := make(map[string]struct{}, len(routes))
	for _, route := range routes {
		set[routeKey(route)] = struct{}{}
	}
	return set
}

func routeKey(route Route) string {
	path := parameterRE.ReplaceAllString(route.Path, "{}")
	return strings.ToUpper(route.Method) + " " + path
}

// Classify assigns the PART 14 API, PAGE, or INTERNAL class.
func Classify(path string, options Options) Class {
	for _, exact := range options.InternalPaths {
		if path == exact {
			return Internal
		}
	}
	for _, prefix := range options.InternalPrefixes {
		if strings.HasPrefix(path, prefix) {
			return Internal
		}
	}
	if isMetricsPath(path) || isInternalServicePath(path) {
		return Internal
	}
	if strings.HasPrefix(path, "/server/auth/oidc/") && strings.HasSuffix(path, "/backchannel-logout") {
		return API
	}
	if strings.HasPrefix(path, "/api/") || path == "/mcp" {
		return API
	}
	return Page
}

func isInternalServicePath(path string) bool {
	prefixes := []string{
		"/debug", "/server/debug", "/tor/control", "/server/tor/control",
		"/api/debug", "/api/tor/control",
	}
	for _, prefix := range prefixes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	if !strings.HasPrefix(path, "/api/") {
		return false
	}
	parts := strings.SplitN(strings.TrimPrefix(path, "/api/"), "/", 2)
	if len(parts) != 2 {
		return false
	}
	for _, prefix := range []string{"/debug", "/server/debug", "/tor/control", "/server/tor/control"} {
		relative := strings.TrimPrefix(prefix, "/")
		if parts[1] == relative || strings.HasPrefix(parts[1], relative+"/") {
			return true
		}
	}
	return false
}

func isMetricsPath(path string) bool {
	for _, prefix := range []string{"/server/metrics", "/metrics", "/api/metrics"} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	if !strings.HasPrefix(path, "/api/") {
		return false
	}
	parts := strings.SplitN(strings.TrimPrefix(path, "/api/"), "/", 2)
	if len(parts) != 2 {
		return false
	}
	for _, prefix := range []string{"metrics", "server/metrics"} {
		if parts[1] == prefix || strings.HasPrefix(parts[1], prefix+"/") {
			return true
		}
	}
	return false
}

func parseMetadata(meta string) (auth, purpose, summary string) {
	parts := strings.Split(meta, ";")
	labeled := false
	for _, part := range parts {
		lower := strings.ToLower(strings.TrimSpace(part))
		if strings.HasPrefix(lower, "auth:") || strings.HasPrefix(lower, "auth=") || strings.HasPrefix(lower, "purpose:") || strings.HasPrefix(lower, "purpose=") || strings.HasPrefix(lower, "request:") || strings.HasPrefix(lower, "response:") || strings.HasPrefix(lower, "request/response:") || strings.HasPrefix(lower, "request/response=") {
			labeled = true
			break
		}
	}
	if !labeled {
		if len(parts) >= 3 {
			return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(strings.Join(parts[2:], ";"))
		}
		return "", "", ""
	}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		lower := strings.ToLower(part)
		switch {
		case strings.HasPrefix(lower, "auth:") || strings.HasPrefix(lower, "auth="):
			auth = strings.TrimSpace(part[5:])
		case strings.HasPrefix(lower, "purpose:") || strings.HasPrefix(lower, "purpose="):
			purpose = strings.TrimSpace(part[8:])
		case strings.HasPrefix(lower, "request/response:") || strings.HasPrefix(lower, "request/response="):
			summary = strings.TrimSpace(part[len("request/response:"):])
		case strings.HasPrefix(lower, "request:") || strings.HasPrefix(lower, "response:"):
			if summary != "" {
				summary += "; "
			}
			summary += part
		default:
			if purpose == "" {
				purpose = part
			} else if summary == "" {
				summary = part
			}
		}
	}
	return
}

func expandPath(path string, options Options) ([]string, error) {
	if strings.Contains(path, "{api_version}") && strings.TrimSpace(options.APIVersion) == "" {
		return nil, fmt.Errorf("{api_version} needs a configured API version")
	}
	if strings.Contains(path, "{admin_path}") && strings.TrimSpace(options.AdminPath) == "" {
		return nil, fmt.Errorf("{admin_path} needs a configured admin path")
	}
	path = strings.ReplaceAll(path, "{api_version}", strings.Trim(options.APIVersion, "/"))
	path = strings.ReplaceAll(path, "{admin_path}", strings.Trim(options.AdminPath, "/"))
	if strings.Contains(path, "{api_version}") || strings.Contains(path, "{admin_path}") {
		return nil, fmt.Errorf("required path substitution is not configured")
	}
	basePaths := []string{path}
	if strings.Contains(path, "/security/auth/{kind}") {
		basePaths = nil
		for _, kind := range []string{"oidc", "ldap", "saml"} {
			basePaths = append(basePaths, strings.ReplaceAll(path, "{kind}", kind))
		}
	}
	if strings.Contains(path, "{base}") {
		if len(options.ScopeBases) == 0 {
			return nil, fmt.Errorf("{base} needs at least one enabled scope")
		}
		basePaths = nil
		scopes := make([]string, 0, len(options.ScopeBases))
		for scope := range options.ScopeBases {
			scopes = append(scopes, scope)
		}
		sort.Strings(scopes)
		for _, scope := range scopes {
			basePaths = append(basePaths, strings.ReplaceAll(path, "{base}", strings.TrimRight(options.ScopeBases[scope], "/")))
		}
	}
	var result []string
	for _, base := range basePaths {
		variants := []string{base}
		for {
			changed := false
			var next []string
			for _, variant := range variants {
				loc := optionalRE.FindStringSubmatchIndex(variant)
				if loc == nil {
					next = append(next, variant)
					continue
				}
				changed = true
				without := variant[:loc[0]] + variant[loc[1]:]
				with := variant[:loc[0]] + variant[loc[2]:loc[3]] + variant[loc[1]:]
				next = append(next, without, with)
			}
			variants = next
			if !changed {
				break
			}
		}
		result = append(result, variants...)
	}
	for _, expanded := range result {
		if strings.ContainsAny(expanded, "[]") || strings.Contains(expanded, "{base}") {
			return nil, fmt.Errorf("unresolved path placeholder in %q", expanded)
		}
	}
	return result, nil
}

func parseMethods(value string) []string {
	value = strings.ReplaceAll(strings.TrimSpace(value), ",", "/")
	if strings.EqualFold(value, "ALL") {
		return []string{"ALL"}
	}
	var result []string
	for _, method := range strings.Split(value, "/") {
		method = strings.ToUpper(strings.Trim(strings.TrimSpace(method), "`"))
		if methodRE.MatchString(method) {
			result = append(result, method)
		}
	}
	return result
}

func markdownPath(value string) (string, string, bool) {
	value = strings.TrimSpace(value)
	match := pathRE.FindStringSubmatch(value)
	if match == nil {
		return "", "", false
	}
	path := match[1]
	if strings.HasPrefix(path, "/") || strings.HasPrefix(path, "{base}") {
		return path, "", true
	}
	parts := strings.SplitN(path, " ", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	method := strings.ToUpper(parts[0])
	path = strings.TrimSpace(parts[1])
	if !methodRE.MatchString(method) || (!strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "{base}")) {
		return "", "", false
	}
	return path, method, true
}

func tableCells(line string) []string {
	line = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line), "|"), "|")
	parts := strings.Split(line, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func isTableRow(line string) bool { return strings.HasPrefix(strings.TrimSpace(line), "|") }

func isTableSeparator(line string) bool {
	if !isTableRow(line) {
		return false
	}
	for _, cell := range tableCells(line) {
		cell = strings.ReplaceAll(cell, ":", "")
		if len(cell) < 3 || strings.Trim(cell, "-") != "" {
			return false
		}
	}
	return true
}

func headerColumn(headers []string, names ...string) int {
	for i, header := range headers {
		header = strings.ToLower(strings.TrimSpace(strings.Trim(header, "`*_")))
		for _, name := range names {
			if header == name || strings.HasPrefix(header, name+" ") || strings.HasPrefix(header, name+"(") {
				return i
			}
		}
	}
	return -1
}

func introducedAsExample(lines []string, tableStart int) bool {
	for i := tableStart - 1; i >= 0 && i >= tableStart-4; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "|") {
			continue
		}
		lower := strings.ToLower(line)
		return strings.Contains(lower, "illustrative example") || strings.HasPrefix(lower, "example") || strings.HasPrefix(lower, "for example")
	}
	return false
}

func extractCondition(value string) string {
	match := conditionRE.FindStringSubmatch(value)
	if match != nil {
		return match[1]
	}
	match = ideaConditionRE.FindStringSubmatch(value)
	if match != nil {
		return match[1]
	}
	return ""
}

func uniqueSorted(routes []Route) []Route {
	seen := make(map[string]bool, len(routes))
	result := make([]Route, 0, len(routes))
	for _, route := range routes {
		key := route.Method + " " + route.Path + " " + string(route.Class)
		if !seen[key] {
			seen[key] = true
			result = append(result, route)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Path == result[j].Path {
			return result[i].Method < result[j].Method
		}
		return result[i].Path < result[j].Path
	})
	return result
}
