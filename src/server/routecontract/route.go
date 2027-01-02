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
	Method           string
	Path             string
	OperationID      string
	Class            Class
	Prefix           bool
	Optional         bool
	Condition        string
	Auth             string
	Purpose          string
	Summary          string
	PairedAPI        string
	Listed           bool
	Internal         bool
	WebSocketUpgrade bool
	MountedWhen      string
	AlwaysMount      bool
	Request          any
	Response         any
	ResponseStatus   int
	Primary          string
	Message          string
	Binary           string
	Handler          http.HandlerFunc
	Page             *PageMetadata
	RenderedPage     bool
	InventoryOnly    bool

	mountRouter  httpRouteMount
	mountPattern string
	mountHandler http.Handler
	mountOnly    bool
}

// ResponseContract contains the successful response metadata attached when a
// production route is registered.
type ResponseContract struct {
	Response       any
	ResponseStatus int
	Primary        string
	Message        string
	Binary         string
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
	methodRE         = regexp.MustCompile(`(?i)^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$`)
	templateMethodRE = regexp.MustCompile(`(?i)^(GET|POST|PUT|PATCH|DELETE|ALL)$`)
	protocolMethodRE = regexp.MustCompile(`^[A-Z]+$`)
	pathRE           = regexp.MustCompile("^`([^`]+)`$")
	embeddedRouteRE  = regexp.MustCompile("(?i)reset(?: is|:)\\s+`(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\\s+([^`]+)`")
	ideaRE           = regexp.MustCompile(`^\s*[-*]\s*([A-Z]+)\s+(\S+?)\s*:\s*(.*?)\s*$`)
	optionalRE       = regexp.MustCompile(`\[(/[^\]]+)\]`)
	conditionRE      = regexp.MustCompile(`(?i)when\s+([a-z][a-z0-9_]*(?:\.[a-z0-9_.-]+)+)`)
	mountedWhenRE    = regexp.MustCompile("(?i)x-mounted-when\\s*[:=]\\s*`?([^`|;,\\s]+)")
	unlistedRE       = regexp.MustCompile(`(?i)x-listed\s*[:=]\s*false\b`)
	pairedRouteRE    = regexp.MustCompile("(?i)\\b`?(GET|POST|PUT|PATCH|DELETE)`?(?:\\s*\\([^)]*\\))?(?:\\s+or\\s+`?(GET|POST|PUT|PATCH|DELETE)`?(?:\\s*\\([^)]*\\))?)?\\s+`?(/api/[^`\\s;,)]+)")
	ideaConditionRE  = regexp.MustCompile(`(?i)` + "`?" + `([a-z][a-z0-9_]*)` + "`?" + `\s+is declared in IDEA\.md`)
	parameterRE      = regexp.MustCompile(`\{[^}]+\}`)
	pageValuesRE     = regexp.MustCompile(`(?i)\{page\}\s+is\s+([^.;:]+)`)
	pageValueSplitRE = regexp.MustCompile(`(?i),\s*|\s+or\s+|\s+and\s+`)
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
	inFence, optionalSection := false, false
	inWebRoutes, pageInventorySection, serverFrontendRouteSection := false, false, false
	methodColumn, pathColumn, webActionColumn, descriptionColumn := -1, -1, -1, -1
	pairedAPIColumn := -1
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
			if strings.HasPrefix(line, "## ") {
				title := strings.TrimSpace(strings.TrimPrefix(line, "## "))
				inWebRoutes = strings.EqualFold(title, "Web Routes")
				pageInventorySection = false
				serverFrontendRouteSection = false
			} else {
				title := strings.TrimSpace(strings.TrimLeft(line, "#"))
				if strings.EqualFold(title, "Required Admin Pages") {
					inWebRoutes = true
				}
				if strings.EqualFold(title, "/server/ Frontend Routes") {
					inWebRoutes = true
					serverFrontendRouteSection = true
				}
				pageInventorySection = serverFrontendRouteSection || inWebRoutes && isPageInventoryHeading(line)
			}
			methodColumn, pathColumn, webActionColumn, descriptionColumn, pairedAPIColumn = -1, -1, -1, -1, -1
		}
		if !isTableRow(line) {
			continue
		}
		if isTableSeparator(line) {
			continue
		}
		if i+1 < len(lines) && isTableSeparator(strings.TrimSpace(lines[i+1])) {
			if introducedAsExample(lines, i) {
				methodColumn, pathColumn, webActionColumn, descriptionColumn, pairedAPIColumn = -1, -1, -1, -1, -1
				continue
			}
			header := tableCells(line)
			methodColumn = headerColumn(header, "method", "methods")
			pathColumn = headerColumn(header, "endpoint", "path", "route")
			webActionColumn = headerColumn(header, "web action", "page action")
			descriptionColumn = headerColumn(header, "description", "purpose")
			pairedAPIColumn = headerColumn(header, "paired api route")
			if webActionColumn >= 0 {
				if pairedAPIColumn < 0 {
					return nil, fmt.Errorf("AI.md line %d web-action inventory requires a Paired API route column", i+1)
				}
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
			return nil, fmt.Errorf("AI.md line %d route table row has too few cells", i+1)
		}
		path, endpointMethod, ok := markdownPath(cells[pathColumn])
		if !ok {
			return nil, fmt.Errorf("AI.md line %d route path cell must be one backticked path", i+1)
		}
		path = strings.SplitN(strings.SplitN(path, "?", 2)[0], "#", 2)[0]
		if path == "" {
			continue
		}
		description := routeDescription(cells, descriptionColumn, pathColumn, methodColumn)
		webSocketUpgrade := strings.Contains(strings.ToLower(strings.Join(cells, " ")), "websocket upgrade")
		if pageInventorySection && !serverFrontendRouteSection && methodColumn < 0 && webActionColumn < 0 && !descriptionIsRenderedPage(description) && len(pageDescriptionMethods(description)) == 0 {
			continue
		}
		if looksLikeFilesystemPath(path) {
			continue
		}
		if methodColumn < 0 && webActionColumn < 0 && endpointMethod != "" {
			return nil, fmt.Errorf("AI.md line %d methodless page route must not include a method in the path cell", i+1)
		}
		rowMethods := []string{"GET"}
		if methodColumn >= 0 {
			parsedMethods, parseErr := parseTemplateMethods(cells[methodColumn])
			if parseErr != nil {
				return nil, fmt.Errorf("AI.md line %d method cell: %w", i+1, parseErr)
			}
			rowMethods = parsedMethods
		} else if webActionColumn >= 0 {
			if endpointMethod == "" {
				return nil, fmt.Errorf("AI.md line %d web-action path must include an explicit method", i+1)
			}
			rowMethods = []string{endpointMethod}
		} else if pageInventorySection {
			if restricted := pageDescriptionMethods(description); len(restricted) > 0 {
				rowMethods = restricted
			}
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
				return nil, fmt.Errorf("AI.md line %d method ALL is valid only for a path ending in /*", i+1)
			}
			paths, err := expandPath(path, options)
			if err != nil {
				return nil, fmt.Errorf("AI.md line %d path %q: %w", i+1, path, err)
			}
			paths = expandFinitePageValues(paths, description)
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
				pairedAPI := ""
				if webActionColumn >= 0 && pairedAPIColumn >= 0 && pairedAPIColumn < len(cells) {
					pairedAPI = parsePairedAPIRoute(cells[pairedAPIColumn], options)
					if pairedAPI == "" {
						return nil, fmt.Errorf("AI.md line %d web action requires one explicit paired API route", i+1)
					}
				}
				routes = append(routes, Route{Method: method, Path: expanded, Class: class, Prefix: prefix, Optional: conditional, Condition: routeCondition, Auth: auth, Listed: routeListedInText(class, auth, strings.Join(cells, " ")), PairedAPI: pairedAPI, RenderedPage: renderedPage, InventoryOnly: pageInventorySection && methodColumn < 0 && webActionColumn < 0, WebSocketUpgrade: webSocketUpgrade})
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

func parsePairedAPIRoute(value string, options Options) string {
	trimmed := strings.TrimSpace(value)
	if strings.EqualFold(trimmed, "N/A") || strings.HasPrefix(strings.ToLower(trimmed), "none:") || (len(trimmed) > 4 && strings.EqualFold(trimmed[:4], "N/A ") && strings.HasPrefix(strings.TrimSpace(trimmed[4:]), "(")) {
		return "N/A"
	}
	path, method, ok := markdownPath(value)
	if ok && method != "" && strings.HasPrefix(path, "/api/") {
		paths, err := expandPath(path, options)
		if err == nil && len(paths) > 0 {
			routes := make([]string, 0, len(paths))
			for _, expanded := range paths {
				routes = append(routes, strings.ToUpper(method)+" "+expanded)
			}
			return strings.Join(routes, "; ")
		}
	}
	var routes []string
	seen := make(map[string]struct{})
	for _, match := range pairedRouteRE.FindAllStringSubmatch(value, -1) {
		paths, err := expandPath(match[3], options)
		if err != nil || len(paths) == 0 {
			return ""
		}
		methods := []string{strings.ToUpper(match[1])}
		if match[2] != "" {
			methods = append(methods, strings.ToUpper(match[2]))
		}
		for _, expanded := range paths {
			for _, method := range methods {
				route := method + " " + expanded
				if _, exists := seen[route]; exists {
					continue
				}
				seen[route] = struct{}{}
				routes = append(routes, route)
			}
		}
	}
	return strings.Join(routes, "; ")
}

func descriptionIsRenderedPage(value string) bool {
	description := strings.ToLower(value)
	if description == "logout" || strings.HasPrefix(description, "logout ") {
		return false
	}
	for _, marker := range []string{"health check", "redirect", "assertion consumer service", "metadata xml", "protocol endpoint", "single logout", "attachment", "not a page", "download", "serve generated", "export file"} {
		if strings.Contains(description, marker) {
			return false
		}
	}
	return true
}

func pageDescriptionMethods(value string) []string {
	description := strings.ToLower(value)
	if strings.Contains(description, "post only") {
		return []string{http.MethodPost}
	}
	if strings.Contains(description, "get only") {
		return []string{http.MethodGet}
	}
	if strings.Contains(description, "put only") {
		return []string{http.MethodPut}
	}
	if strings.Contains(description, "delete only") {
		return []string{http.MethodDelete}
	}
	if strings.Contains(description, "patch only") {
		return []string{http.MethodPatch}
	}
	return nil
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
		return "any OIDC, LDAP, or SAML provider enabled"
	case strings.Contains(path, "/server/auth/oidc/"):
		return "OIDC provider {provider} enabled"
	case strings.HasSuffix(path, "/server/auth/ldap"):
		return "at least one LDAP provider enabled"
	case strings.Contains(path, "/server/auth/ldap/"):
		return "LDAP provider {provider} enabled"
	case strings.HasSuffix(path, "/server/auth/saml"):
		return "at least one SAML provider enabled"
	case strings.Contains(path, "/server/auth/saml/"):
		return "SAML provider {provider} enabled"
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
		details := match[3]
		auth, purpose, summary := parseMetadata(details)
		if auth == "" || purpose == "" || summary == "" {
			return nil, fmt.Errorf("IDEA.md line %d must include auth, purpose, and request/response summary", i+1)
		}
		condition := extractCondition(details)
		if condition != "" && options.EnabledOptional != nil && !options.EnabledOptional[condition] {
			continue
		}
		if !protocolMethodRE.MatchString(match[1]) {
			return nil, fmt.Errorf("IDEA.md line %d method %q must contain only uppercase ASCII letters", i+1, match[1])
		}
		paths, err := expandPath(path, options)
		if err != nil {
			return nil, fmt.Errorf("IDEA.md line %d path %q: %w", i+1, path, err)
		}
		for _, expanded := range paths {
			class := Classify(expanded, options)
			routes = append(routes, Route{Method: strings.ToUpper(match[1]), Path: expanded, Class: class, Optional: condition != "", Condition: condition, Auth: auth, Listed: routeListedInText(class, auth, details), Purpose: purpose, Summary: summary})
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
	pathColumn, methodColumn, kindColumn, authColumn, purposeColumn, fieldsColumn, pairedAPIColumn, mountedWhenColumn := -1, -1, -1, -1, -1, -1, -1, -1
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
			kindColumn = headerColumn(header, "page or action")
			authColumn = headerColumn(header, "auth")
			purposeColumn = headerColumn(header, "purpose")
			fieldsColumn = headerColumn(header, "form fields")
			pairedAPIColumn = headerColumn(header, "paired api route")
			mountedWhenColumn = headerColumn(header, "x-mounted-when")
			if pathColumn < 0 || methodColumn < 0 || kindColumn < 0 || authColumn < 0 || purposeColumn < 0 || fieldsColumn < 0 || pairedAPIColumn < 0 {
				return nil, fmt.Errorf("IDEA.md line %d page route table requires Path, Method, Page or action, Auth, Purpose, Form fields, and Paired API route columns", i+1)
			}
			continue
		}
		if pathColumn < 0 {
			continue
		}
		cells := tableCells(line)
		maxColumn := maxInt(pathColumn, methodColumn, kindColumn, authColumn, purposeColumn, fieldsColumn, pairedAPIColumn)
		if mountedWhenColumn > maxColumn {
			maxColumn = mountedWhenColumn
		}
		if len(cells) <= maxColumn {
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
		kind := strings.TrimSpace(cells[kindColumn])
		auth := strings.TrimSpace(cells[authColumn])
		purpose := strings.TrimSpace(cells[purposeColumn])
		fields := strings.TrimSpace(cells[fieldsColumn])
		pairedAPI := parsePairedAPIRoute(cells[pairedAPIColumn], options)
		if auth == "" || purpose == "" || fields == "" {
			return nil, fmt.Errorf("IDEA.md line %d page route requires Auth, Purpose, and Form fields values", i+1)
		}
		if kind == "" {
			return nil, fmt.Errorf("IDEA.md line %d page route requires a Page or action label", i+1)
		}
		if methods[0] != http.MethodGet && methods[0] != http.MethodPost {
			return nil, fmt.Errorf("IDEA.md line %d page route method must be GET or POST", i+1)
		}
		if methods[0] != http.MethodGet && (pairedAPI == "" || strings.EqualFold(pairedAPI, "N/A")) {
			return nil, fmt.Errorf("IDEA.md line %d page action requires a paired API route", i+1)
		}
		if methods[0] == http.MethodGet && strings.TrimSpace(cells[pairedAPIColumn]) != "N/A" {
			return nil, fmt.Errorf("IDEA.md line %d page route Paired API route must be N/A", i+1)
		}
		if methods[0] == http.MethodGet {
			pairedAPI = ""
		}
		condition := extractCondition(strings.Join(cells, " "))
		if mountedWhenColumn >= 0 {
			condition = strings.Trim(strings.TrimSpace(cells[mountedWhenColumn]), "`")
			if strings.EqualFold(condition, "N/A") {
				condition = ""
			}
		}
		if condition != "" && options.EnabledOptional != nil && !options.EnabledOptional[condition] {
			continue
		}
		if strings.Contains(strings.ToLower(strings.Join(cells, " ")), "only when `server.features.billing.enabled` is true") && (options.EnabledOptional == nil || !options.EnabledOptional["server.features.billing.enabled"]) {
			continue
		}
		if strings.Contains(strings.ToLower(strings.Join(cells, " ")), "only when idea.md defines organization billing") {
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
			routes = append(routes, Route{Method: methods[0], Path: expanded, Class: Page, Optional: condition != "", Condition: condition, Auth: auth, Purpose: purpose, PairedAPI: pairedAPI, RenderedPage: methods[0] == http.MethodGet && descriptionIsRenderedPage(kind+" "+purpose)})
		}
	}
	if pathColumn < 0 {
		return nil, fmt.Errorf("IDEA.md page route inventory has no complete Path, Method, Page or action, Auth, Purpose, Form fields, and Paired API route table")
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
// OpenAPI, INTERNAL, and rendered-page routes against their complete
// inventories. Registered routes and page-registry entries must be declared.
func Compare(contract, registered, openAPI, pageRegistry []Route) error {
	contract = ExpandGETRoutesWithHEAD(contract)
	contractSet := routeSet(contract)
	registeredSet := routeSet(registered)
	openAPISet := routeSet(openAPI)
	pageSet := routeSet(pageRegistry)

	var problems []string
	for _, route := range contract {
		key := routeKey(route)
		if route.PairedAPI != "" {
			for _, pairedRoute := range strings.Split(route.PairedAPI, "; ") {
				if strings.EqualFold(strings.TrimSpace(pairedRoute), "N/A") {
					continue
				}
				parts := strings.SplitN(pairedRoute, " ", 2)
				pairedFound := false
				if len(parts) == 2 {
					paired := Route{Method: parts[0], Path: parts[1], Class: API}
					for _, candidate := range append(append([]Route(nil), contract...), registered...) {
						if candidate.Class == API && strings.EqualFold(candidate.Method, paired.Method) && (routePathMatches(candidate.Path, paired.Path) || routePathMatches(paired.Path, candidate.Path)) {
							pairedFound = true
							break
						}
					}
				}
				if !pairedFound {
					problems = append(problems, fmt.Sprintf("%s pairs with %s, which is missing from the API route inventory or router", key, pairedRoute))
				}
			}
		}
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
					if isDeclaredWebSocketHead(mounted, contract) {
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
		if isConventionalStaticFileRoute(route.Path) {
			continue
		}
		if isDeclaredWebSocketHead(route, contract) {
			continue
		}
		if _, ok := contractSet[key]; !ok && !containsEquivalentRoute(route, contract) {
			problems = append(problems, fmt.Sprintf("%s is registered but missing from the AI.md/IDEA.md route contract", key))
		}
	}
	for _, route := range pageRegistry {
		key := routeKey(route)
		if _, ok := contractSet[key]; !ok && !containsEquivalentRoute(route, contract) {
			problems = append(problems, fmt.Sprintf("%s is in the page registry but missing from the AI.md/IDEA.md route contract", key))
		}
		if _, ok := registeredSet[key]; !ok && !containsEquivalentRoute(route, registered) {
			problems = append(problems, fmt.Sprintf("%s is in the page registry but missing from the router", key))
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

// isConventionalStaticFileRoute identifies the file-serving paths that PART 14
// explicitly keeps outside its route-drift inventory.
func isConventionalStaticFileRoute(path string) bool {
	if strings.HasPrefix(path, "/static/") {
		return true
	}
	switch path {
	case "/robots.txt", "/favicon.ico", "/manifest.json", "/sw.js", "/feed.xml", "/rss.xml", "/sitemap.xml", "/llms.txt", "/.well-known/security.txt", "/.well-known/llms.txt":
		return true
	default:
		return false
	}
}

// ExpandGETRoutesWithHEAD adds the implicit HEAD contract for each GET route.
func ExpandGETRoutesWithHEAD(routes []Route) []Route {
	result := append([]Route(nil), routes...)
	keys := routeSet(routes)
	for _, route := range routes {
		if route.Method != http.MethodGet || route.Prefix || route.WebSocketUpgrade {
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

func isDeclaredWebSocketHead(route Route, contract []Route) bool {
	if route.Method != http.MethodHead {
		return false
	}
	for _, declared := range contract {
		if declared.Method == http.MethodGet && declared.WebSocketUpgrade && (routePathMatches(declared.Path, route.Path) || routePathMatches(route.Path, declared.Path)) {
			return true
		}
	}
	return false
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
			parameter := strings.TrimSuffix(strings.TrimPrefix(parameters[i], "{"), "}")
			_, constraint, constrained := strings.Cut(parameter, ":")
			if constrained && constraint != "" {
				expression.WriteString("(?:" + constraint + ")")
			} else {
				expression.WriteString(`[^/]+`)
			}
		}
	}
	expression.WriteByte('$')
	matched, err := regexp.MatchString(expression.String(), path)
	return err == nil && matched
}

func expandFinitePageValues(paths []string, description string) []string {
	match := pageValuesRE.FindStringSubmatch(description)
	if len(match) != 2 {
		return paths
	}
	valuesText := strings.SplitN(match[1], "(", 2)[0]
	parts := pageValueSplitRE.Split(valuesText, -1)
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		value := strings.Trim(strings.TrimSpace(part), "`\"'")
		if value != "" {
			values = append(values, value)
		}
	}
	if len(values) == 0 {
		return paths
	}
	var expanded []string
	for _, path := range paths {
		if !strings.Contains(path, "{page}") {
			expanded = append(expanded, path)
			continue
		}
		for _, value := range values {
			expanded = append(expanded, strings.ReplaceAll(path, "{page}", value))
		}
	}
	return expanded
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

func parseTemplateMethods(value string) ([]string, error) {
	methods := parseMethods(value)
	if len(methods) == 0 {
		return nil, fmt.Errorf("must list one or more explicit HTTP methods")
	}
	for _, method := range methods {
		if !templateMethodRE.MatchString(method) {
			return nil, fmt.Errorf("method %q is not allowed in an AI.md template route table", method)
		}
	}
	return methods, nil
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
		lower = strings.TrimSpace(strings.TrimLeft(lower, "#"))
		return strings.HasPrefix(lower, "example") || strings.Contains(lower, "illustrative example")
	}
	return false
}

func extractCondition(value string) string {
	if match := mountedWhenRE.FindStringSubmatch(value); match != nil {
		return strings.Trim(match[1], "`\"'")
	}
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

func routeListedInText(class Class, auth, details string) bool {
	return routeListed(class, auth) && !unlistedRE.MatchString(details)
}

func uniqueSorted(routes []Route) []Route {
	seen := make(map[string]int, len(routes))
	result := make([]Route, 0, len(routes))
	for _, route := range routes {
		key := route.Method + " " + route.Path + " " + string(route.Class)
		if index, exists := seen[key]; exists {
			if result[index].PairedAPI == "" {
				result[index].PairedAPI = route.PairedAPI
			}
			if result[index].RenderedPage != route.RenderedPage {
				result[index].RenderedPage = result[index].RenderedPage || route.RenderedPage
			}
			result[index].InventoryOnly = result[index].InventoryOnly && route.InventoryOnly
		} else {
			seen[key] = len(result)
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
