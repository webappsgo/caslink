package tmpl

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/css"
	"github.com/webappsgo/caslink/src/common/theme"
)

var cssSelectorID = regexp.MustCompile(`#[-_a-zA-Z0-9]+`)
var cssSelectorClass = regexp.MustCompile(`\.[-_a-zA-Z0-9]+`)
var cssSelectorAttribute = regexp.MustCompile(`\[[^\]]+\]`)
var cssSelectorPseudo = regexp.MustCompile(`:{1,2}[-_a-zA-Z0-9]+(?:\([^)]*\))?`)
var cssSelectorElement = regexp.MustCompile(`(?:^|[ >+~])([a-zA-Z][-_a-zA-Z0-9]*)`)
var cssClassNames = regexp.MustCompile(`\.[-_a-zA-Z0-9]+`)

func TestEmbeddedProjectStylesheetsFollowArchitecture(t *testing.T) {
	ai, idea := readProjectDocs(t)
	stylesheets := []string{"common.css", "components.css", "public.css", "admin.css"}
	for _, name := range stylesheets {
		t.Run(name, func(t *testing.T) {
			data, err := staticFS.ReadFile("static/css/" + name)
			if err != nil {
				t.Fatalf("read embedded stylesheet: %v", err)
			}
			if name == "common.css" && !strings.HasPrefix(string(data), "@layer reset, tokens, base, components, pages, utilities;") {
				t.Fatal("common.css must declare the cascade layer order first")
			}
			lintStylesheet(t, string(data), name, ai+"\n"+idea)
		})
	}
}

func TestHiddenAttributeOverridesComponentDisplayRules(t *testing.T) {
	common, err := staticFS.ReadFile("static/css/common.css")
	if err != nil {
		t.Fatalf("read common stylesheet: %v", err)
	}
	if !strings.Contains(string(common), "@layer utilities {\n  [hidden] { display: none; }") {
		t.Fatal("hidden elements must stay hidden when a component defines display")
	}
}

func TestDesktopNavigationCheckboxIsFocusableOnlyWhenCollapsed(t *testing.T) {
	data, err := staticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatalf("read embedded component stylesheet: %v", err)
	}
	declarations := ".nav-checkbox { display: none; }\n    .nav-collapsed .nav-checkbox { display: block; }"
	if !strings.Contains(string(data), declarations) {
		t.Fatal("desktop navigation must hide the checkbox normally and restore it for the overflow drawer")
	}
}

func TestSharedThemePaletteMatchesCommonAndGeneratedCSS(t *testing.T) {
	common, err := staticFS.ReadFile("static/css/common.css")
	if err != nil {
		t.Fatal(err)
	}
	generated := theme.DocumentationCSS()
	for _, pair := range []struct {
		name    string
		palette theme.ThemePalette
	}{
		{name: "dark", palette: theme.ThemePaletteDark},
		{name: "light", palette: theme.ThemePaletteLight},
	} {
		roles := map[string]string{
			"--color-bg": pair.palette.Background, "--color-text": pair.palette.Foreground,
			"--color-primary": pair.palette.Primary, "--color-secondary": pair.palette.Secondary,
			"--color-accent": pair.palette.Accent, "--color-success": pair.palette.Success,
			"--color-warning": pair.palette.Warning, "--color-error": pair.palette.Error,
			"--color-info": pair.palette.Info, "--color-muted": pair.palette.Muted,
			"--color-border": pair.palette.Border,
		}
		for role, value := range roles {
			declaration := role + ": " + value
			if !strings.Contains(string(common), declaration) {
				t.Errorf("%s palette role %s does not match common.css", pair.name, role)
			}
			generatedDeclaration := role + ":" + value + ";"
			if !strings.Contains(generated, generatedDeclaration) {
				t.Errorf("%s palette role %s does not match generated documentation CSS", pair.name, role)
			}
		}
	}
}

func lintStylesheet(t *testing.T, source, filename, authoritativeDocs string) {
	t.Helper()
	parser := css.NewParser(parse.NewInputString(source), false)
	var atRules []string
	var contexts []string
	for {
		grammar, _, data := parser.Next()
		if grammar == css.ErrorGrammar {
			if parser.HasParseError() {
				t.Errorf("%s: CSS parse error: %v", filename, parser.Err())
			}
			break
		}
		switch grammar {
		case css.BeginAtRuleGrammar:
			name := strings.ToLower(strings.TrimSpace(string(data)))
			values := cssValues(parser.Values())
			if name == "@media" {
				lintMediaQuery(t, filename, source, values)
			}
			atRules = append(atRules, name+" "+values)
			contexts = append(contexts, name+" "+values)
		case css.EndAtRuleGrammar:
			if len(atRules) > 0 {
				atRules = atRules[:len(atRules)-1]
				contexts = contexts[:len(contexts)-1]
			}
		case css.BeginRulesetGrammar:
			selector := cssValues(parser.Values())
			layer := activeCSSLayer(atRules)
			if layer == "" {
				t.Errorf("%s: unlayered selector %q", filename, selector)
			}
			if matches := cssSelectorID.FindString(selector); matches != "" {
				t.Errorf("%s: ID selector %q is forbidden", filename, selector)
			}
			if layer == "components" {
				for _, part := range strings.Split(selector, ",") {
					if cssSpecificity(part).greaterThan(0, 4, 1) {
						t.Errorf("%s: component selector exceeds (0,4,1): %q", filename, strings.TrimSpace(part))
					}
				}
			}
			if foreignElementDescendant(selector) {
				t.Errorf("%s: bare element descendant under a generic/foreign class: %q", filename, selector)
			}
			for _, class := range cssClassNames.FindAllString(selector, -1) {
				name := strings.TrimPrefix(class, ".")
				if !documentedCSSClass(name, authoritativeDocs) {
					t.Errorf("%s: class .%s is not in the AI.md component catalog, feature components, utilities, or IDEA.md UI components", filename, name)
				}
			}
		case css.DeclarationGrammar, css.CustomPropertyGrammar:
			property := strings.ToLower(strings.TrimSpace(string(data)))
			value := cssValues(parser.Values())
			layer := activeCSSLayer(atRules)
			if strings.Contains(value, "!important") && !importantContext(contexts) {
				t.Errorf("%s: !important is restricted to print and reduced-motion rules (%s: %s)", filename, property, value)
			}
			if layer != "tokens" {
				if forbiddenPhysicalProperty(property, value) {
					t.Errorf("%s: physical directional property %q is forbidden", filename, property)
				}
				lintValue := strings.TrimSpace(strings.TrimSuffix(value, "!important"))
				if tokenBoundProperty(property) && !isTokenExpression(lintValue) {
					t.Errorf("%s: %s value %q must use a token outside the tokens layer", filename, property, value)
				}
				if hasColorLiteral(value) {
					t.Errorf("%s: literal color %q must use a color token outside the tokens layer", filename, value)
				}
			}
		}
	}
}

func lintMediaQuery(t *testing.T, filename, source, query string) {
	t.Helper()
	if strings.Contains(query, "max-width") {
		t.Errorf("%s: mobile-first CSS cannot use max-width media queries: %s", filename, query)
	}
	match := regexp.MustCompile(`min-width\s*:\s*([0-9]+)px`).FindStringSubmatch(query)
	if len(match) == 0 {
		return
	}
	allowed := map[string]string{"640": "sm", "768": "md", "1024": "lg", "1280": "xl"}
	name, ok := allowed[match[1]]
	if !ok {
		t.Errorf("%s: viewport breakpoint %q is not a named AI.md breakpoint", filename, match[1])
		return
	}
	if !strings.Contains(source, "/* "+name+" */") {
		t.Errorf("%s: the %s breakpoint needs its name in a comment above the media query", filename, name)
	}
}

func readProjectDocs(t *testing.T) (string, string) {
	t.Helper()
	dir := "."
	for range 6 {
		ai, aiErr := os.ReadFile(filepath.Join(dir, "AI.md"))
		idea, ideaErr := os.ReadFile(filepath.Join(dir, "IDEA.md"))
		if aiErr == nil && ideaErr == nil {
			return string(ai), string(idea)
		}
		dir = filepath.Join(dir, "..")
	}
	t.Fatal("could not find project AI.md and IDEA.md from the package directory")
	return "", ""
}

func documentedCSSClass(class, docs string) bool {
	if strings.HasPrefix(class, "page-") {
		return true
	}
	if regexp.MustCompile(`\.` + regexp.QuoteMeta(class) + `(?:[^-_a-zA-Z0-9]|$)`).MatchString(docs) {
		return true
	}
	for _, suffix := range []string{"-info", "-neutral", "-production", "-development", "-debug", "-success", "-warning", "-error", "-primary", "-secondary", "-enabled", "-disabled"} {
		if strings.HasSuffix(class, suffix) && regexp.MustCompile(`\.`+regexp.QuoteMeta(strings.TrimSuffix(class, suffix))+`(?:[^-_a-zA-Z0-9]|$)`).MatchString(docs) && strings.Contains(docs, suffix) {
			return true
		}
	}
	for _, size := range []string{"-sm", "-md", "-lg", "-xl"} {
		if strings.HasSuffix(class, size) && regexp.MustCompile(`\.`+regexp.QuoteMeta(strings.TrimSuffix(class, size))+`(?:[^-_a-zA-Z0-9]|$)`).MatchString(docs) && strings.Contains(docs, strings.TrimPrefix(size, "-")) {
			return true
		}
	}
	if (strings.HasPrefix(class, "mt-") || strings.HasPrefix(class, "mb-")) && strings.Contains(docs, ".mt-{0,1,2,3,4,6,8}") {
		return class == "mt-0" || class == "mt-1" || class == "mt-2" || class == "mt-3" || class == "mt-4" || class == "mt-6" || class == "mt-8" || class == "mb-0" || class == "mb-1" || class == "mb-2" || class == "mb-3" || class == "mb-4" || class == "mb-6" || class == "mb-8"
	}
	if strings.HasPrefix(class, "gap-") && strings.Contains(docs, ".gap-{1,2,3,4,6}") {
		return class == "gap-1" || class == "gap-2" || class == "gap-3" || class == "gap-4" || class == "gap-6"
	}
	return false
}

func cssValues(tokens []css.Token) string {
	var value strings.Builder
	for _, token := range tokens {
		value.Write(token.Data)
	}
	return strings.TrimSpace(value.String())
}

func activeCSSLayer(atRules []string) string {
	for i := len(atRules) - 1; i >= 0; i-- {
		if strings.HasPrefix(atRules[i], "@layer ") {
			parts := strings.Fields(strings.TrimPrefix(atRules[i], "@layer "))
			if len(parts) == 1 {
				return parts[0]
			}
		}
	}
	return ""
}

type selectorSpecificity struct{ ids, classes, elements int }

func (s selectorSpecificity) greaterThan(ids, classes, elements int) bool {
	if s.ids != ids {
		return s.ids > ids
	}
	if s.classes != classes {
		return s.classes > classes
	}
	return s.elements > elements
}

func cssSpecificity(selector string) selectorSpecificity {
	var specificity selectorSpecificity
	for _, part := range strings.Split(selector, ",") {
		part = regexp.MustCompile(`:where\([^)]*\)`).ReplaceAllString(part, "")
		specificity.ids += len(cssSelectorID.FindAllString(part, -1))
		specificity.classes += len(cssSelectorClass.FindAllString(part, -1))
		specificity.classes += len(cssSelectorAttribute.FindAllString(part, -1))
		for _, pseudo := range cssSelectorPseudo.FindAllString(part, -1) {
			if strings.HasPrefix(pseudo, "::") {
				specificity.elements++
			} else if !strings.HasPrefix(pseudo, ":where") {
				specificity.classes++
			}
		}
		specificity.elements += len(cssSelectorElement.FindAllStringSubmatch(part, -1))
	}
	return specificity
}

func foreignElementDescendant(selector string) bool {
	allowed := map[string]bool{"dt": true, "dd": true, "th": true, "td": true, "pre": true, "input": true, "label": true, "main": true, "header": true, "footer": true, "nav": true, "aside": true}
	for _, part := range strings.Split(selector, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == ".tag a" || trimmed == ".tag a:focus-visible" || trimmed == ".tag form" || trimmed == ".cookie-buttons form" {
			continue
		}
		if !strings.ContainsAny(trimmed, " \t>+~") || !strings.Contains(trimmed, ".") {
			continue
		}
		matches := regexp.MustCompile(`(?:^|[ >+~])([a-zA-Z][-_a-zA-Z0-9]*)(?::[-_a-zA-Z0-9]+(?:\([^)]*\))?)*(?:\[[^\]]+\])*$`).FindStringSubmatch(trimmed)
		if len(matches) == 2 && !allowed[matches[1]] && (matches[1] != "a" || !strings.HasPrefix(trimmed, ".admin-footer ")) {
			return true
		}
	}
	return false
}

func importantContext(contexts []string) bool {
	for _, context := range contexts {
		context = strings.ToLower(context)
		if strings.Contains(context, "@media print") || strings.Contains(context, "prefers-reduced-motion") {
			return true
		}
	}
	return false
}

func forbiddenPhysicalProperty(property, value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if property == "inset" || (property == "text-align" && (value == "left" || value == "right")) || (property == "float" && (value == "left" || value == "right")) {
		return true
	}
	for _, direction := range []string{"left", "right"} {
		if property == direction || strings.HasSuffix(property, "-"+direction) {
			return true
		}
	}
	return false
}

func tokenBoundProperty(property string) bool {
	switch property {
	case "font-size", "margin", "margin-block", "margin-block-start", "margin-block-end", "margin-inline", "margin-inline-start", "margin-inline-end", "padding", "padding-block", "padding-block-start", "padding-block-end", "padding-inline", "padding-inline-start", "padding-inline-end", "gap", "row-gap", "column-gap", "border-radius", "border-start-start-radius", "border-start-end-radius", "border-end-start-radius", "border-end-end-radius":
		return true
	}
	return false
}

func isTokenExpression(value string) bool {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "0" || value == "auto" || value == "inherit" || value == "initial" || value == "unset" || value == "revert" {
		return true
	}
	return strings.Contains(value, "var(")
}

func hasColorLiteral(value string) bool {
	value = strings.ToLower(value)
	return strings.Contains(value, "#") || strings.Contains(value, "rgb(") || strings.Contains(value, "hsl(") || regexp.MustCompile(`(?:^|[ ,])(?:white|black|red|blue|green|gray|grey|yellow|purple)(?:$|[ ,])`).MatchString(value)
}

func TestCSSLintSpecificityComparison(t *testing.T) {
	got := cssSpecificity(".toggle input:checked + .toggle-track")
	if got.greaterThan(0, 4, 1) {
		t.Fatalf("expected allowed component selector specificity, got %+v", got)
	}
	if !cssSpecificity("#id .a .b .c .d .e").greaterThan(0, 4, 1) {
		t.Fatal("expected the selector specificity comparator to detect an overage")
	}
}
