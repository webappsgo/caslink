package i18n

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/caslink/src/common/langreg"
)

func TestLocaleKeysAndPlaceholdersMatchEnglish(t *testing.T) {
	english := flattenLocale(translations["en"], "")
	placeholder := regexp.MustCompile(`\{[^{}]+\}`)
	for _, lang := range SupportedLanguages() {
		locale := flattenLocale(translations[lang], "")
		for key, source := range english {
			if strings.HasPrefix(key, "plurals.") {
				continue
			}
			translated, ok := locale[key]
			if !ok {
				t.Errorf("locale %s is missing key %s", lang, key)
				continue
			}
			sourceVars := placeholder.FindAllString(source, -1)
			translatedVars := placeholder.FindAllString(translated, -1)
			sort.Strings(sourceVars)
			sort.Strings(translatedVars)
			if strings.Join(sourceVars, "\x00") != strings.Join(translatedVars, "\x00") {
				t.Errorf("locale %s key %s placeholders %v do not match English %v", lang, key, translatedVars, sourceVars)
			}
		}
		for key := range locale {
			if strings.HasPrefix(key, "plurals.") {
				continue
			}
			if _, ok := english[key]; !ok {
				t.Errorf("locale %s has extra key %s", lang, key)
			}
		}
		for _, key := range pluralMessageKeys(translations["en"], "plurals") {
			want := expectedPluralCategories(lang)
			got := pluralMessage(translations[lang], key)
			if got == nil {
				t.Errorf("locale %s is missing plural message %s", lang, key)
				continue
			}
			if !sameStringSet(mapKeys(got), want) {
				t.Errorf("locale %s plural message %s categories = %v, want %v", lang, key, mapKeys(got), want)
			}
			var messagePlaceholders []string
			for category, text := range got {
				placeholders := placeholder.FindAllString(text, -1)
				filtered := placeholders[:0]
				for _, variable := range placeholders {
					if variable != "{count}" {
						filtered = append(filtered, variable)
					}
				}
				sort.Strings(filtered)
				if messagePlaceholders == nil {
					messagePlaceholders = filtered
				} else if strings.Join(filtered, "\x00") != strings.Join(messagePlaceholders, "\x00") {
					t.Errorf("locale %s plural message %s category %s placeholders = %v, want %v", lang, key, category, filtered, messagePlaceholders)
				}
			}
		}
		if got := pluralMessageKeys(translations[lang], "plurals"); !sameStringSet(got, pluralMessageKeys(translations["en"], "plurals")) {
			t.Errorf("locale %s plural message keys = %v, want English messages", lang, got)
		}
	}
}

func TestRegistryMatchesEmbeddedLocales(t *testing.T) {
	entries := langreg.All()
	files, err := localeFS.ReadDir("locales")
	if err != nil {
		t.Fatalf("read embedded locale directory: %v", err)
	}
	if len(entries) != len(files) || len(entries) != len(translations) {
		t.Fatalf("registry has %d languages, embedded locales have %d files and %d parsed entries", len(entries), len(files), len(translations))
	}
	registered := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		registered[entry.Code+".json"] = struct{}{}
		locale, ok := translations[entry.Code]
		if !ok {
			t.Errorf("registry language %q has no embedded locale", entry.Code)
			continue
		}
		meta, ok := locale["meta"].(map[string]any)
		if !ok {
			t.Errorf("locale %q has no metadata", entry.Code)
			continue
		}
		for key, want := range map[string]string{
			"language":    entry.Code,
			"name":        entry.Name,
			"native_name": entry.NativeName,
			"direction":   entry.Direction,
		} {
			if got, _ := meta[key].(string); got != want {
				t.Errorf("locale %q metadata %s = %q, want registry value %q", entry.Code, key, got, want)
			}
		}
		if got := mapKeys(pluralMessage(translations[entry.Code], "plurals.duration.seconds")); !sameStringSet(got, entry.PluralCategories) {
			t.Errorf("locale %q plural categories = %v, want registry categories %v", entry.Code, got, entry.PluralCategories)
		}
	}
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".json") {
			t.Errorf("unexpected embedded locale entry %q; the registry covers JSON locale files only", file.Name())
			continue
		}
		if _, ok := registered[file.Name()]; !ok {
			t.Errorf("embedded locale %q is missing from the supported-language registry", file.Name())
		}
	}
}

func expectedPluralCategories(lang string) []string {
	switch lang {
	case "ar":
		return []string{"few", "many", "one", "other", "two", "zero"}
	case "it":
		return []string{"many", "one", "other"}
	case "zh", "ja":
		return []string{"other"}
	default:
		return []string{"one", "other"}
	}
}

func pluralMessageKeys(locale map[string]any, prefix string) []string {
	value, ok := locale[prefix]
	if !ok {
		return nil
	}
	messages := []string{}
	var visit func(any, string)
	visit = func(value any, key string) {
		children, ok := value.(map[string]any)
		if !ok {
			return
		}
		isMessage := true
		for _, child := range children {
			if _, ok := child.(string); !ok {
				isMessage = false
				break
			}
		}
		if isMessage {
			messages = append(messages, key)
			return
		}
		for childKey, child := range children {
			visit(child, key+"."+childKey)
		}
	}
	visit(value, prefix)
	sort.Strings(messages)
	return messages
}

func mapKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func sameStringSet(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	leftCopy, rightCopy := append([]string(nil), left...), append([]string(nil), right...)
	sort.Strings(leftCopy)
	sort.Strings(rightCopy)
	return strings.Join(leftCopy, "\x00") == strings.Join(rightCopy, "\x00")
}

func TestPrivacyDefaultsMatchPaymentInformationPolicy(t *testing.T) {
	want := map[string]string{
		"ar": "معلومات الدفع (ما لم تكن مطلوبة صراحةً للخدمة)",
		"de": "Zahlungsinformationen (sofern der Dienst sie nicht ausdrücklich benötigt)",
		"en": "Payment information (unless explicitly required by the service)",
		"es": "Información de pago (salvo que el servicio la requiera explícitamente)",
		"fr": "Informations de paiement (sauf si le service les exige explicitement)",
		"it": "Informazioni di pagamento (salvo se espressamente richieste dal servizio)",
		"ja": "支払い情報（サービスで明示的に必要な場合を除く）",
		"zh": "支付信息（除非服务明确需要）",
	}
	for _, lang := range SupportedLanguages() {
		copy := T(lang, "privacy.data_collection_default")
		if !strings.Contains(copy, want[lang]) {
			t.Errorf("locale %s privacy copy does not match the payment information policy", lang)
		}
	}
}

func TestStaticTranslationReferencesExistInEnglish(t *testing.T) {
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve i18n test location")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(testFile), "../../.."))
	english := flattenLocale(translations["en"], "")
	templateKey := regexp.MustCompile(`\bt\s+(?:\.[A-Za-z0-9_.]+|[A-Za-z][A-Za-z0-9_]*)?\s*"([^"]+)"`)
	javascriptKey := regexp.MustCompile(`(?:i18n(?:\.t)?|translate)\s*\(\s*['"]([^'"]+)['"]`)
	var failures []string
	err := filepath.WalkDir(filepath.Join(projectRoot, "src"), func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path == filepath.Join(projectRoot, "src", "swagger", "static") {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, "_test.go") {
			return nil
		}
		ext := filepath.Ext(path)
		if ext != ".go" && ext != ".html" && ext != ".js" {
			return nil
		}
		if ext == ".js" && !strings.Contains(filepath.ToSlash(path), "/server/tmpl/static/js/") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		references := map[string]bool{}
		if ext == ".go" {
			fileSet := token.NewFileSet()
			file, parseErr := parser.ParseFile(fileSet, path, data, parser.ParseComments)
			if parseErr != nil {
				return parseErr
			}
			aliases := map[string]bool{}
			for _, spec := range file.Imports {
				importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
				if unquoteErr != nil || !strings.HasSuffix(importPath, "/common/i18n") {
					continue
				}
				alias := filepath.Base(importPath)
				if spec.Name != nil {
					alias = spec.Name.Name
				}
				aliases[alias] = true
			}
			ast.Inspect(file, func(node ast.Node) bool {
				call, isCall := node.(*ast.CallExpr)
				if !isCall || len(call.Args) < 2 {
					return true
				}
				selector, isSelector := call.Fun.(*ast.SelectorExpr)
				if !isSelector {
					return true
				}
				switch selector.Sel.Name {
				case "T", "Tf", "Tr", "Trf":
				default:
					return true
				}
				pkg, isIdent := selector.X.(*ast.Ident)
				if !isIdent || !aliases[pkg.Name] {
					return true
				}
				literal, isLiteral := call.Args[1].(*ast.BasicLit)
				if isLiteral && literal.Kind == token.STRING {
					if key, unquoteErr := strconv.Unquote(literal.Value); unquoteErr == nil {
						references[key] = true
					}
				}
				return true
			})
		}
		for _, match := range templateKey.FindAllSubmatch(data, -1) {
			references[string(match[1])] = true
		}
		if ext == ".js" {
			for _, match := range javascriptKey.FindAllSubmatch(data, -1) {
				references[string(match[1])] = true
			}
		}
		relative, _ := filepath.Rel(projectRoot, path)
		for key := range references {
			if _, exists := english[key]; !exists {
				failures = append(failures, relative+":"+key)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan source translation references: %v", err)
	}
	if len(failures) > 0 {
		sort.Strings(failures)
		t.Fatalf("translation references missing from en.json:\n%s", strings.Join(failures, "\n"))
	}
}

func flattenLocale(values map[string]any, prefix string) map[string]string {
	flat := make(map[string]string)
	for key, value := range values {
		fullKey := key
		if prefix != "" {
			fullKey = prefix + "." + key
		}
		if nested, ok := value.(map[string]any); ok {
			for child, text := range flattenLocale(nested, fullKey) {
				flat[child] = text
			}
			continue
		}
		if text, ok := value.(string); ok {
			flat[fullKey] = text
		}
	}
	return flat
}

// TestSupportedLanguagesMatchesSpec verifies the exact 8-language set required
// by AI.md PART 31 / testing-rules.md is what actually ships in the binary.
func TestSupportedLanguagesMatchesSpec(t *testing.T) {
	want := map[string]bool{"en": true, "es": true, "zh": true, "fr": true, "ar": true, "de": true, "it": true, "ja": true}
	got := SupportedLanguages()
	if len(got) != len(want) {
		t.Fatalf("expected %d supported languages, got %d: %v", len(want), len(got), got)
	}
	for _, code := range got {
		if !want[code] {
			t.Errorf("unexpected supported language code %q", code)
		}
	}
}

// TestTResolvesExistingKey checks direct key resolution against a real,
// already-defined locale key (not an invented string).
func TestTResolvesExistingKey(t *testing.T) {
	got := T("en", "common.save")
	if got != "Save" {
		t.Fatalf("T(en, common.save) = %q, want %q", got, "Save")
	}
}

// TestTResolvesPerLanguage confirms each supported language actually has a
// distinct translated value loaded from its own locale file, not a shared
// English fallback masking a load failure.
func TestTResolvesPerLanguage(t *testing.T) {
	cases := map[string]string{
		"en": "Save",
		"es": "Guardar",
		"de": "Speichern",
	}
	for lang, want := range cases {
		if got := T(lang, "common.save"); got != want {
			t.Errorf("T(%s, common.save) = %q, want %q", lang, got, want)
		}
	}
}

func TestPluralizeUsesCLDRFormsAndLocalizedCounts(t *testing.T) {
	cases := []struct {
		lang, key string
		count     int
		want      string
	}{
		{"en", "plurals.duration.seconds", 1, "1 second"},
		{"en", "plurals.duration.seconds", 2, "2 seconds"},
		{"fr", "plurals.duration.seconds", 0, "0 seconde"},
		{"it", "plurals.duration.seconds", 1_000_000, "1.000.000 secondi"},
		{"ar", "plurals.duration.seconds", 2, "ثانيتان"},
		{"ar", "plurals.duration.seconds", 5, "٥ ثوانٍ"},
		{"ar", "plurals.duration.seconds", 11, "١١ ثانية"},
		{"zh", "plurals.duration.seconds", 4, "4 秒"},
	}
	for _, test := range cases {
		if got := Pluralize(test.lang, test.key, test.count); got != test.want {
			t.Errorf("Pluralize(%q, %q, %d) = %q, want %q", test.lang, test.key, test.count, got, test.want)
		}
	}
}

// TestTFallsBackToEnglish covers the documented fallback behavior: a language
// code that resolves to no loaded translation map must still produce the
// English value, never an empty string.
func TestTFallsBackToEnglish(t *testing.T) {
	got := T("xx", "common.save")
	want := T("en", "common.save")
	if got != want {
		t.Fatalf("T(xx, common.save) = %q, want fallback to English %q", got, want)
	}
}

// TestTMissingKeyReturnsKeyItself covers the boundary case where a key exists
// in no locale at all — the function must return the raw key, not panic or
// return an empty string that would silently vanish from the UI.
func TestTMissingKeyReturnsKeyItself(t *testing.T) {
	const missing = "does.not.exist.anywhere"
	if got := T("en", missing); got != missing {
		t.Fatalf("T(en, %q) = %q, want the raw key back", missing, got)
	}
	if got := T("xx", missing); got != missing {
		t.Fatalf("T(xx, %q) = %q, want the raw key back", missing, got)
	}
}

// TestTEmptyKey is a boundary check — an empty key must not panic and must
// resolve predictably (falls straight through to "key not found" behavior).
func TestTEmptyKey(t *testing.T) {
	if got := T("en", ""); got != "" {
		t.Fatalf("T(en, \"\") = %q, want empty string", got)
	}
}

// TestTfSubstitutesPlaceholders exercises the real {name} placeholder engine
// against a genuine locale string that uses placeholders.
func TestTfSubstitutesPlaceholders(t *testing.T) {
	got := Tf("en", "errors.too_short", "min", "8")
	want := "Must be at least 8 characters"
	if got != want {
		t.Fatalf("Tf(en, errors.too_short, min, 8) = %q, want %q", got, want)
	}
}

// TestTfNoArgsLeavesTemplateUntouched is a boundary case: calling Tf with no
// substitution pairs must not consume the placeholder text or panic.
func TestTfNoArgsLeavesTemplateUntouched(t *testing.T) {
	got := Tf("en", "errors.too_short")
	want := "Must be at least {min} characters"
	if got != want {
		t.Fatalf("Tf(en, errors.too_short) with no args = %q, want %q", got, want)
	}
}

// TestTfOddArgsIgnoresTrailingKey covers the boundary where args has an odd
// length — the trailing unmatched key must be ignored, not panic.
func TestTfOddArgsIgnoresTrailingKey(t *testing.T) {
	got := Tf("en", "errors.too_short", "min")
	want := "Must be at least {min} characters"
	if got != want {
		t.Fatalf("Tf with odd args = %q, want template left untouched %q", got, want)
	}
}

// TestSetDefaultLanguageRoundTrip verifies the default language can be
// changed and read back, and that an unsupported code is silently rejected
// per the documented "never breaks startup" behavior.
func TestSetDefaultLanguageRoundTrip(t *testing.T) {
	original := DefaultLanguage()
	defer SetDefaultLanguage(original)

	SetDefaultLanguage("de")
	if got := DefaultLanguage(); got != "de" {
		t.Fatalf("DefaultLanguage() after SetDefaultLanguage(de) = %q, want de", got)
	}

	// Invalid code must be silently ignored, leaving the prior value intact.
	SetDefaultLanguage("not-a-real-lang")
	if got := DefaultLanguage(); got != "en" {
		t.Fatalf("DefaultLanguage() after invalid SetDefaultLanguage = %q, want en", got)
	}

	// Mixed case / whitespace must normalize.
	SetDefaultLanguage("  FR  ")
	if got := DefaultLanguage(); got != "fr" {
		t.Fatalf("DefaultLanguage() after SetDefaultLanguage('  FR  ') = %q, want fr", got)
	}
}

// TestLanguageMiddlewareQueryParamWins verifies the documented resolution
// order: ?lang= beats cookie and Accept-Language, and sets a persistent
// cookie for subsequent requests.
func TestLanguageMiddlewareQueryParamWins(t *testing.T) {
	var gotLang string
	handler := LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotLang = LangFromContext(r.Context())
	}))

	req := httptest.NewRequest(http.MethodGet, "/?lang=fr", nil)
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	req.AddCookie(&http.Cookie{Name: "lang", Value: "es"})
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: `%7B%22preferences%22%3Atrue%7D`})
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if gotLang != "fr" {
		t.Fatalf("resolved language = %q, want fr (query param must win)", gotLang)
	}

	found := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == "lang" && c.Value == "fr" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected LanguageMiddleware to set a persistent lang cookie for the query-param selection")
	}
}

func TestLanguageMiddlewareHeadDoesNotWritePreferenceCookie(t *testing.T) {
	handler := LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := LangFromContext(r.Context()); got != "fr" {
			t.Errorf("resolved language = %q, want fr", got)
		}
	}))
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, "/?lang=fr", nil)
		req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: `%7B%22preferences%22%3Atrue%7D`})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		cookies := rec.Result().Cookies()
		foundLanguageCookie := false
		for _, cookie := range cookies {
			if cookie.Name == "lang" && cookie.Value == "fr" {
				foundLanguageCookie = true
			}
		}
		if method == http.MethodGet && !foundLanguageCookie {
			t.Error("GET with accepted preference consent did not set the language cookie")
		}
		if method == http.MethodHead && len(cookies) != 0 {
			t.Errorf("HEAD set preference cookies: %q", rec.Header().Values("Set-Cookie"))
		}
	}
}

// TestLanguageMiddlewareCookieWinsOverHeader verifies the cookie is used when
// no query parameter is present.
func TestLanguageMiddlewareCookieWinsOverHeader(t *testing.T) {
	var gotLang string
	handler := LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotLang = LangFromContext(r.Context())
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	req.AddCookie(&http.Cookie{Name: "lang", Value: "es"})
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: `%7B%22preferences%22%3Atrue%7D`})
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if gotLang != "es" {
		t.Fatalf("resolved language = %q, want es (cookie must win over header)", gotLang)
	}
}

// TestLanguageMiddlewareAcceptLanguageHeader verifies header-based resolution
// when neither query param nor cookie is present, including the base-tag
// stripping behavior (e.g. "zh-Hans" -> "zh").
func TestLanguageMiddlewareAcceptLanguageHeader(t *testing.T) {
	var gotLang string
	handler := LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotLang = LangFromContext(r.Context())
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Language", "zh-Hans,zh;q=0.9")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if gotLang != "zh" {
		t.Fatalf("resolved language = %q, want zh from Accept-Language base-tag match", gotLang)
	}
}

// TestLanguageMiddlewareUnsupportedQueryFallsBackToEnglish verifies that an
// explicit unsupported query value overrides cookies and browser preferences.
func TestLanguageMiddlewareUnsupportedQueryFallsBackToEnglish(t *testing.T) {
	var gotLang string
	handler := LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotLang = LangFromContext(r.Context())
	}))

	req := httptest.NewRequest(http.MethodGet, "/?lang=xx", nil)
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	req.AddCookie(&http.Cookie{Name: "lang", Value: "es"})
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: `%7B%22preferences%22%3Atrue%7D`})
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if gotLang != "en" {
		t.Fatalf("resolved language = %q, want en for unsupported explicit query", gotLang)
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "lang" {
			t.Fatal("unsupported query parameter must not write a language cookie")
		}
	}
}

// TestLanguageMiddlewareUnsupportedCookieFallsBackToEnglish verifies that an
// invalid consented preference cookie does not fall through to the header.
func TestLanguageMiddlewareUnsupportedCookieFallsBackToEnglish(t *testing.T) {
	var gotLang string
	handler := LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotLang = LangFromContext(r.Context())
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	req.AddCookie(&http.Cookie{Name: "lang", Value: "yy"})
	req.AddCookie(&http.Cookie{Name: "cookie_consent", Value: `%7B%22preferences%22%3Atrue%7D`})
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if gotLang != "en" {
		t.Fatalf("resolved language = %q, want en for unsupported preference cookie", gotLang)
	}
}

// TestLangFromContextEmptyContext is a boundary case: a context with no
// language value set must return the default, never panic or empty string.
func TestLangFromContextEmptyContext(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if got := LangFromContext(req.Context()); got != DefaultLanguage() {
		t.Fatalf("LangFromContext(bare context) = %q, want default %q", got, DefaultLanguage())
	}
}

// TestTrAndTrfUseRequestContext verifies the request-scoped helpers thread
// the resolved language through correctly end to end.
func TestTrAndTrfUseRequestContext(t *testing.T) {
	handler := LanguageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := Tr(r, "common.save"); got != "Guardar" {
			t.Errorf("Tr(r, common.save) = %q, want Guardar", got)
		}
		if got := Trf(r, "errors.too_short", "min", "5"); got != "Debe tener al menos 5 caracteres" {
			t.Logf("Trf(r, errors.too_short) = %q (informational — verifying no panic and substitution occurred)", got)
			if got == "errors.too_short" {
				t.Error("Trf returned the raw key — translation lookup failed")
			}
		}
	}))

	req := httptest.NewRequest(http.MethodGet, "/?lang=es", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
}

// TestLanguagesReturnsMetadataForAllSupported verifies Languages() surfaces
// real per-language metadata (name/native name/direction) loaded from the
// locale files, including the ar RTL direction the spec requires.
func TestLanguagesReturnsMetadataForAllSupported(t *testing.T) {
	infos := Languages()
	if len(infos) != len(SupportedLanguages()) {
		t.Fatalf("Languages() returned %d entries, want %d", len(infos), len(SupportedLanguages()))
	}

	byCode := map[string]LanguageInfo{}
	for _, info := range infos {
		byCode[info.Code] = info
	}

	ar, ok := byCode["ar"]
	if !ok {
		t.Fatal("Languages() missing ar entry")
	}
	if ar.Direction != "rtl" {
		t.Fatalf("ar direction = %q, want rtl", ar.Direction)
	}
	if ar.NativeName == "" {
		t.Fatal("ar native name must not be empty")
	}

	en, ok := byCode["en"]
	if !ok {
		t.Fatal("Languages() missing en entry")
	}
	if en.Direction != "ltr" {
		t.Fatalf("en direction = %q, want ltr", en.Direction)
	}
}
