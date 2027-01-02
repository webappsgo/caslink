// Package langreg defines the supported-language registry shared by config
// defaults and internationalization behavior.
package langreg

// Language describes one fully supported locale.
type Language struct {
	Code             string
	Name             string
	NativeName       string
	Direction        string
	PluralCategories []string
}

var languages = []Language{
	{Code: "en", Name: "English", NativeName: "English", Direction: "ltr", PluralCategories: []string{"one", "other"}},
	{Code: "es", Name: "Spanish", NativeName: "Español", Direction: "ltr", PluralCategories: []string{"one", "other"}},
	{Code: "fr", Name: "French", NativeName: "Français", Direction: "ltr", PluralCategories: []string{"one", "other"}},
	{Code: "de", Name: "German", NativeName: "Deutsch", Direction: "ltr", PluralCategories: []string{"one", "other"}},
	{Code: "it", Name: "Italian", NativeName: "Italiano", Direction: "ltr", PluralCategories: []string{"many", "one", "other"}},
	{Code: "ar", Name: "Arabic", NativeName: "العربية", Direction: "rtl", PluralCategories: []string{"few", "many", "one", "other", "two", "zero"}},
	{Code: "zh", Name: "Chinese", NativeName: "中文", Direction: "ltr", PluralCategories: []string{"other"}},
	{Code: "ja", Name: "Japanese", NativeName: "日本語", Direction: "ltr", PluralCategories: []string{"other"}},
}

var requiredCodes = []string{"en", "es", "fr", "de", "it", "ar"}

// All returns an independent copy of the registry.
func All() []Language {
	result := make([]Language, len(languages))
	for i, language := range languages {
		result[i] = language
		result[i].PluralCategories = append([]string(nil), language.PluralCategories...)
	}
	return result
}

// Codes returns the supported language codes in registry order.
func Codes() []string {
	codes := make([]string, len(languages))
	for i, language := range languages {
		codes[i] = language.Code
	}
	return codes
}

// RequiredCodes returns the six languages every installation must enable.
func RequiredCodes() []string {
	return append([]string(nil), requiredCodes...)
}
