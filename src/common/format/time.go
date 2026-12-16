package format

import (
	"os"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
)

const defaultServerTimeZone = "America/New_York"

// ServerLocation returns the configured server timezone, defaulting to New York.
func ServerLocation() *time.Location {
	zone := strings.TrimSpace(os.Getenv("TZ"))
	if zone == "" {
		zone = defaultServerTimeZone
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		location, _ = time.LoadLocation(defaultServerTimeZone)
	}
	return location
}

// FormatTimeInZone formats a timestamp using the requested language and zone.
func FormatTimeInZone(value time.Time, lang string, zone *time.Location) string {
	return formatLayout(value, lang, zone, localeFormat(lang, "datetime"))
}

// TimestampLocale formats a client display timestamp in the local timezone.
func TimestampLocale(lang string, value time.Time) string {
	return FormatTimeInZone(value, lang, time.Local)
}

// FormatTimeWithPreferences formats a timestamp using a user's display choices.
func FormatTimeWithPreferences(value time.Time, lang string, zone *time.Location, dateFormat, timeFormat string) string {
	dateLayout, timeLayout := preferenceLayouts(lang, dateFormat, timeFormat)
	if dateLayout == "" && timeLayout == "" {
		return FormatTimeInZone(value, lang, zone)
	}
	if dateLayout == "" {
		dateLayout = localeFormat(lang, "date")
	}
	if timeLayout == "" {
		timeLayout = localeFormat(lang, "time")
	}
	return formatLayout(value, lang, zone, dateLayout+" "+timeLayout)
}

func preferenceLayouts(lang, dateFormat, timeFormat string) (string, string) {
	dateLayouts := map[string]string{
		"YYYY-MM-DD": "2006-01-02",
		"MM/DD/YYYY": "01/02/2006",
		"DD/MM/YYYY": "02/01/2006",
	}
	timeLayouts := map[string]string{"24h": "15:04", "12h": "3:04 PM"}
	dateLayout := dateLayouts[dateFormat]
	timeLayout := timeLayouts[timeFormat]
	if dateFormat == "" || dateFormat == "auto" {
		dateLayout = localeFormat(lang, "date")
	}
	if timeFormat == "" || timeFormat == "auto" {
		timeLayout = localeFormat(lang, "time")
	}
	return dateLayout, timeLayout
}

func formatLayout(value time.Time, lang string, zone *time.Location, layout string) string {
	if zone == nil {
		zone = ServerLocation()
	}
	formatted := value.In(zone).Format(layout)
	am, pm := i18n.T(lang, "format.am"), i18n.T(lang, "format.pm")
	if am != "format.am" && pm != "format.pm" {
		formatted = strings.ReplaceAll(formatted, "AM", am)
		formatted = strings.ReplaceAll(formatted, "PM", pm)
	}
	digits := i18n.T(lang, "format.digits")
	if digits != "format.digits" && len([]rune(digits)) == 10 {
		formatted = localizeDigits(formatted, []rune(digits))
	}
	return formatted
}

func localeFormat(lang, key string) string {
	value := i18n.T(lang, "format."+key)
	if value == "format."+key {
		return i18n.T("en", "format."+key)
	}
	return value
}

func localizeDigits(value string, digits []rune) string {
	var output strings.Builder
	output.Grow(len(value))
	for _, char := range value {
		if char >= '0' && char <= '9' {
			output.WriteRune(digits[char-'0'])
			continue
		}
		output.WriteRune(char)
	}
	return output.String()
}
