// Package format formats user-visible numbers, sizes, and durations.
package format

import (
	"math"
	"time"

	"golang.org/x/text/language"
	"golang.org/x/text/message"
	"golang.org/x/text/number"

	"github.com/webappsgo/caslink/src/common/i18n"
)

// Duration returns a localized duration using the largest fitting unit and
// at most two units. Values smaller than one second round up to one second.
func Duration(lang string, value time.Duration) string {
	seconds := int64(value / time.Second)
	if seconds < 0 {
		seconds = -seconds
	}
	if value > 0 && seconds == 0 {
		seconds = 1
	}
	if seconds >= 24*60*60 {
		days := seconds / (24 * 60 * 60)
		hours := seconds % (24 * 60 * 60) / (60 * 60)
		return unit(lang, "days", days, hours, "hours")
	}
	if seconds >= 60*60 {
		hours := seconds / (60 * 60)
		minutes := seconds % (60 * 60) / 60
		return unit(lang, "hours", hours, minutes, "minutes")
	}
	if seconds >= 60 {
		minutes := seconds / 60
		remainder := seconds % 60
		return unit(lang, "minutes", minutes, remainder, "seconds")
	}
	return i18n.Pluralize(lang, "plurals.duration.seconds", int(seconds))
}

func unit(lang, first string, count, remainder int64, second string) string {
	text := i18n.Pluralize(lang, "plurals.duration."+first, int(count))
	if remainder > 0 {
		text += " " + i18n.Pluralize(lang, "plurals.duration."+second, int(remainder))
	}
	return text
}

// Size returns a localized byte size using 1024-based units through terabytes.
func Size(lang string, value uint64) string {
	units := []string{"bytes", "kilobytes", "megabytes", "gigabytes", "terabytes"}
	amount := float64(value)
	unitIndex := 0
	for amount >= 1024 && unitIndex < len(units)-1 {
		amount /= 1024
		unitIndex++
	}
	key := "plurals.size." + units[unitIndex]
	localeTag, err := language.Parse(lang)
	if err != nil {
		localeTag = language.English
	}
	display := message.NewPrinter(localeTag).Sprintf("%.1f", number.Decimal(amount))
	if amount == math.Trunc(amount) {
		display = message.NewPrinter(localeTag).Sprintf("%v", number.Decimal(int64(amount)))
	}
	return i18n.PluralizeValue(lang, key, int(math.Round(amount)), display)
}

// Count returns a count with locale-aware digit grouping.
func Count(lang string, value int64) string {
	tag, err := language.Parse(lang)
	if err != nil {
		tag = language.English
	}
	return message.NewPrinter(tag).Sprintf("%v", number.Decimal(value))
}

// Timestamp formats an English display timestamp in the local timezone.
func Timestamp(value time.Time) string {
	return TimestampLocale("en", value)
}
