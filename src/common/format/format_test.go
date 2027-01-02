package format

import (
	"encoding/json"
	"testing"
	"time"
)

func TestTimestampRoundTripsYear2038AndMaximumRanges(t *testing.T) {
	cases := []struct {
		seconds int64
		want    string
	}{
		{2147483647, "2038-01-19T03:14:07Z"},
		{2147483648, "2038-01-19T03:14:08Z"},
		{2208988800, "2040-01-01T00:00:00Z"},
		{253402300799, "9999-12-31T23:59:59Z"},
	}
	for _, test := range cases {
		value := time.Unix(test.seconds, 0).UTC()
		if value.Unix() != test.seconds || value.Format(time.RFC3339) != test.want {
			t.Fatalf("Unix second %d converted to %s, want %s", test.seconds, value.Format(time.RFC3339), test.want)
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("marshal Unix second %d: %v", test.seconds, err)
		}
		var serialized time.Time
		if err := json.Unmarshal(encoded, &serialized); err != nil {
			t.Fatalf("unmarshal Unix second %d: %v", test.seconds, err)
		}
		parsed, err := time.Parse(time.RFC3339, serialized.Format(time.RFC3339))
		if err != nil || parsed.Unix() != test.seconds || parsed.UTC().Format(time.RFC3339) != test.want {
			t.Fatalf("parse serialized Unix second %d = %s, err=%v; want %s", test.seconds, parsed.Format(time.RFC3339), err, test.want)
		}
	}
}

func TestDurationUsesTwoLargestLocalizedUnits(t *testing.T) {
	cases := []struct {
		lang  string
		value time.Duration
		want  string
	}{
		{"en", 0, "0 seconds"},
		{"en", 59 * time.Second, "59 seconds"},
		{"en", 65 * time.Second, "1 minute 5 seconds"},
		{"en", 90 * time.Minute, "1 hour 30 minutes"},
		{"en", 26 * time.Hour, "1 day 2 hours"},
		{"es", 2 * time.Second, "2 segundos"},
	}
	for _, test := range cases {
		if got := Duration(test.lang, test.value); got != test.want {
			t.Errorf("Duration(%q, %s) = %q, want %q", test.lang, test.value, got, test.want)
		}
	}
}

func TestSizeUsesBinaryUnitsAndLocalizedPluralForms(t *testing.T) {
	cases := []struct {
		lang  string
		value uint64
		want  string
	}{
		{"en", 1, "1 byte"},
		{"en", 512, "512 bytes"},
		{"en", 1024, "1 kilobyte"},
		{"en", 1536, "1.5 kilobytes"},
		{"de", 1024 * 1024, "1 Megabyte"},
	}
	for _, test := range cases {
		if got := Size(test.lang, test.value); got != test.want {
			t.Errorf("Size(%q, %d) = %q, want %q", test.lang, test.value, got, test.want)
		}
	}
}

func TestCountUsesLocaleGrouping(t *testing.T) {
	if got := Count("en", 12847); got != "12,847" {
		t.Fatalf("Count(en, 12847) = %q, want %q", got, "12,847")
	}
}

func TestTimestampUsesEnglishLayoutAndLocalTimezone(t *testing.T) {
	value := time.Date(2026, time.December, 3, 14, 5, 6, 0, time.UTC)
	want := FormatTimeInZone(value, "en", time.Local)
	if got := Timestamp(value); got != want {
		t.Fatalf("Timestamp(%s) = %q, want %q", value, got, want)
	}
}

func TestFormatTimeInZoneUsesLocaleLayoutsAndDigits(t *testing.T) {
	value := time.Date(2024, time.December, 31, 14, 30, 0, 0, time.UTC)
	utc := time.UTC
	cases := []struct {
		lang string
		want string
	}{
		{"en", "December 31, 2024 at 14:30:00 UTC"},
		{"de", "31.12.2024 14:30:00 UTC"},
		{"es", "31/12/2024 14:30:00 UTC"},
		{"fr", "31/12/2024 14:30:00 UTC"},
		{"it", "31/12/2024 14:30:00 UTC"},
		{"ar", "٣١/١٢/٢٠٢٤ ٢:٣٠:٠٠ م UTC"},
		{"ja", "2024/12/31 14:30:00 UTC"},
		{"zh", "2024-12-31 14:30:00 UTC"},
	}
	for _, test := range cases {
		if got := FormatTimeInZone(value, test.lang, utc); got != test.want {
			t.Errorf("FormatTimeInZone(%q) = %q, want %q", test.lang, got, test.want)
		}
	}
}

func TestFormatTimeWithPreferencesHonorsDateAndClockChoices(t *testing.T) {
	value := time.Date(2024, time.December, 31, 14, 30, 0, 0, time.UTC)
	got := FormatTimeWithPreferences(value, "en", time.UTC, "YYYY-MM-DD", "24h")
	if want := "2024-12-31 at 14:30"; got != want {
		t.Fatalf("FormatTimeWithPreferences() = %q, want %q", got, want)
	}
	if got, want := FormatTimeWithPreferences(value, "en", time.UTC, "auto", "auto"), FormatTimeInZone(value, "en", time.UTC); got != want {
		t.Fatalf("automatic date and time = %q, want locale layout %q", got, want)
	}
	if got, want := FormatTimeWithPreferences(value, "en", time.UTC, "auto", "24h"), "December 31, 2024 at 14:30"; got != want {
		t.Fatalf("automatic date with 24-hour time = %q, want %q", got, want)
	}
	if got, want := FormatTimeWithPreferences(value, "en", time.UTC, "YYYY-MM-DD", "auto"), "2024-12-31 at 14:30:00 UTC"; got != want {
		t.Fatalf("ISO date with automatic time = %q, want %q", got, want)
	}
}

func TestServerLocationUsesTZAndFallsBackToConfiguredDefault(t *testing.T) {
	t.Setenv("TZ", "Asia/Tokyo")
	if got := ServerLocation().String(); got != "Asia/Tokyo" {
		t.Fatalf("ServerLocation() = %q, want Asia/Tokyo", got)
	}
	t.Setenv("TZ", "Invalid/Zone")
	if got := ServerLocation().String(); got != defaultServerTimeZone {
		t.Fatalf("ServerLocation() = %q, want %q", got, defaultServerTimeZone)
	}
}
