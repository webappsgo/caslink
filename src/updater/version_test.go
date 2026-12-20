package updater

import (
	"testing"
	"time"
)

func TestParseReleaseTag(t *testing.T) {
	tests := []struct {
		value string
		kind  releaseTagKind
	}{
		{"1.2.3", releaseTagStable},
		{"v1.2.3", releaseTagStable},
		{"V1.2.3", releaseTagStable},
		{"20261216153045-beta", releaseTagTimestampBeta},
		{"1.2.3-beta", releaseTagSemverBeta},
		{"V1.2.3-beta", releaseTagSemverBeta},
		{"devel", releaseTagDevel},
		{"1.2-beta", releaseTagInvalid},
		{"01.2.3", releaseTagInvalid},
		{"V20261216153045-beta", releaseTagInvalid},
		{"20261316153045-beta", releaseTagInvalid},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			if got := parseReleaseTag(test.value).kind; got != test.kind {
				t.Fatalf("parseReleaseTag(%q).kind = %d, want %d", test.value, got, test.kind)
			}
		})
	}
}

func TestSelectReleaseStableUsesSemVerPrecedence(t *testing.T) {
	newest := Release{TagName: "v2.0.0", PublishedAt: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)}
	older := Release{TagName: "1.10.0", PublishedAt: newest.PublishedAt.Add(24 * time.Hour)}
	got := selectRelease([]Release{newest, older}, "1.0.0", "1790000000", "stable", time.Time{}, 0)
	if got == nil || got.TagName != newest.TagName {
		t.Fatalf("selected stable release = %+v, want %s by SemVer precedence", got, newest.TagName)
	}
}

func TestSelectReleaseBetaStableWinsPublicationTie(t *testing.T) {
	published := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	stable := Release{TagName: "1.2.3", PublishedAt: published}
	beta := Release{TagName: "1.2.4-beta", Prerelease: true, PublishedAt: published}
	got := selectRelease([]Release{beta, stable}, "1.0.0", "1790000000", "beta", time.Time{}, 0)
	if got == nil || got.TagName != stable.TagName {
		t.Fatalf("selected beta-channel release = %+v, want stable tie winner %s", got, stable.TagName)
	}
}
