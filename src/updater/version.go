package updater

import (
	"strconv"
	"strings"
	"time"
)

type releaseTagKind uint8

const (
	releaseTagInvalid releaseTagKind = iota
	releaseTagStable
	releaseTagTimestampBeta
	releaseTagSemverBeta
	releaseTagDevel
)

type parsedReleaseTag struct {
	kind  releaseTagKind
	core  [3]uint64
	stamp time.Time
	text  string
}

func parseReleaseTag(value string) parsedReleaseTag {
	value = strings.TrimSpace(value)
	if value == "devel" {
		return parsedReleaseTag{kind: releaseTagDevel, text: value}
	}
	withoutPrefix := strings.TrimPrefix(strings.TrimPrefix(value, "v"), "V")
	hasPrefix := withoutPrefix != value
	if strings.HasSuffix(withoutPrefix, "-beta") {
		base := strings.TrimSuffix(withoutPrefix, "-beta")
		if !hasPrefix && len(base) == 14 && allDecimal(base) {
			stamp, err := time.Parse("20060102150405", base)
			if err == nil {
				return parsedReleaseTag{kind: releaseTagTimestampBeta, stamp: stamp.UTC(), text: base + "-beta"}
			}
		}
		if core, ok := parseStrictSemver(base); ok {
			return parsedReleaseTag{kind: releaseTagSemverBeta, core: core, text: strings.Join([]string{strconv.FormatUint(core[0], 10), strconv.FormatUint(core[1], 10), strconv.FormatUint(core[2], 10)}, ".") + "-beta"}
		}
		return parsedReleaseTag{}
	}
	if core, ok := parseStrictSemver(withoutPrefix); ok {
		return parsedReleaseTag{kind: releaseTagStable, core: core, text: strings.Join([]string{strconv.FormatUint(core[0], 10), strconv.FormatUint(core[1], 10), strconv.FormatUint(core[2], 10)}, ".")}
	}
	return parsedReleaseTag{}
}

func parseStrictSemver(value string) ([3]uint64, bool) {
	var core [3]uint64
	parts := strings.Split(value, ".")
	if len(parts) != len(core) {
		return core, false
	}
	for index, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') || !allDecimal(part) {
			return core, false
		}
		parsed, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return core, false
		}
		core[index] = parsed
	}
	return core, true
}

func allDecimal(value string) bool {
	if value == "" {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func compareReleaseTags(left, right parsedReleaseTag) int {
	for index := range left.core {
		if left.core[index] < right.core[index] {
			return -1
		}
		if left.core[index] > right.core[index] {
			return 1
		}
	}
	if left.kind == releaseTagTimestampBeta {
		if left.stamp.Before(right.stamp) {
			return -1
		}
		if left.stamp.After(right.stamp) {
			return 1
		}
	}
	return 0
}

func sameReleaseVersion(tag, version string) bool {
	left, right := parseReleaseTag(tag), parseReleaseTag(version)
	return left.kind != releaseTagInvalid && left.kind == right.kind && left.text == right.text
}
