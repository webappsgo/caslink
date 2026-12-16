package handler

import (
	"html/template"
	"regexp"
	"strconv"
	"strings"

	"github.com/yuin/goldmark"
)

var helpHeadingPattern = regexp.MustCompile(`(?i)(</?)h([1-6])(\b[^>]*>)`)
var helpPrePattern = regexp.MustCompile(`(?i)<pre(\s|>)`)

// renderHelpMarkdown renders operator-authored Markdown with the same allowlist
// used by the other operator-authored information pages.
func renderHelpMarkdown(markdown string) template.HTML {
	var rendered strings.Builder
	if err := goldmark.Convert([]byte(markdown), &rendered); err != nil {
		return ""
	}
	fragment := normalizeHelpHeadings(rendered.String())
	fragment = helpPrePattern.ReplaceAllString(fragment, `<pre tabindex="0"$1`)
	policy := contentPolicy()
	policy.AllowURLSchemes("http", "https", "mailto")
	return template.HTML(policy.Sanitize(fragment))
}

func normalizeHelpHeadings(fragment string) string {
	var levels []int
	previousLevel, previousOriginalLevel := 0, 0
	return helpHeadingPattern.ReplaceAllStringFunc(fragment, func(tag string) string {
		parts := helpHeadingPattern.FindStringSubmatch(tag)
		level := 0
		if strings.HasPrefix(parts[1], "</") {
			if len(levels) == 0 {
				return tag
			}
			level = levels[len(levels)-1]
			levels = levels[:len(levels)-1]
		} else {
			originalLevel, _ := strconv.Atoi(parts[2])
			if previousLevel == 0 {
				level = 3
			} else if originalLevel > previousOriginalLevel {
				level = previousLevel + 1
			} else if originalLevel == previousOriginalLevel {
				level = previousLevel
			} else {
				level = previousLevel - (previousOriginalLevel - originalLevel)
				if level < 3 {
					level = 3
				}
			}
			if level > 6 {
				level = 6
			}
			levels = append(levels, level)
			previousLevel = level
			previousOriginalLevel = originalLevel
		}
		return parts[1] + "h" + strconv.Itoa(level) + parts[3]
	})
}
