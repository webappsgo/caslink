// Package banner renders startup banners shared by caslink binaries.
package banner

import (
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"

	"github.com/webappsgo/caslink/src/common/display"
	"github.com/webappsgo/caslink/src/logger"
)

// Line contains the plain and decorated forms of one banner line.
type Line struct {
	Icon  string
	Plain string
	Fancy string
}

func (line Line) fancy() string {
	if line.Fancy != "" {
		return line.Fancy
	}
	if line.Icon != "" {
		return line.Icon + " " + line.Plain
	}
	return line.Plain
}

// Banner describes ordered line groups, an optional narrow-terminal line,
// and unboxed disclosure lines printed after the banner.
type Banner struct {
	Groups [][]Line
	Micro  string
	After  []string
}

// Client builds the shared startup banner for the CLI client.
func Client(binaryName, version, serverURL string) Banner {
	return Banner{
		Groups: [][]Line{
			{{Icon: "🚀", Plain: binaryName + " · " + version}},
			{{Icon: "📡", Plain: "Server: " + serverURL}},
		},
		Micro: binaryName + " " + serverURL,
	}
}

// Lines returns the banner content without layout framing.
func Lines(b Banner, fancy bool) []string {
	var lines []string
	for _, group := range b.Groups {
		for _, line := range group {
			if fancy {
				lines = append(lines, line.fancy())
			} else {
				lines = append(lines, line.Plain)
			}
		}
	}
	return lines
}

// Render builds the entire banner in the layout selected by stdout.
func Render(b Banner) string {
	fd := int(os.Stdout.Fd())
	width, _, err := term.GetSize(fd)
	if err != nil || width < 1 {
		width = 80
	}
	return render(b, width, term.IsTerminal(fd), display.EmojiEnabled())
}

func render(b Banner, width int, isTerminal, emojiEnabled bool) string {
	var out strings.Builder
	plain := !isTerminal || !emojiEnabled || os.Getenv("TERM") == "dumb" || os.Getenv("NO_COLOR") != ""
	writeLines := func(fancy bool) {
		for _, group := range b.Groups {
			for _, line := range group {
				if fancy {
					out.WriteString(line.fancy())
				} else {
					out.WriteString(line.Plain)
				}
				out.WriteByte('\n')
			}
		}
	}
	switch {
	case plain:
		writeLines(false)
	case width < 40:
		out.WriteString(b.Micro)
		out.WriteByte('\n')
	case width < 60:
		writeLines(false)
	case width < 80:
		writeLines(true)
	default:
		if box, ok := renderBox(b.Groups, width); ok {
			out.WriteString(box)
		} else {
			writeLines(true)
		}
	}
	for _, line := range b.After {
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return out.String()
}

func renderBox(groups [][]Line, width int) (string, bool) {
	inner := 0
	for _, group := range groups {
		for _, line := range group {
			inner = max(inner, lipgloss.Width(line.fancy()))
		}
	}
	if inner+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", inner+4)
	var out strings.Builder
	out.WriteString("╭" + bar + "╮\n")
	for groupIndex, group := range groups {
		if groupIndex > 0 {
			out.WriteString("├" + bar + "┤\n")
		}
		for _, line := range group {
			fancy := line.fancy()
			out.WriteString("│  " + fancy + strings.Repeat(" ", inner-lipgloss.Width(fancy)) + "  │\n")
		}
	}
	out.WriteString("╰" + bar + "╯\n")
	return out.String(), true
}

// Print writes the whole banner once while holding the logger's console lock.
func Print(b Banner) {
	printTo(os.Stdout, b)
}

func printTo(w interface{ WriteString(string) (int, error) }, b Banner) {
	logger.ConsoleMu.Lock()
	defer logger.ConsoleMu.Unlock()
	_, _ = w.WriteString(Render(b))
}
