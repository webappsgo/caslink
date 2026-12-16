// Package theme provides shared semantic colors and terminal color mappings.
package theme

import "github.com/webappsgo/caslink/src/common/display"

// ThemePalette defines semantic theme roles as web-compatible hexadecimal colors.
type ThemePalette struct {
	Background string `json:"background"`
	Foreground string `json:"foreground"`
	Primary    string `json:"primary"`
	Secondary  string `json:"secondary"`
	Accent     string `json:"accent"`
	Success    string `json:"success"`
	Warning    string `json:"warning"`
	Error      string `json:"error"`
	Info       string `json:"info"`
	Surface    string `json:"surface"`
	SurfaceAlt string `json:"surface_alt"`
	Border     string `json:"border"`
	Muted      string `json:"muted"`
}

// ThemePaletteDark is the shared dark semantic palette and the CSS token source.
var ThemePaletteDark = ThemePalette{
	Background: "#282a36", Foreground: "#f8f8f2",
	Primary: "#bd93f9", Secondary: "#50fa7b", Accent: "#ff79c6",
	Success: "#50fa7b", Warning: "#ffb86c", Error: "#ff5555", Info: "#8be9fd",
	Surface: "#2b2d3a", SurfaceAlt: "#21222c", Border: "#44475a", Muted: "#939fcc",
}

// ThemePaletteLight is the shared light semantic palette and the CSS token source.
var ThemePaletteLight = ThemePalette{
	Background: "#ffffff", Foreground: "#1f2328",
	Primary: "#0969da", Secondary: "#1a7f37", Accent: "#8250df",
	Success: "#1a7f37", Warning: "#9a6700", Error: "#d1242f", Info: "#0969da",
	Surface: "#ffffff", SurfaceAlt: "#f6f8fa", Border: "#d1d9e0", Muted: "#59636e",
}

// TerminalPalette maps semantic roles to ANSI sequences for terminal output.
type TerminalPalette struct {
	Primary, Secondary, Accent    string
	Success, Warning, Error, Info string
	Foreground, Muted             string
	Background, Surface, Border   string
	Reset                         string
}

// TerminalPaletteDark is the dark theme's required ANSI baseline.
var TerminalPaletteDark = TerminalPalette{
	Primary: "\033[95m", Secondary: "\033[92m", Accent: "\033[95m",
	Success: "\033[92m", Warning: "\033[93m", Error: "\033[91m", Info: "\033[94m",
	Foreground: "\033[97m", Muted: "\033[37m", Background: "\033[40m", Surface: "\033[40m", Border: "\033[90m", Reset: "\033[0m",
}

// TerminalPaletteLight is the light theme's required ANSI baseline.
var TerminalPaletteLight = TerminalPalette{
	Primary: "\033[34m", Secondary: "\033[32m", Accent: "\033[34m",
	Success: "\033[32m", Warning: "\033[33m", Error: "\033[31m", Info: "\033[34m",
	Foreground: "\033[30m", Muted: "\033[90m", Background: "\033[47m", Surface: "\033[47m", Border: "\033[90m", Reset: "\033[0m",
}

// TerminalPaletteNone contains no ANSI sequences.
var TerminalPaletteNone = TerminalPalette{}

// GetThemePalette returns the semantic palette for a theme selection.
func GetThemePalette(theme string) *ThemePalette {
	switch theme {
	case "light":
		return &ThemePaletteLight
	case "dark":
		return &ThemePaletteDark
	default:
		if IsSystemDarkTheme() {
			return &ThemePaletteDark
		}
		return &ThemePaletteLight
	}
}

// GetTerminalPalette maps the selected theme to terminal colors while honoring
// explicit no-color signals.
func GetTerminalPalette(theme string) *TerminalPalette {
	return GetTerminalPaletteWithColor(theme, nil)
}

// GetTerminalPaletteWithColor maps a theme to ANSI colors when shared output
// policy allows them. forceColor is the CLI-only override for NO_COLOR and
// TERM=dumb, and is still subject to the stdout TTY gate.
func GetTerminalPaletteWithColor(theme string, forceColor *bool) *TerminalPalette {
	if !display.ColorEnabled(forceColor) {
		return &TerminalPaletteNone
	}
	return terminalPaletteFor(theme)
}

func terminalPaletteFor(theme string) *TerminalPalette {
	if theme == "light" {
		return &TerminalPaletteLight
	}
	if theme == "dark" {
		return &TerminalPaletteDark
	}
	if IsSystemDarkTheme() {
		return &TerminalPaletteDark
	}
	return &TerminalPaletteLight
}
