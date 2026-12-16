package theme

import (
	"os"
	"strings"
	"testing"
)

func TestGetThemePaletteSelectsSemanticColors(t *testing.T) {
	if got := GetThemePalette("dark"); got != &ThemePaletteDark {
		t.Fatalf("GetThemePalette(dark) = %p, want dark palette", got)
	}
	if got := GetThemePalette("light"); got != &ThemePaletteLight {
		t.Fatalf("GetThemePalette(light) = %p, want light palette", got)
	}
	want := &ThemePaletteLight
	if IsSystemDarkTheme() {
		want = &ThemePaletteDark
	}
	if got := GetThemePalette("auto"); got != want {
		t.Fatalf("GetThemePalette(auto) = %p, want system palette %p", got, want)
	}
}

func TestTerminalPaletteHonorsNoColor(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "1")
	if got := GetTerminalPalette("dark"); got != &TerminalPaletteNone {
		t.Fatalf("GetTerminalPalette with NO_COLOR = %p, want no-color palette", got)
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if got := GetTerminalPalette("light"); got != &TerminalPaletteNone {
		t.Fatalf("GetTerminalPalette with TERM=dumb = %p, want no-color palette", got)
	}
}

func TestTerminalPaletteMapsExplicitThemes(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	if got := terminalPaletteFor("dark"); got != &TerminalPaletteDark {
		t.Fatalf("GetTerminalPalette(dark) = %p, want dark terminal palette", got)
	}
	if got := terminalPaletteFor("light"); got != &TerminalPaletteLight {
		t.Fatalf("GetTerminalPalette(light) = %p, want light terminal palette", got)
	}
}

func TestGetTerminalPaletteRequiresTTY(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	original := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	t.Cleanup(func() {
		os.Stdout = original
		_ = reader.Close()
		_ = writer.Close()
	})
	if got := GetTerminalPaletteWithColor("dark", boolPointer(true)); got != &TerminalPaletteNone {
		t.Fatalf("GetTerminalPalette() = %p, want no-color palette when stdout is not a TTY", got)
	}
}

func boolPointer(value bool) *bool { return &value }

func TestSemanticPalettesAreCompleteAndDistinct(t *testing.T) {
	if ThemePaletteDark == ThemePaletteLight {
		t.Fatal("dark and light semantic palettes must differ")
	}
	for name, value := range map[string]string{
		"dark background": ThemePaletteDark.Background, "dark foreground": ThemePaletteDark.Foreground,
		"dark primary": ThemePaletteDark.Primary, "dark secondary": ThemePaletteDark.Secondary,
		"dark accent": ThemePaletteDark.Accent, "dark success": ThemePaletteDark.Success,
		"dark warning": ThemePaletteDark.Warning, "dark error": ThemePaletteDark.Error,
		"dark info": ThemePaletteDark.Info, "dark surface": ThemePaletteDark.Surface,
		"dark surface alt": ThemePaletteDark.SurfaceAlt, "dark border": ThemePaletteDark.Border,
		"dark muted": ThemePaletteDark.Muted, "light background": ThemePaletteLight.Background,
		"light foreground": ThemePaletteLight.Foreground, "light primary": ThemePaletteLight.Primary,
		"light secondary": ThemePaletteLight.Secondary, "light accent": ThemePaletteLight.Accent,
		"light success": ThemePaletteLight.Success, "light warning": ThemePaletteLight.Warning,
		"light error": ThemePaletteLight.Error, "light info": ThemePaletteLight.Info,
		"light surface": ThemePaletteLight.Surface, "light surface alt": ThemePaletteLight.SurfaceAlt,
		"light border": ThemePaletteLight.Border, "light muted": ThemePaletteLight.Muted,
	} {
		if value == "" {
			t.Errorf("%s must not be empty", name)
		}
	}
}

func TestDocumentationCSSUsesThemePalettesWithoutFormattingTokens(t *testing.T) {
	css := DocumentationCSS()
	for _, want := range []string{":root,html.theme-dark", "html.theme-light", ThemePaletteDark.Background, ThemePaletteLight.Background, "#swagger-ui", "#graphiql", "graphiql-session-header", "padding-block-end:var(--space-2)"} {
		if !strings.Contains(css, want) {
			t.Errorf("DocumentationCSS() is missing %q", want)
		}
	}
	if strings.Contains(css, "__DARK_PALETTE__") || strings.Contains(css, "__LIGHT_PALETTE__") {
		t.Fatal("DocumentationCSS() left a palette placeholder unreplaced")
	}
}
