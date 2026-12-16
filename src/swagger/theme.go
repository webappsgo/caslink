package swagger

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/webappsgo/caslink/src/common/theme"
)

// Theme constants for Swagger UI
const (
	ThemeDark  = "dark"
	ThemeLight = "light"
	ThemeAuto  = "auto"
)

// GetTheme returns the appropriate theme based on request or config
func GetTheme(requestedTheme string, configTheme string) string {
	// Priority: request > config > default (dark)
	if requestedTheme != "" {
		switch requestedTheme {
		case ThemeDark, ThemeLight, ThemeAuto:
			return requestedTheme
		}
	}

	if configTheme != "" {
		switch configTheme {
		case ThemeDark, ThemeLight, ThemeAuto:
			return configTheme
		}
	}

	// Default to dark theme
	return ThemeDark
}

// GeneratedThemeCSS returns theme variables derived from the shared palette.
func GeneratedThemeCSS() ([]byte, string) {
	body := []byte(theme.DocumentationCSS())
	stamp := sha256.Sum256(body)
	return body, hex.EncodeToString(stamp[:])
}
