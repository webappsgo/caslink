package tmpl

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

var runtimeAccentPattern = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// RuntimeCSS renders the configuration-dependent token stylesheet. An empty
// result means that all runtime tokens use their built-in defaults.
func RuntimeCSS(accent string, toastDuration, warningDuration int) ([]byte, string) {
	var css strings.Builder
	css.WriteString("@layer tokens {\n")
	if toastDuration != 3 || warningDuration != 5 {
		fmt.Fprintf(&css, ":root { --toast-duration: %ds; --toast-duration-warning: %ds; }\n", toastDuration, warningDuration)
	}
	if runtimeAccentPattern.MatchString(accent) {
		dark := contrastAccent(accent, "#282a36", true)
		light := contrastAccent(accent, "#ffffff", false)
		fmt.Fprintf(&css, ":root { --color-primary: %s; --color-primary-bg: %s; }\n", dark, tint(dark, 15))
		fmt.Fprintf(&css, "html.theme-light { --color-primary: %s; --color-primary-bg: %s; }\n", light, tint(light, 12))
		fmt.Fprintf(&css, "@media (prefers-color-scheme: light) { html.theme-auto { --color-primary: %s; --color-primary-bg: %s; } }\n", light, tint(light, 12))
	}
	if css.Len() == len("@layer tokens {\n") {
		return nil, ""
	}
	css.WriteString("}\n")
	body := []byte(css.String())
	sum := sha256.Sum256(body)
	return body, hex.EncodeToString(sum[:])
}

// RuntimeCSSURL returns a configuration-hash URL, or an empty string when no
// runtime stylesheet is needed.
func RuntimeCSSURL(baseURL, accent string, toastDuration, warningDuration int) string {
	_, stamp := RuntimeCSS(accent, toastDuration, warningDuration)
	if stamp == "" {
		return ""
	}
	return TemplatePath(baseURL, "/static/css/runtime.css") + "?v=" + stamp
}

func tint(color string, alpha int) string {
	red, green, blue := parseRGB(color)
	return fmt.Sprintf("rgb(%d %d %d / %d%%)", red, green, blue, alpha)
}

func contrastAccent(color, background string, lighten bool) string {
	r, g, b := parseRGB(color)
	br, bg, bb := parseRGB(background)
	if contrastRatio(r, g, b, br, bg, bb) >= 4.5 {
		return strings.ToLower(color)
	}
	hue, saturation, lightness := rgbToHSL(r, g, b)
	for range 100 {
		if lighten {
			lightness = math.Min(1, lightness+0.01)
		} else {
			lightness = math.Max(0, lightness-0.01)
		}
		r, g, b = hslToRGB(hue, saturation, lightness)
		if contrastRatio(r, g, b, br, bg, bb) >= 4.5 {
			return fmt.Sprintf("#%02x%02x%02x", r, g, b)
		}
	}
	return fmt.Sprintf("#%02x%02x%02x", r, g, b)
}

func parseRGB(color string) (int, int, int) {
	if !runtimeAccentPattern.MatchString(color) {
		return 0, 0, 0
	}
	value, _ := strconv.ParseUint(color[1:], 16, 32)
	return int(value >> 16), int((value >> 8) & 0xff), int(value & 0xff)
}

func contrastRatio(r, g, b, br, bg, bb int) float64 {
	first, second := luminance(r, g, b), luminance(br, bg, bb)
	if first < second {
		first, second = second, first
	}
	return (first + 0.05) / (second + 0.05)
}

func luminance(r, g, b int) float64 {
	linear := func(value int) float64 {
		channel := float64(value) / 255
		if channel <= 0.04045 {
			return channel / 12.92
		}
		return math.Pow((channel+0.055)/1.055, 2.4)
	}
	return 0.2126*linear(r) + 0.7152*linear(g) + 0.0722*linear(b)
}

func rgbToHSL(r, g, b int) (float64, float64, float64) {
	rf, gf, bf := float64(r)/255, float64(g)/255, float64(b)/255
	maxValue, minValue := math.Max(rf, math.Max(gf, bf)), math.Min(rf, math.Min(gf, bf))
	delta := maxValue - minValue
	lightness := (maxValue + minValue) / 2
	if delta == 0 {
		return 0, 0, lightness
	}
	saturation := delta / (1 - math.Abs(2*lightness-1))
	var hue float64
	switch maxValue {
	case rf:
		hue = math.Mod((gf-bf)/delta, 6)
	case gf:
		hue = (bf-rf)/delta + 2
	default:
		hue = (rf-gf)/delta + 4
	}
	hue *= 60
	if hue < 0 {
		hue += 360
	}
	return hue, saturation, lightness
}

func hslToRGB(hue, saturation, lightness float64) (int, int, int) {
	chroma := (1 - math.Abs(2*lightness-1)) * saturation
	x := chroma * (1 - math.Abs(math.Mod(hue/60, 2)-1))
	var r, g, b float64
	switch {
	case hue < 60:
		r, g = chroma, x
	case hue < 120:
		r, g = x, chroma
	case hue < 180:
		g, b = chroma, x
	case hue < 240:
		g, b = x, chroma
	case hue < 300:
		r, b = x, chroma
	default:
		r, b = chroma, x
	}
	m := lightness - chroma/2
	return int(math.Round((r + m) * 255)), int(math.Round((g + m) * 255)), int(math.Round((b + m) * 255))
}
