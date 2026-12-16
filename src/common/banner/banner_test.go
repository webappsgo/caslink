package banner

import (
	"strings"
	"testing"
)

type countingStringWriter struct {
	calls int
	value string
}

func (writer *countingStringWriter) WriteString(value string) (int, error) {
	writer.calls++
	writer.value = value
	return len(value), nil
}

func sampleBanner() Banner {
	return Banner{
		Groups: [][]Line{
			{{Plain: "caslink · 1.2.3", Fancy: "🚀 caslink · 📦 1.2.3"}},
			{{Icon: "🔒", Plain: "Running in mode: production"}},
			{{Icon: "📡", Plain: "Listening on https://example.test"}},
		},
		Micro: "caslink https://example.test",
		After: []string{"Admin token (shown once): adm_example"},
	}
}

func TestRenderSelectsResponsiveLayouts(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "")
	banner := sampleBanner()
	tests := []struct {
		name     string
		width    int
		terminal bool
		emoji    bool
		want     []string
		unwant   []string
	}{
		{name: "micro", width: 39, terminal: true, emoji: true, want: []string{"caslink https://example.test", "Admin token"}, unwant: []string{"Running in mode", "🚀"}},
		{name: "medium", width: 50, terminal: true, emoji: true, want: []string{"caslink · 1.2.3", "Running in mode", "Admin token"}, unwant: []string{"🚀", "╭"}},
		{name: "large", width: 70, terminal: true, emoji: true, want: []string{"🚀 caslink", "🔒 Running in mode", "Admin token"}, unwant: []string{"╭"}},
		{name: "plain service output", width: 120, terminal: false, emoji: true, want: []string{"caslink · 1.2.3", "Running in mode", "Listening on", "Admin token"}, unwant: []string{"🚀", "╭"}},
		{name: "emoji disabled", width: 120, terminal: true, emoji: false, want: []string{"caslink · 1.2.3", "Listening on"}, unwant: []string{"🚀", "╭"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := render(banner, test.width, test.terminal, test.emoji)
			for _, want := range test.want {
				if !strings.Contains(got, want) {
					t.Errorf("render() missing %q in %q", want, got)
				}
			}
			for _, unwanted := range test.unwant {
				if strings.Contains(got, unwanted) {
					t.Errorf("render() unexpectedly contains %q in %q", unwanted, got)
				}
			}
		})
	}
}

func TestRenderBoxSeparatesGroupsAndFallsBackWhenTooWide(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "")
	banner := sampleBanner()
	boxed := render(banner, 120, true, true)
	if !strings.Contains(boxed, "╭") || !strings.Contains(boxed, "├") || !strings.Contains(boxed, "╰") {
		t.Fatalf("wide layout is not grouped in a box: %q", boxed)
	}
	if strings.Index(boxed, "Admin token") < strings.Index(boxed, "╰") {
		t.Fatalf("after-lines were included in the box: %q", boxed)
	}
	banner.Groups[2][0].Plain += " " + strings.Repeat("long-url", 10)
	banner.Groups[2][0].Icon = "📡"
	fallback := render(banner, 80, true, true)
	if strings.Contains(fallback, "╭") || !strings.Contains(fallback, "🚀 caslink") {
		t.Fatalf("oversized boxed line did not fall back to large layout: %q", fallback)
	}
}

func TestRenderNoColorAndDumbTerminalUsePlainLines(t *testing.T) {
	banner := sampleBanner()
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	noColor := render(banner, 120, true, true)
	if strings.Contains(noColor, "🚀") || strings.Contains(noColor, "╭") || !strings.Contains(noColor, "Listening on") {
		t.Fatalf("NO_COLOR output = %q", noColor)
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	dumb := render(banner, 120, true, true)
	if strings.Contains(dumb, "🚀") || strings.Contains(dumb, "╭") || !strings.Contains(dumb, "Listening on") {
		t.Fatalf("TERM=dumb output = %q", dumb)
	}
}

func TestPrintWritesWholeBannerOnce(t *testing.T) {
	writer := &countingStringWriter{}
	printTo(writer, sampleBanner())
	if writer.calls != 1 {
		t.Fatalf("WriteString calls = %d, want 1", writer.calls)
	}
	if !strings.Contains(writer.value, "Admin token (shown once)") {
		t.Fatalf("single write omitted after-line disclosure: %q", writer.value)
	}
}
