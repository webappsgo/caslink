package display

import "testing"

func TestColorEnabledPolicy(t *testing.T) {
	yes, no := true, false
	tests := []struct {
		name       string
		isTTY      bool
		terminal   string
		noColor    string
		configured *bool
		forced     *bool
		want       bool
	}{
		{name: "non tty ignores force", isTTY: false, forced: &yes, want: false},
		{name: "default tty enables", isTTY: true, terminal: "xterm", want: true},
		{name: "no color disables", isTTY: true, terminal: "xterm", noColor: "1", want: false},
		{name: "no color overrides config", isTTY: true, terminal: "xterm", noColor: "1", configured: &yes, want: false},
		{name: "config false disables", isTTY: true, terminal: "xterm", configured: &no, want: false},
		{name: "dumb blocks config", isTTY: true, terminal: "dumb", configured: &yes, want: false},
		{name: "force yes cannot override no color", isTTY: true, terminal: "dumb", noColor: "1", configured: &no, forced: &yes, want: false},
		{name: "force yes overrides dumb", isTTY: true, terminal: "dumb", configured: &no, forced: &yes, want: true},
		{name: "force no wins", isTTY: true, terminal: "xterm", configured: &yes, forced: &no, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := colorEnabled(test.isTTY, test.terminal, test.noColor, test.configured, test.forced); got != test.want {
				t.Fatalf("colorEnabled() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestEmojiEnabledPolicy(t *testing.T) {
	yes, no := true, false
	tests := []struct {
		name       string
		isTTY      bool
		terminal   string
		noColor    string
		configured *bool
		want       bool
	}{
		{name: "non tty", isTTY: false, configured: &yes, want: false},
		{name: "default tty", isTTY: true, terminal: "xterm", want: true},
		{name: "no color", isTTY: true, terminal: "xterm", noColor: "1", want: false},
		{name: "no color overrides explicit true", isTTY: true, terminal: "xterm", noColor: "1", configured: &yes, want: false},
		{name: "explicit false", isTTY: true, terminal: "xterm", configured: &no, want: false},
		{name: "dumb blocks explicit true", isTTY: true, terminal: "dumb", configured: &yes, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := emojiEnabled(test.isTTY, test.terminal, test.noColor, test.configured); got != test.want {
				t.Fatalf("emojiEnabled() = %t, want %t", got, test.want)
			}
		})
	}
}
