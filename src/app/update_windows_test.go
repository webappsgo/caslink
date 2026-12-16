//go:build windows

package app

import "testing"

func TestUpdateVersionsMatch(t *testing.T) {
	tests := []struct {
		name      string
		running   string
		attempted string
		want      bool
	}{
		{name: "stable tag prefix", running: "1.2.3", attempted: "v1.2.3", want: true},
		{name: "beta tag", running: "20261203000000-beta", attempted: "20261203000000-beta", want: true},
		{name: "different versions", running: "1.2.3", attempted: "v1.2.4"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := updateVersionsMatch(test.running, test.attempted); got != test.want {
				t.Fatalf("updateVersionsMatch(%q, %q) = %v, want %v", test.running, test.attempted, got, test.want)
			}
		})
	}
}
