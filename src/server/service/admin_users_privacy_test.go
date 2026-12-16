package service

import "testing"

func TestMaskAdminUserEmail(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: "jane@example.com", want: "j***e@e***.com"},
		{input: "j@example.com", want: "j***@e***.com"},
		{input: "invalid", want: "***"},
		{input: "@example.com", want: "***"},
	}
	for _, test := range tests {
		if got := maskAdminUserEmail(test.input); got != test.want {
			t.Errorf("maskAdminUserEmail(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}
