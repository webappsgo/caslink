package validate

import "testing"

func TestValidateReservedName(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{name: "steward", want: false},
		{name: "ADMIN", want: true},
		{name: "@administrator", want: true},
		{name: "admin2", want: true},
		{name: "root10", want: true},
		{name: "_hidden", want: true},
		{name: ".well-known", want: true},
		{name: "caslink.json", want: true},
		{name: "ａｄｍｉｎ", want: true},
		{name: "alice", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateReservedName(test.name)
			if (err != nil) != test.want {
				t.Fatalf("ValidateReservedName(%q) error = %v, want error %v", test.name, err, test.want)
			}
		})
	}
}
