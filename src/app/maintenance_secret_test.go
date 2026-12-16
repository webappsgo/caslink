package app

import "testing"

func TestParseSecretRotationOptions(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		want    secretRotationOptions
		wantErr bool
	}{
		{
			name: "valid encryption rotation",
			args: []string{"encryption_key", "--reason", "planned key rotation", "--confirm", "encryption_key", "--token-file", "-"},
			want: secretRotationOptions{name: "encryption_key", reason: "planned key rotation", confirm: "encryption_key", tokenFile: "-"},
		},
		{
			name:    "unsupported secret",
			args:    []string{"cookie_signing_key", "--reason", "planned key rotation"},
			wantErr: true,
		},
		{
			name:    "reason required",
			args:    []string{"installation_secret"},
			wantErr: true,
		},
		{
			name:    "unknown option",
			args:    []string{"installation_secret", "--token", "secret"},
			wantErr: true,
		},
		{
			name:    "duplicate reason",
			args:    []string{"installation_secret", "--reason", "first planned rotation", "--reason", "second planned rotation"},
			wantErr: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseSecretRotationOptions(test.args)
			if (err != nil) != test.wantErr {
				t.Fatalf("parseSecretRotationOptions() error = %v, wantErr %v", err, test.wantErr)
			}
			if err == nil && got != test.want {
				t.Fatalf("parseSecretRotationOptions() = %#v, want %#v", got, test.want)
			}
		})
	}
}
