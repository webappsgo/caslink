package validate

import (
	"testing"
)

func TestValidUsername(t *testing.T) {
	tests := []struct {
		name     string
		username string
		isAdmin  bool
		wantErr  bool
	}{
		// Valid names
		{name: "simple lowercase", username: "alice", wantErr: false},
		{name: "with numbers", username: "alice42", wantErr: false},
		{name: "with hyphen", username: "alice-bob", wantErr: false},
		{name: "exactly 2 chars", username: "ab", wantErr: false},
		{name: "exactly 39 chars", username: "abcdefghijklmnopqrstuvwxyz1234567890123", wantErr: false},

		// Too short
		{name: "1 char", username: "a", wantErr: true},
		{name: "empty", username: "", wantErr: true},

		// Too long
		{name: "40 chars", username: "abcdefghijklmnopqrstuvwxyz12345678901234", wantErr: true},

		// Starts with a non-alphanumeric character
		{name: "starts with digit", username: "1alice", wantErr: false},
		{name: "starts with hyphen", username: "-alice", wantErr: true},

		// Ends with special char
		{name: "ends with hyphen", username: "alice-", wantErr: true},

		// Mixed case is normalized to lowercase — "Alice" becomes "alice" which is valid
		{name: "mixed case normalized", username: "Alice", wantErr: false},
		// Purely uppercase after normalization still valid if otherwise fine
		{name: "all caps normalized", username: "ALICE", wantErr: false},

		// Special characters
		{name: "space", username: "alice bob", wantErr: true},
		{name: "dot", username: "alice.bob", wantErr: true},
		{name: "at sign", username: "alice@bob", wantErr: true},

		// Consecutive special chars
		{name: "double underscore", username: "alice__bob", wantErr: true},
		{name: "double hyphen", username: "alice--bob", wantErr: true},
		{name: "underscore rejected", username: "alice_bob", wantErr: true},
		{name: "NFKC normalized", username: "ａｌｉｃｅ", wantErr: false},
		{name: "reserved NFKC alias", username: "ａｄｍｉｎ", wantErr: true},
		{name: "reserved leading at alias", username: "@admin", wantErr: true},

		// Blocklisted words
		{name: "admin exact", username: "admin", wantErr: true},
		{name: "root exact", username: "root", wantErr: true},
		{name: "api exact", username: "api", wantErr: true},

		// Critical terms as substrings
		{name: "contains admin", username: "myadmin1", wantErr: true},
		{name: "contains root", username: "myroot1x", wantErr: true},

		// Admins skip the additional username blocklist, but still honor reserved names.
		{name: "valid admin name", username: "steward", isAdmin: true, wantErr: false},
		{name: "reserved admin name", username: "admin", isAdmin: true, wantErr: true},
		{name: "reserved root admin name", username: "root", isAdmin: true, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateUsername(tc.username, tc.isAdmin)
			if tc.wantErr && err == nil {
				t.Errorf("expected error for username %q, got nil", tc.username)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("unexpected error for username %q: %v", tc.username, err)
			}
		})
	}
}

func TestValidateUsernameWithCustomNames(t *testing.T) {
	custom := []string{"  Ｒeserved-name  ", "blocked-handle"}
	for _, tc := range []struct {
		name    string
		user    string
		admin   bool
		wantErr bool
	}{
		{name: "normalized custom exact match", user: "reserved-name", wantErr: true},
		{name: "custom names do not block substrings", user: "my-blocked-handle", wantErr: false},
		{name: "admin is exempt from custom names", user: "blocked-handle", admin: true, wantErr: false},
		{name: "built in blocklist still applies", user: "admin", wantErr: true},
		{name: "health route is reserved", user: "healthz", wantErr: true},
		{name: "metrics route is reserved", user: "metrics", wantErr: true},
		{name: "swagger route is reserved", user: "swagger", wantErr: true},
		{name: "autodiscovery route is reserved", user: "autodiscover", wantErr: true},
		{name: "public about page is reserved", user: "about", wantErr: true},
		{name: "documentation route is reserved", user: "docs", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateUsernameWithCustomNames(tc.user, tc.admin, custom); (err != nil) != tc.wantErr {
				t.Fatalf("ValidateUsernameWithCustomNames(%q, %t) error = %v, wantErr %t", tc.user, tc.admin, err, tc.wantErr)
			}
		})
	}
}
