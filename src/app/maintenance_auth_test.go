package app

import (
	"bufio"
	"errors"
	"os"
	"testing"
)

func TestAuthorizeModeChangeRequiresRootOrServiceAccountAuthentication(t *testing.T) {
	t.Run("elevated account is allowed", func(t *testing.T) {
		called := false
		if err := authorizeModeChange(true, false, func() error { called = true; return errors.New("unexpected auth") }); err != nil {
			t.Fatalf("authorizeModeChange() error = %v", err)
		}
		if called {
			t.Fatal("elevated account unexpectedly prompted for administrator credentials")
		}
	})
	t.Run("service account authenticates", func(t *testing.T) {
		called := false
		if err := authorizeModeChange(false, true, func() error { called = true; return nil }); err != nil {
			t.Fatalf("authorizeModeChange() error = %v", err)
		}
		if !called {
			t.Fatal("service account did not authenticate")
		}
	})
	t.Run("service account rejects invalid credentials", func(t *testing.T) {
		want := errors.New("invalid credentials")
		if err := authorizeModeChange(false, true, func() error { return want }); !errors.Is(err, want) {
			t.Fatalf("authorizeModeChange() error = %v, want %v", err, want)
		}
	})
	t.Run("unrelated account is rejected", func(t *testing.T) {
		if err := authorizeModeChange(false, false, nil); err == nil {
			t.Fatal("unrelated account was authorized")
		}
	})
	t.Run("service account requires an authenticator", func(t *testing.T) {
		if err := authorizeModeChange(false, true, nil); err == nil {
			t.Fatal("service account was authorized without an authenticator")
		}
	})
}

func TestReadMaintenanceInputPreservesCredentialsFromNonTerminal(t *testing.T) {
	readerPipe, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := readerPipe.Close(); err != nil {
			t.Errorf("close credential reader pipe: %v", err)
		}
	}()
	if _, err := writer.WriteString("operator\ncorrect horse battery staple\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	previous := os.Stdin
	os.Stdin = readerPipe
	t.Cleanup(func() { os.Stdin = previous })
	reader := bufio.NewReader(readerPipe)
	username, err := readMaintenanceInput(reader, "", false)
	if err != nil || username != "operator" {
		t.Fatalf("username = %q, error = %v", username, err)
	}
	password, err := readMaintenanceInput(reader, "", true)
	if err != nil || password != "correct horse battery staple" {
		t.Fatalf("password = %q, error = %v", password, err)
	}
}

func TestIsCaslinkServiceAccount(t *testing.T) {
	for _, test := range []struct {
		username string
		want     bool
	}{
		{username: "caslink", want: true},
		{username: `NT SERVICE\caslink`, want: true},
		{username: "administrator", want: false},
		{username: "", want: false},
	} {
		if got := isCaslinkServiceAccount(test.username); got != test.want {
			t.Errorf("isCaslinkServiceAccount(%q) = %t, want %t", test.username, got, test.want)
		}
	}
}
