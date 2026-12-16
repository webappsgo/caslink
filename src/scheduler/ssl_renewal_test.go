package scheduler

import (
	"context"
	"testing"
)

func TestSSLRenewalUsesConfiguredCallback(t *testing.T) {
	s := &Scheduler{}
	called := false
	s.SetSSLRenewer(func(ctx context.Context) error {
		called = true
		if ctx == nil {
			t.Fatal("SSL renewal callback received nil context")
		}
		return nil
	})
	if err := s.renewSSL(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("SSL renewal callback was not invoked")
	}
}
