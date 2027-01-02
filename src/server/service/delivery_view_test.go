package service

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestDeliveryViewIsEncryptedOwnerBoundAndSingleUse(t *testing.T) {
	st := newFullSchemaStore(t)
	delivery := NewDeliveryViewService(st)
	key := []byte("0123456789abcdef0123456789abcdef")
	ctx := context.Background()
	secret := "https://caslink.test/server/auth/invite/user/opaque-secret"
	cookieValue, err := delivery.Create(ctx, key, "admin", 41, "/server/admin/users/invites", secret)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cookieValue, secret) {
		t.Fatal("delivery cookie contains the one-time secret")
	}
	var encrypted string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT value_enc FROM delivery_views`).Scan(&encrypted); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encrypted, "enc:v1:") || strings.Contains(encrypted, secret) {
		t.Fatalf("stored delivery value is not encrypted: %q", encrypted)
	}
	if _, found, err := delivery.Consume(ctx, key, cookieValue, "admin", 42, "/server/admin/users/invites"); err != nil || found {
		t.Fatalf("wrong owner consumed delivery: found=%t err=%v", found, err)
	}
	got, found, err := delivery.Consume(ctx, key, cookieValue, "admin", 41, "/server/admin/users/invites")
	if err != nil || !found || got != secret {
		t.Fatalf("consume delivery = %q, %t, %v", got, found, err)
	}
	if got, found, err := delivery.Consume(ctx, key, cookieValue, "admin", 41, "/server/admin/users/invites"); err != nil || found || got != "" {
		t.Fatalf("second consume = %q, %t, %v", got, found, err)
	}
}

func TestDeliveryViewTTLIsOneMinute(t *testing.T) {
	if DeliveryViewTTL != time.Minute {
		t.Fatalf("delivery TTL = %s, want one minute", DeliveryViewTTL)
	}
}
