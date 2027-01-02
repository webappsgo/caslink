package service

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestLoggedInAdminUsernamesUsesDistinctUnexpiredSessions(t *testing.T) {
	st := newFullSchemaStore(t)
	ctx := context.Background()
	auth := NewAuthService(st)
	if err := auth.CreatePrimaryAdmin(ctx, "online-admin", "strong-online-password", "online@example.test"); err != nil {
		t.Fatal(err)
	}
	adminID, err := auth.PrimaryAdminID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO admins(username,email,password_hash) VALUES(?,?,?)`,
		"second-online-admin", "second@example.test", "test-password-hash"); err != nil {
		t.Fatal(err)
	}
	var secondID int64
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT id FROM admins WHERE username=?`, "second-online-admin").Scan(&secondID); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	for _, row := range []struct {
		id        int64
		expiresAt int64
	}{
		{adminID, now.Add(time.Hour).Unix()},
		{adminID, now.Add(2 * time.Hour).Unix()},
		{secondID, now.Add(-time.Second).Unix()},
	} {
		if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO admin_sessions(id,token_hash,admin_id,ip_address,expires_at) VALUES(?,?,?,?,?)`,
			"presence-"+time.Unix(row.expiresAt, 0).Format("150405"), "hash-"+time.Unix(row.expiresAt, 0).Format("150405"), row.id, "192.0.2.44", row.expiresAt); err != nil {
			t.Fatal(err)
		}
	}
	got, err := NewAdminPresenceService(st).LoggedInAdminUsernames(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"online-admin"}) {
		t.Fatalf("active admin usernames = %v, want one distinct unexpired username", got)
	}
}

func TestLoggedInAdminUsernamesReturnsEmptyAndSurfacesDatabaseFailure(t *testing.T) {
	st := newFullSchemaStore(t)
	ctx := context.Background()
	service := NewAdminPresenceService(st)
	got, err := service.LoggedInAdminUsernames(ctx, time.Now())
	if err != nil || len(got) != 0 {
		t.Fatalf("empty active admin usernames = %v, err=%v", got, err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `DROP TABLE admin_sessions`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.LoggedInAdminUsernames(ctx, time.Now()); err == nil {
		t.Fatal("missing admin_sessions table did not return a database error")
	}
}
