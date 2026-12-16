package service

import (
	"context"
	"testing"
)

func TestUserAdminServiceMasksEmailInListAndDetail(t *testing.T) {
	st := newFullSchemaStore(t)
	if _, err := st.UsersDB.ExecContext(context.Background(),
		`INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)`,
		"privacy-user", "jane@example.com", mustHashPassword(t, "correct-horse-battery")); err != nil {
		t.Fatal(err)
	}
	service := NewUserAdminService(st)
	users, total, err := service.ListUsers(context.Background(), 1, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(users) != 1 || users[0].Email != "j***e@e***.com" {
		t.Fatalf("listed users = %+v total=%d", users, total)
	}
	detail, err := service.GetUser(context.Background(), users[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Email != "j***e@e***.com" {
		t.Fatalf("detail email = %q, want masked value", detail.Email)
	}
}
