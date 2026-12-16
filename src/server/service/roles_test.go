package service

import (
	"errors"
	"testing"
)

func TestUserRoleSeedPreservesDatabaseEditsAndMigratesLegacyAssignments(t *testing.T) {
	st := newFullSchemaStore(t)
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)`, "legacy-admin", "legacy@example.test", "hash", "admin"); err != nil {
		t.Fatalf("insert legacy user: %v", err)
	}
	roles := NewUserRoleService(st)
	seeds := []UserRoleSeed{
		{Name: "admin", Permissions: []string{"read", "write", "delete", "moderate"}},
		{Name: "user", Permissions: []string{"read"}},
	}
	if err := roles.Seed(t.Context(), seeds); err != nil {
		t.Fatalf("seed roles: %v", err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO users (username, email, password_hash, role_id) VALUES (?, ?, ?, ?)`, "invalid-role", "invalid-role@example.test", "hash", "missing-role"); err == nil {
		t.Fatal("users.role_id accepted a nonexistent server role")
	}
	var assignedRole string
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT role_id FROM users WHERE username = ?`, "legacy-admin").Scan(&assignedRole); err != nil {
		t.Fatalf("read migrated user role: %v", err)
	}
	if assignedRole != "admin" {
		t.Fatalf("migrated role = %q, want admin", assignedRole)
	}
	if _, err := roles.Update(t.Context(), "admin", nil, &[]string{"read"}); err != nil {
		t.Fatalf("edit seeded role permissions: %v", err)
	}
	if err := roles.Seed(t.Context(), []UserRoleSeed{{Name: "admin", Permissions: []string{"read", "write", "delete", "moderate"}}, seeds[1]}); err != nil {
		t.Fatalf("reseed roles: %v", err)
	}
	admin, err := roles.Get(t.Context(), "admin")
	if err != nil {
		t.Fatalf("reload admin role: %v", err)
	}
	if len(admin.Permissions) != 1 || admin.Permissions[0] != "read" {
		t.Fatalf("YAML seed overwrote database edit: %+v", admin.Permissions)
	}
}

func TestUserRoleCRUDValidatesAndReassignsUsersAtomically(t *testing.T) {
	st := newFullSchemaStore(t)
	roles := NewUserRoleService(st)
	if err := roles.Seed(t.Context(), []UserRoleSeed{{Name: "admin", Permissions: []string{"read", "write", "delete", "moderate"}}, {Name: "user", Permissions: []string{"read"}}}); err != nil {
		t.Fatalf("seed built-in roles: %v", err)
	}
	if _, err := roles.Create(t.Context(), "Bad Name", []string{"read"}); !errors.Is(err, ErrRoleValidation) {
		t.Fatalf("invalid role name error = %v, want validation error", err)
	}
	if _, err := roles.Create(t.Context(), "moderator", []string{"own_everything"}); !errors.Is(err, ErrRoleValidation) {
		t.Fatalf("unknown permission error = %v, want validation error", err)
	}
	created, err := roles.Create(t.Context(), " Moderator ", []string{"moderate", "read"})
	if err != nil {
		t.Fatalf("create normalized role: %v", err)
	}
	if created.Name != "moderator" || created.Builtin {
		t.Fatalf("unexpected role after creation: %+v", created)
	}
	if _, err := roles.Create(t.Context(), "moderator", []string{"read"}); !errors.Is(err, ErrRoleConflict) {
		t.Fatalf("duplicate role error = %v, want conflict", err)
	}
	if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO users (username, email, password_hash, role_id) VALUES (?, ?, ?, ?)`, "moderated-user", "moderated@example.test", "hash", created.ID); err != nil {
		t.Fatalf("insert role-assigned user: %v", err)
	}
	if err := roles.Delete(t.Context(), created.ID, "missing-role"); !errors.Is(err, ErrRoleNotFound) {
		t.Fatalf("stale replacement error = %v, want not found", err)
	}
	if err := roles.Delete(t.Context(), "admin", "user"); !errors.Is(err, ErrRoleBuiltin) {
		t.Fatalf("built-in deletion error = %v, want built-in error", err)
	}
	if err := roles.Delete(t.Context(), created.ID, "user"); err != nil {
		t.Fatalf("delete role with replacement: %v", err)
	}
	var assignedRole string
	if err := st.UsersDB.QueryRowContext(t.Context(), `SELECT role_id FROM users WHERE username = ?`, "moderated-user").Scan(&assignedRole); err != nil {
		t.Fatalf("read reassigned user role: %v", err)
	}
	if assignedRole != "user" {
		t.Fatalf("user role after deletion = %q, want user", assignedRole)
	}
	if _, err := roles.Get(t.Context(), created.ID); !errors.Is(err, ErrRoleNotFound) {
		t.Fatalf("deleted role lookup error = %v, want not found", err)
	}
}
