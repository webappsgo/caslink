package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/caslink/src/server/store"
)

var (
	ErrRoleNotFound   = errors.New("role not found")
	ErrRoleBuiltin    = errors.New("built-in role cannot be renamed or deleted")
	ErrRoleConflict   = errors.New("role name already exists")
	ErrRoleValidation = errors.New("invalid role")
	roleNamePattern   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$`)
	rolePermissionSet = map[string]struct{}{"read": {}, "write": {}, "delete": {}, "moderate": {}}
)

// UserRole stores a regular-user permission role. Server Admin accounts use a
// separate account table and never receive these permissions.
type UserRole struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Permissions []string  `json:"permissions"`
	Builtin     bool      `json:"builtin"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// UserRoleSeed is a YAML-defined role whose stable ID is its normalized name.
type UserRoleSeed struct {
	Name        string
	Permissions []string
}

// UserRoleService persists regular-user roles in users.db.
type UserRoleService struct {
	store *store.Store
}

func NewUserRoleService(st *store.Store) *UserRoleService {
	return &UserRoleService{store: st}
}

// Seed inserts missing YAML-defined roles without overwriting database edits.
func (s *UserRoleService) Seed(ctx context.Context, seeds []UserRoleSeed) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		for _, seed := range seeds {
			name := normalizeRoleName(seed.Name)
			if !roleNamePattern.MatchString(name) {
				return fmt.Errorf("invalid YAML role name %q: %w", seed.Name, ErrRoleValidation)
			}
			permissions := normalizeRolePermissions(seed.Permissions)
			if err := validateRolePermissions(permissions); err != nil {
				return fmt.Errorf("YAML role %q: %w", name, err)
			}
			encoded, err := json.Marshal(permissions)
			if err != nil {
				return fmt.Errorf("encode role permissions: %w", err)
			}
			now := time.Now().UTC()
			if _, err := tx.ExecContext(ctx, `INSERT INTO server_roles (id, name, permissions_json, builtin, created_at, updated_at)
				SELECT ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM server_roles WHERE id = ? OR name = ?)`, name, name, string(encoded), true, now, now, name, name); err != nil {
				return fmt.Errorf("seed role %q: %w", name, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE users SET role_id = ? WHERE role = ? AND (role_id IS NULL OR role_id = 'user')`, name, name); err != nil {
				return fmt.Errorf("migrate users to role %q: %w", name, err)
			}
		}
		return nil
	})
}

// AssignDefaultRole migrates accounts without a role to the configured default.
func (s *UserRoleService) AssignDefaultRole(ctx context.Context, roleID string) error {
	if _, err := s.Get(ctx, roleID); err != nil {
		return fmt.Errorf("load default role: %w", err)
	}
	result, err := s.store.UsersDB.ExecContext(ctx, `UPDATE users SET role_id = ? WHERE role_id IS NULL`, roleID)
	if err != nil {
		return fmt.Errorf("assign default role: %w", err)
	}
	if _, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("confirm default role assignments: %w", err)
	}
	return nil
}

func (s *UserRoleService) List(ctx context.Context) ([]UserRole, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.store.UsersDB.QueryContext(ctx, `SELECT id, name, permissions_json, builtin, created_at, updated_at FROM server_roles ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list roles: %w", err)
	}
	defer func() { _ = rows.Close() }()
	roles := make([]UserRole, 0)
	for rows.Next() {
		var role UserRole
		var permissions string
		if err := rows.Scan(&role.ID, &role.Name, &permissions, &role.Builtin, &role.CreatedAt, &role.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan role: %w", err)
		}
		if err := json.Unmarshal([]byte(permissions), &role.Permissions); err != nil {
			return nil, fmt.Errorf("decode role permissions: %w", err)
		}
		roles = append(roles, role)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate roles: %w", err)
	}
	return roles, nil
}

func (s *UserRoleService) Get(ctx context.Context, id string) (*UserRole, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	role, err := scanUserRole(s.store.UsersDB.QueryRowContext(ctx, `SELECT id, name, permissions_json, builtin, created_at, updated_at FROM server_roles WHERE id = ?`, strings.TrimSpace(id)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRoleNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get role: %w", err)
	}
	return role, nil
}

func (s *UserRoleService) Create(ctx context.Context, name string, permissions []string) (*UserRole, error) {
	name = normalizeRoleName(name)
	permissions = normalizeRolePermissions(permissions)
	if !roleNamePattern.MatchString(name) || validateRolePermissions(permissions) != nil {
		return nil, ErrRoleValidation
	}
	if _, err := s.Get(ctx, name); err == nil {
		return nil, ErrRoleConflict
	} else if !errors.Is(err, ErrRoleNotFound) {
		return nil, err
	}
	now := time.Now().UTC()
	role := &UserRole{ID: uuid.NewString(), Name: name, Permissions: permissions, CreatedAt: now, UpdatedAt: now}
	encoded, err := json.Marshal(permissions)
	if err != nil {
		return nil, fmt.Errorf("encode role permissions: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := s.store.UsersDB.ExecContext(ctx, `INSERT INTO server_roles (id, name, permissions_json, builtin, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`, role.ID, name, string(encoded), false, now, now); err != nil {
		var existing string
		if queryErr := s.store.UsersDB.QueryRowContext(ctx, `SELECT id FROM server_roles WHERE name = ?`, name).Scan(&existing); queryErr == nil {
			return nil, ErrRoleConflict
		}
		return nil, fmt.Errorf("create role: %w", err)
	}
	return role, nil
}

func (s *UserRoleService) Update(ctx context.Context, id string, name *string, permissions *[]string) (*UserRole, error) {
	current, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	updatedName := current.Name
	if name != nil {
		updatedName = normalizeRoleName(*name)
		if !roleNamePattern.MatchString(updatedName) {
			return nil, ErrRoleValidation
		}
		if current.Builtin && updatedName != current.Name {
			return nil, ErrRoleBuiltin
		}
	}
	updatedPermissions := current.Permissions
	if permissions != nil {
		updatedPermissions = normalizeRolePermissions(*permissions)
		if err := validateRolePermissions(updatedPermissions); err != nil {
			return nil, err
		}
	}
	encoded, err := json.Marshal(updatedPermissions)
	if err != nil {
		return nil, fmt.Errorf("encode role permissions: %w", err)
	}
	now := time.Now().UTC()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result, err := s.store.UsersDB.ExecContext(ctx, `UPDATE server_roles SET name = ?, permissions_json = ?, updated_at = ? WHERE id = ?`, updatedName, string(encoded), now, id)
	if err != nil {
		var existing string
		if queryErr := s.store.UsersDB.QueryRowContext(ctx, `SELECT id FROM server_roles WHERE name = ? AND id <> ?`, updatedName, id).Scan(&existing); queryErr == nil {
			return nil, ErrRoleConflict
		}
		return nil, fmt.Errorf("update role: %w", err)
	}
	if count, err := result.RowsAffected(); err != nil || count == 0 {
		if err != nil {
			return nil, fmt.Errorf("confirm role update: %w", err)
		}
		return nil, ErrRoleNotFound
	}
	current.Name, current.Permissions, current.UpdatedAt = updatedName, updatedPermissions, now
	return current, nil
}

func (s *UserRoleService) Delete(ctx context.Context, id, replacementID string) error {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(replacementID) == "" || id == replacementID {
		return ErrRoleValidation
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var builtin bool
		if err := tx.QueryRowContext(ctx, `SELECT builtin FROM server_roles WHERE id = ?`, id).Scan(&builtin); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrRoleNotFound
			}
			return fmt.Errorf("load role for deletion: %w", err)
		}
		if builtin {
			return ErrRoleBuiltin
		}
		var replacementExists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM server_roles WHERE id = ?`, replacementID).Scan(&replacementExists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrRoleNotFound
			}
			return fmt.Errorf("load replacement role: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET role_id = ? WHERE role_id = ?`, replacementID, id); err != nil {
			return fmt.Errorf("reassign users to replacement role: %w", err)
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM server_roles WHERE id = ? AND builtin = ?`, id, false)
		if err != nil {
			return fmt.Errorf("delete role: %w", err)
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			if err != nil {
				return fmt.Errorf("confirm role deletion: %w", err)
			}
			return ErrRoleNotFound
		}
		return nil
	})
}

func scanUserRole(row *sql.Row) (*UserRole, error) {
	var role UserRole
	var permissions string
	if err := row.Scan(&role.ID, &role.Name, &permissions, &role.Builtin, &role.CreatedAt, &role.UpdatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(permissions), &role.Permissions); err != nil {
		return nil, fmt.Errorf("decode role permissions: %w", err)
	}
	return &role, nil
}

func normalizeRoleName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func normalizeRolePermissions(permissions []string) []string {
	set := make(map[string]struct{}, len(permissions))
	for _, permission := range permissions {
		set[strings.ToLower(strings.TrimSpace(permission))] = struct{}{}
	}
	normalized := make([]string, 0, len(set))
	for permission := range set {
		normalized = append(normalized, permission)
	}
	sort.Strings(normalized)
	return normalized
}

func validateRolePermissions(permissions []string) error {
	for _, permission := range permissions {
		if _, ok := rolePermissionSet[permission]; !ok {
			return fmt.Errorf("unknown permission %q: %w", permission, ErrRoleValidation)
		}
	}
	return nil
}
