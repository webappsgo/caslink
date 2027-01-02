package service

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

// AdminPresenceService reads the usernames represented by active admin sessions.
type AdminPresenceService struct {
	store *store.Store
}

// NewAdminPresenceService creates an AdminPresenceService.
func NewAdminPresenceService(st *store.Store) *AdminPresenceService {
	return &AdminPresenceService{store: st}
}

// LoggedInAdminUsernames returns distinct usernames with an unexpired admin
// web session. It deliberately returns no session or client metadata.
func (s *AdminPresenceService) LoggedInAdminUsernames(ctx context.Context, now time.Time) ([]string, error) {
	if s == nil || s.store == nil || s.store.ServerDB == nil || s.store.UsersDB == nil {
		return nil, fmt.Errorf("admin presence store is unavailable")
	}
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.store.ServerDB.QueryContext(queryCtx,
		`SELECT DISTINCT admin_id FROM admin_sessions WHERE expires_at > ? ORDER BY admin_id`, now.UTC().Unix(),
	)
	if err != nil {
		return nil, fmt.Errorf("query active admin sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan active admin session owner: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate active admin sessions: %w", err)
	}
	usernames := make([]string, 0, len(ids))
	for _, id := range ids {
		var username string
		if err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT username FROM admins WHERE id=? AND COALESCE(disabled,0)=0`, id).Scan(&username); err != nil {
			return nil, fmt.Errorf("load active admin username: %w", err)
		}
		usernames = append(usernames, username)
	}
	sort.Strings(usernames)
	return usernames, nil
}
