package server

import (
	"context"
	"net/http"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/server/store"
)

func (s *Server) APIAdminStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	now := time.Now().UTC()
	check := map[string]string{"status": "ok", "code": "database_ok"}
	health := "ok"
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	if s.store == nil || s.store.ServerDB == nil || s.store.ServerDB.PingContext(ctx) != nil {
		check = map[string]string{"status": "error", "code": "database_unavailable"}
		health = "degraded"
	}
	uptime := now.Sub(s.startedAt).Seconds()
	if uptime < 0 {
		uptime = 0
	}
	writeAdminJSON(w, map[string]any{
		"version": s.Version, "started_at": s.startedAt.Format(time.RFC3339),
		"uptime_seconds": uptime, "health": health, "checks": map[string]any{"database": check},
	})
}

func (s *Server) APIAdminStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	now := time.Now().UTC()
	startedAt := s.startedAt
	if startedAt.IsZero() {
		startedAt = now
	}
	requests := atomic.LoadInt64(&s.reqTotal)
	seconds := now.Sub(startedAt).Seconds()
	if seconds < 1 {
		seconds = 1
	}
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	var databaseConnections any
	if s.store != nil && s.store.ServerDB != nil && s.store.UsersDB != nil {
		databaseConnections = s.store.ServerDB.Stats().OpenConnections + s.store.UsersDB.Stats().OpenConnections
	}
	data := map[string]any{
		"interval_at": now.Format(time.RFC3339), "requests_total": requests,
		"requests_per_second": float64(requests) / seconds,
		"active_requests":     atomic.LoadInt64(&s.activeConn), "goroutines": runtime.NumGoroutine(),
		"memory_bytes": memory.Alloc, "database_connections": databaseConnections,
		"users": nil, "orgs": nil, "resources": nil,
	}
	if s.store != nil {
		data["users"] = aggregateCount(r.Context(), s.store.UsersDB, "SELECT COUNT(*) FROM users")
		if s.config.Server.Orgs.Enabled {
			data["orgs"] = aggregateCount(r.Context(), s.store.UsersDB, "SELECT COUNT(*) FROM organizations")
		}
		data["resources"] = aggregateCount(r.Context(), s.store.UsersDB, "SELECT COUNT(*) FROM urls")
	}
	writeAdminJSON(w, data)
}

func writeAdminJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = jsonutil.Write(w, value)
}

func aggregateCount(ctx context.Context, db store.DatabaseAccess, query string) any {
	if db == nil {
		return nil
	}
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var count int64
	if err := db.QueryRowContext(queryCtx, query).Scan(&count); err != nil {
		return nil
	}
	return count
}
