package config

import (
	"path/filepath"
	"time"
)

const (
	DatabaseMirrorSyncInterval = 30 * time.Second
	DatabaseMirrorMaxAge       = time.Hour
)

func DatabaseMirrorPath(dataDir string) string {
	return filepath.Join(dataDir, "db", "cache.db")
}
