package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/webappsgo/caslink/src/geoip"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
)

type blocklistCacheSummary struct {
	Sources    []blocklistCacheSource `json:"sources"`
	TotalRules int                    `json:"total_rules"`
}

type blocklistCacheSource struct {
	ID        string     `json:"id"`
	RuleCount int        `json:"rule_count"`
	UpdatedAt *time.Time `json:"updated_at"`
}

func blocklistCacheValue(stats []service.BlocklistSourceStats) blocklistCacheSummary {
	result := blocklistCacheSummary{Sources: make([]blocklistCacheSource, 0, len(stats))}
	for _, source := range stats {
		result.Sources = append(result.Sources, blocklistCacheSource{
			ID: source.ID, RuleCount: source.RuleCount, UpdatedAt: source.LastUpdated,
		})
		result.TotalRules += source.RuleCount
	}
	return result
}

func geoIPCacheValue(statuses []map[string]any) map[string]any {
	databases := make([]map[string]any, 0, len(statuses))
	for _, status := range statuses {
		databases = append(databases, map[string]any{
			"file":          status["file"],
			"database_type": status["database_type"],
			"build_epoch":   status["build_epoch"],
			"size":          status["size"],
		})
	}
	return map[string]any{"databases": databases}
}

func warmRuntimeMetadataCache(ctx context.Context, db *store.Store, blocklists *service.BlocklistManager, geo *geoip.Service) error {
	if db == nil || db.Cache == nil {
		return nil
	}
	cacheCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var result error
	if blocklists != nil {
		value := blocklistCacheValue(blocklists.Stats())
		if err := setMetadataCache(cacheCtx, db, "security:blocklist", value, time.Hour); err != nil {
			result = errors.Join(result, fmt.Errorf("write security:blocklist cache metadata: %w", err))
		}
	}
	if geo != nil {
		value := geoIPCacheValue(geo.DatabaseStatuses())
		if err := setMetadataCache(cacheCtx, db, "geoip:info", value, 7*24*time.Hour); err != nil {
			result = errors.Join(result, fmt.Errorf("write geoip:info cache metadata: %w", err))
		}
	}
	return result
}

func setMetadataCache(ctx context.Context, db *store.Store, key string, value any, ttl time.Duration) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode metadata: %w", err)
	}
	return db.Cache.Set(ctx, key, encoded, ttl).Err()
}

func logRuntimeMetadataCacheWarm(db *store.Store, blocklists *service.BlocklistManager, geo *geoip.Service) {
	if err := warmRuntimeMetadataCache(context.Background(), db, blocklists, geo); err != nil {
		log.Printf("cache metadata warm failed: %v", err)
	}
}
