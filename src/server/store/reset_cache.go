package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/webappsgo/caslink/src/config"
)

func ClearApplicationCache(ctx context.Context, cacheCfg config.CacheConfig, configDir string) (err error) {
	if ctx == nil {
		return errors.New("cache reset requires a context")
	}
	if cacheCfg.Type != "valkey" && cacheCfg.Type != "redis" {
		return nil
	}
	client, err := openCache(cacheCfg, configDir)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close application cache client: %w", closeErr)
		}
	}()
	prefix := strings.TrimSpace(cacheCfg.Prefix)
	if prefix == "" {
		prefix = "caslink:"
	}
	var cursor uint64
	for {
		keys, next, scanErr := client.Scan(ctx, cursor, prefix+"*", 1000).Result()
		if scanErr != nil {
			return fmt.Errorf("scan application cache keys: %w", scanErr)
		}
		if len(keys) > 0 {
			if err := client.Del(ctx, keys...).Err(); err != nil {
				return fmt.Errorf("delete application cache keys: %w", err)
			}
		}
		cursor = next
		if cursor == 0 {
			return nil
		}
	}
}
