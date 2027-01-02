package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

func OpenStoreWithResetCheck(dbCfg config.DatabaseConfig, cacheCfg config.CacheConfig, configDir, dataDir string, backupDirs ...string) (*Store, error) {
	if config.AppReset {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		targets := resetConnectionTargets(dbCfg, dataDir)
		stale := false
		states := make([]ResetDatabaseState, 0, len(targets))
		for _, target := range targets {
			state, err := InspectResetDatabase(ctx, target.config, dataDir)
			if err != nil {
				return nil, fmt.Errorf("inspect database before schema startup: %w", err)
			}
			states = append(states, state)
			if state.HasApplicationTables && resetVersionIsStale(state.SpecVersion) {
				stale = true
			}
		}
		if stale {
			if err := orderResetOpenTargets(targets, states); err != nil {
				return nil, err
			}
			targetConfigs := make([]config.DatabaseConfig, 0, len(targets))
			for _, target := range targets {
				targetConfigs = append(targetConfigs, target.config)
			}
			if err := ClearApplicationCache(ctx, cacheCfg, configDir); err != nil {
				slog.Warn("application cache cleanup failed during database reset", "error", err)
			}
			if err := ResetApplicationDatabases(ctx, targetConfigs, cacheCfg, configDir, dataDir); err != nil {
				return nil, fmt.Errorf("reset database before schema startup: %w", err)
			}
		}
	}
	return OpenStoreWithRuntimeConfig(dbCfg, cacheCfg, configDir, dataDir, backupDirs...)
}

type resetOpenTarget struct {
	member string
	config config.DatabaseConfig
}

func resetConnectionTargets(primary config.DatabaseConfig, dataDir string) []resetOpenTarget {
	configuredPrimary := strings.TrimSpace(primary.URL) != "" || strings.TrimSpace(primary.Driver) != "" && !strings.EqualFold(strings.TrimSpace(primary.Driver), "sqlite")
	targets := make([]resetOpenTarget, 0, len(primary.Cluster)+2)
	if configuredPrimary || len(primary.Cluster) == 0 {
		targets = append(targets, resetOpenTarget{member: "primary", config: primary})
	}
	for _, member := range primary.Cluster {
		name := member.Type
		if member.Number > 0 {
			name = fmt.Sprintf("%d.%s", member.Number, member.Type)
		}
		targets = append(targets, resetOpenTarget{member: name, config: config.DatabaseConfig{
			Driver: member.Type, URL: member.URL, Host: member.Host, Port: member.Port,
			Name: member.Name, Username: member.Username, Password: member.Password,
			Token: member.Token, SSLMode: member.TLS.Mode, SSLCA: member.TLS.CA,
			SSLCert: member.TLS.Cert, SSLKey: member.TLS.Key,
		}})
	}
	if configuredPrimary || len(primary.Cluster) > 0 {
		targets = append(targets, resetOpenTarget{member: "mirror", config: config.DatabaseConfig{Driver: "sqlite", URL: config.DatabaseMirrorPath(dataDir)}})
	}
	return targets
}

func orderResetOpenTargets(targets []resetOpenTarget, states []ResetDatabaseState) error {
	type promotion struct {
		Member string `json:"member"`
		Epoch  *int64 `json:"epoch"`
	}
	var newest promotion
	for _, state := range states {
		if strings.TrimSpace(state.Promotion) == "" {
			continue
		}
		var candidate promotion
		if err := json.Unmarshal([]byte(state.Promotion), &candidate); err != nil || candidate.Member == "" || candidate.Epoch == nil || *candidate.Epoch < 0 {
			return errors.New("database promotion record is invalid")
		}
		if newest.Member == "" || *candidate.Epoch > *newest.Epoch {
			newest = candidate
		}
	}
	if newest.Member == "" {
		return nil
	}
	for index := range targets {
		if targets[index].member == newest.Member {
			promoted := targets[index]
			copy(targets[1:index+1], targets[0:index])
			targets[0] = promoted
			return nil
		}
	}
	return fmt.Errorf("database promotion record names unavailable member %q", newest.Member)
}
