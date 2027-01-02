package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/paths"
	"github.com/webappsgo/caslink/src/server/store"
)

func resetStaleInstallation(ctx context.Context, cfg config.ServerConfig) (bool, bool, string, error) {
	if !config.AppResetEnabled() {
		return false, false, "", nil
	}
	cfg.Paths = resetResolvedPaths(cfg.Paths)
	resetConfig, _, err := config.LoadResetConfigFromDir(cfg.Paths.Config)
	if err != nil {
		return false, false, "", err
	}
	configVersion, _, configRequiresReset, err := config.InspectConfigSpecVersion(cfg.Paths.Config)
	if err != nil {
		return false, false, "", err
	}
	dataHasStoredFile, err := resetDataHasStoredFile(cfg.Paths.Data)
	if err != nil {
		return false, false, "", fmt.Errorf("inspect application data before reset: %w", err)
	}
	databaseTargets := resetDatabaseConfigs(resetConfig.Server.Database, cfg.Paths.Data)
	databaseStates := make([]store.ResetDatabaseState, 0, len(databaseTargets))
	for _, target := range databaseTargets {
		database, inspectErr := store.InspectResetDatabase(ctx, target.config, cfg.Paths.Data)
		if inspectErr != nil {
			var unavailable *store.ResetDatabaseUnavailableError
			if errors.As(inspectErr, &unavailable) {
				fmt.Fprintf(os.Stderr, "WARN application reset skipped because a configured database member is unreachable; startup will enter maintenance mode: %v\n", unavailable)
				return false, false, "", nil
			}
			return false, false, "", fmt.Errorf("inspect configured database before reset: %w", inspectErr)
		}
		databaseStates = append(databaseStates, database)
	}
	databaseRequiresReset := false
	applicationDatabaseExists := false
	databaseVersion := ""
	for _, database := range databaseStates {
		if !database.HasApplicationTables {
			continue
		}
		applicationDatabaseExists = true
		if databaseVersion == "" {
			databaseVersion = database.SpecVersion
		}
		if resetVersionIsStale(database.SpecVersion) {
			databaseRequiresReset = true
		}
	}
	if err := orderResetTargetsByPromotion(databaseTargets, databaseStates); err != nil {
		return false, false, "", err
	}
	resetStarted := strings.TrimSpace(configVersion) == "0"
	configRecordExists := strings.TrimSpace(configVersion) != ""
	if !configRecordExists && dataHasStoredFile {
		configRequiresReset = true
	}
	configRequiresReset = configRequiresReset && (applicationDatabaseExists || configRecordExists || dataHasStoredFile || resetStarted)
	nodeStoreRequiresReset := databaseRequiresReset || configRequiresReset
	if !nodeStoreRequiresReset {
		return false, false, "", nil
	}
	if lock, ok := ctx.Value(instanceLockContextKey{}).(*instanceLock); ok && !lock.exclusive {
		if err := lock.upgrade(); err != nil {
			return false, false, "", err
		}
		didReset, configReset, version, err := resetStaleInstallation(ctx, cfg)
		if downgradeErr := lock.downgrade(); downgradeErr != nil {
			return false, false, "", fmt.Errorf("restore shared instance lock after reset: %w", downgradeErr)
		}
		return didReset, configReset, version, err
	}
	recorded := configVersion
	if databaseRequiresReset && (recorded == "" || databaseVersion < recorded) {
		recorded = databaseVersion
	}
	configDestination := cfg.Paths.ConfigInput
	if configDestination == "" {
		configDestination = cfg.Paths.Config
	}
	if nodeStoreRequiresReset {
		if err := config.CheckResetConfigPaths(cfg.Paths.Config, configDestination); err != nil {
			return false, false, "", err
		}
	}
	if databaseRequiresReset {
		if err := store.ClearApplicationCache(ctx, resetConfig.Cache, cfg.Paths.Config); err != nil {
			fmt.Fprintf(os.Stderr, "WARN application cache cleanup failed during reset: %v\n", err)
		}
		targetConfigs := make([]config.DatabaseConfig, 0, len(databaseTargets))
		for _, target := range databaseTargets {
			targetConfigs = append(targetConfigs, target.config)
		}
		if err := store.ResetApplicationDatabases(ctx, targetConfigs, resetConfig.Cache, cfg.Paths.Config, cfg.Paths.Data); err != nil {
			return false, false, "", fmt.Errorf("reset application databases: %w", err)
		}
	}
	if nodeStoreRequiresReset {
		if err := config.WriteResetConnectionFiles(cfg.Paths.Config, configDestination); err != nil {
			return false, false, "", err
		}
		if err := wipeResetDirectories(cfg.Paths, databaseRequiresReset); err != nil {
			return false, false, "", err
		}
		if err := config.WriteCompletedResetSpecVersion(configDestination); err != nil {
			return false, false, "", err
		}
	}
	return true, nodeStoreRequiresReset, recorded, nil
}

func resetDataHasStoredFile(dataDir string) (bool, error) {
	if strings.TrimSpace(dataDir) == "" {
		return false, nil
	}
	resolvedDataDir, err := paths.ResolveDirectory(dataDir)
	if err != nil {
		return false, err
	}
	dataDir = resolvedDataDir
	found := false
	err = filepath.WalkDir(dataDir, func(path string, entry os.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if filepath.Clean(path) == filepath.Clean(dataDir) || entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return found, nil
}

func resetResolvedPaths(current config.ServerPaths) config.ServerPaths {
	resolved := config.ResolveServerPathsForReload(current.Config, current)
	if resolved.DataSource == "config" {
		resolved.DataInput = absoluteResolvedInput(resolved.Data)
	}
	if resolved.CacheSource == "config" {
		resolved.CacheInput = absoluteResolvedInput(resolved.Cache)
	}
	if resolved.LogSource == "config" {
		resolved.LogInput = absoluteResolvedInput(resolved.Log)
	}
	if resolved.BackupSource == "config" {
		resolved.BackupInput = absoluteResolvedInput(resolved.Backup)
	}
	if resolved.DatabaseSource != "env" {
		resolved.Database = paths.GetDatabaseDir(resolved.Data)
		resolved.DatabaseInput = paths.GetDatabaseDir(resolved.DataInput)
		resolved.DatabaseSource = "data"
	}
	resolved.CacheTemp = filepath.Join(resolved.Cache, "tmp")
	return resolved
}

func checkServerPID(cfg config.ServerConfig) error {
	binaryName := cfg.CLI.BinaryName
	if binaryName == "" {
		binaryName = filepath.Base(os.Args[0])
	}
	pid, err := paths.CheckPIDFileReadOnly(cfg.Paths.PID, binaryName)
	if errors.Is(err, paths.ErrAlreadyRunning) {
		return &exitCodeError{code: 1, err: fmt.Errorf("%s is already running (PID %d); use --service stop first", binaryName, pid)}
	}
	if err != nil {
		return fmt.Errorf("check PID file before configuration read: %w", err)
	}
	return nil
}

func prepareNormalStartup(ctx context.Context, cfg config.ServerConfig) error {
	lock, err := acquireInstanceLock(ctx, cfg.Paths.Config)
	if err != nil {
		return err
	}
	defer lock.close()
	ctx = context.WithValue(ctx, instanceLockContextKey{}, lock)
	refreshed, err := preflightNormalStartup(ctx, cfg, checkServerPID, resetStaleInstallation, config.Load)
	if err != nil {
		return err
	}
	return runProcess(ctx, refreshed)
}

func preflightNormalStartup(
	ctx context.Context,
	cfg config.ServerConfig,
	checkPID func(config.ServerConfig) error,
	reset func(context.Context, config.ServerConfig) (bool, bool, string, error),
	load func([]string) (config.ServerConfig, error),
) (config.ServerConfig, error) {
	if err := checkPID(cfg); err != nil {
		return config.ServerConfig{}, err
	}
	if config.AppResetEnabled() {
		if err := config.PrepareResetConfigRead(cfg.Paths.Config); err != nil {
			return config.ServerConfig{}, err
		}
		cfg.Paths = config.ResolveServerPathsForReload(cfg.Paths.Config, cfg.Paths)
		if cfg.Paths.DataSource == "config" {
			cfg.Paths.DataInput = absoluteResolvedInput(cfg.Paths.Data)
		}
		if cfg.Paths.CacheSource == "config" {
			cfg.Paths.CacheInput = absoluteResolvedInput(cfg.Paths.Cache)
		}
		if cfg.Paths.LogSource == "config" {
			cfg.Paths.LogInput = absoluteResolvedInput(cfg.Paths.Log)
		}
		if cfg.Paths.BackupSource == "config" {
			cfg.Paths.BackupInput = absoluteResolvedInput(cfg.Paths.Backup)
		}
		cfg.Paths.Database = paths.GetDatabaseDir(cfg.Paths.Data)
		cfg.Paths.DatabaseInput = paths.GetDatabaseDir(cfg.Paths.DataInput)
		if cfg.Paths.DatabaseSource != "env" {
			cfg.Paths.DatabaseSource = "data"
		}
	}
	didReset, configurationReset, resetVersion, err := reset(ctx, cfg)
	if err != nil {
		return config.ServerConfig{}, err
	}
	if didReset {
		fmt.Fprintln(os.Stderr, resetWarning(resetVersion, configurationReset))
	}
	refreshed, err := load(cfg.CLI.InputArgs)
	if err != nil {
		return config.ServerConfig{}, fmt.Errorf("load process configuration after reset preflight: %w", err)
	}
	refreshed.Version, refreshed.CommitID = cfg.Version, cfg.CommitID
	refreshed.BuildEpoch, refreshed.OfficialSite = cfg.BuildEpoch, cfg.OfficialSite
	refreshed.CLI.StartupReady = true
	return refreshed, nil
}

func absoluteResolvedInput(path string) string {
	absolute, err := filepath.Abs(paths.ExpandPath(path))
	if err != nil {
		return paths.ExpandPath(path)
	}
	return absolute
}

type resetDatabaseTarget struct {
	member string
	config config.DatabaseConfig
}

func resetDatabaseConfigs(primary config.DatabaseConfig, dataDir string) []resetDatabaseTarget {
	configuredPrimary := strings.TrimSpace(primary.URL) != "" || strings.TrimSpace(primary.Driver) != "" && !strings.EqualFold(strings.TrimSpace(primary.Driver), "sqlite")
	targets := make([]resetDatabaseTarget, 0, len(primary.Cluster)+1)
	if configuredPrimary || len(primary.Cluster) == 0 {
		targets = append(targets, resetDatabaseTarget{member: "primary", config: primary})
	}
	for _, member := range primary.Cluster {
		name := member.Type
		if member.Number > 0 {
			name = fmt.Sprintf("%d.%s", member.Number, member.Type)
		}
		targets = append(targets, resetDatabaseTarget{member: name, config: config.DatabaseConfig{
			Driver: member.Type, URL: member.URL, Host: member.Host, Port: member.Port,
			Name: member.Name, Username: member.Username, Password: member.Password,
			Token: member.Token, SSLMode: member.TLS.Mode, SSLCA: member.TLS.CA,
			SSLCert: member.TLS.Cert, SSLKey: member.TLS.Key,
		}})
	}
	if configuredPrimary || len(primary.Cluster) > 0 {
		targets = append(targets, resetDatabaseTarget{member: "mirror", config: config.DatabaseConfig{Driver: "sqlite", URL: config.DatabaseMirrorPath(dataDir)}})
	}
	return targets
}

func orderResetTargetsByPromotion(targets []resetDatabaseTarget, states []store.ResetDatabaseState) error {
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

func resetVersionIsStale(version string) bool {
	if !hasTemplateRecord(version) {
		return true
	}
	return version < config.ResetCutoffVersion()
}

func hasTemplateRecord(version string) bool {
	if len(version) != 12 {
		return false
	}
	for _, digit := range version {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func resetWarning(recorded string, configurationReset bool) string {
	if strings.TrimSpace(recorded) == "" {
		recorded = "missing"
	}
	if configurationReset {
		return fmt.Sprintf("WARN installed spec version %s was reset to required version %s; configuration and local data were deleted and must be set up again", recorded, config.RecordedSpecVersion())
	}
	return fmt.Sprintf("WARN installed database spec version %s was reset to required version %s; server setup must be completed again", recorded, config.RecordedSpecVersion())
}
