// Package config handles CLI configuration loading and saving for caslink-cli.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"gopkg.in/yaml.v3"
)

// CLIConfig is the persistent configuration for caslink-cli.
type CLIConfig struct {
	ConfigPath string `yaml:"-"`
	// Server is the primary caslink server URL (e.g. https://link.caslink.test).
	Server string `yaml:"-"`
	// Cluster is the full list of cluster node URLs populated from
	// /api/autodiscover (AI.md PART 33). Empty on single-node deployments.
	Cluster []string `yaml:"-"`
	// ClusterRefreshedAt is the session-local time of the last health refresh.
	ClusterRefreshedAt int64 `yaml:"-"`
	// APIVersion is the API URL version segment (e.g. "v1") learned from
	// /api/autodiscover (AI.md PART 14). Empty falls back to "v1".
	APIVersion string `yaml:"-"`
	AdminPath  string `yaml:"-"`
	Timeout    string `yaml:"-"`
	Retry      int    `yaml:"-"`
	RetryDelay string `yaml:"-"`
	// Token is the API bearer token stored for reuse between invocations.
	// Stored as plain text in a 0600 file — keep the file mode enforced.
	Token     string `yaml:"-"`
	TokenFile string `yaml:"-"`
	// CachedToken records the credential loaded from cli.yml before invocation overrides.
	CachedToken string `yaml:"-"`
	// UserContext is a command-line-only selection for the TUI/API request scope.
	UserContext string `yaml:"-"`
	// Display holds display preferences.
	Display struct {
		Mode string `yaml:"mode"` // "auto", "cli", "tui"
	} `yaml:"-"`
	OutputFormat string            `yaml:"-"`
	Pager        string            `yaml:"-"`
	Quiet        bool              `yaml:"-"`
	Verbose      bool              `yaml:"-"`
	TUIEnabled   bool              `yaml:"-"`
	TUITheme     string            `yaml:"-"`
	TUIMouse     bool              `yaml:"-"`
	TUIUnicode   bool              `yaml:"-"`
	LogLevel     string            `yaml:"-"`
	LogFile      string            `yaml:"-"`
	LogRotate    string            `yaml:"-"`
	LogKeep      string            `yaml:"-"`
	CacheEnabled bool              `yaml:"-"`
	CacheTTL     string            `yaml:"-"`
	CacheMaxSize string            `yaml:"-"`
	Debug        bool              `yaml:"-"`
	Defaults     map[string]string `yaml:"-"`
	// Update holds auto-update preferences.
	Update struct {
		Auto          bool   `yaml:"auto"`
		CheckInterval string `yaml:"check_interval"`
	} `yaml:"-"`
	// Lang is the preferred language code (e.g. "en", "fr").
	Lang string `yaml:"-"`
	// Color controls ANSI output: "auto", "yes", or "no".
	Color    string `yaml:"-"`
	ColorSet bool   `yaml:"-"`
	Emoji    *bool  `yaml:"-"`
	env      *clientEnvironmentOverrides
}

type clientEnvironmentOverrides struct {
	timeout        *string
	outputFormat   *string
	emoji          **bool
	debug          *bool
	server         string
	originalServer *string
	token          string
	originalToken  *string
}

// SetEnvironmentServer records and applies the server URL override without
// allowing a later config save to persist the environment value.
func (c *CLIConfig) SetEnvironmentServer(value string) {
	if c.env == nil {
		c.env = &clientEnvironmentOverrides{}
	}
	if c.env.originalServer == nil {
		original := c.Server
		c.env.originalServer = &original
		c.env.server = value
	}
	c.Server = value
}

// SetEnvironmentToken records and applies the token override without allowing
// a later config save to persist the environment credential.
func (c *CLIConfig) SetEnvironmentToken(value string) {
	if c.env == nil {
		c.env = &clientEnvironmentOverrides{}
	}
	if c.env.originalToken == nil {
		original := c.Token
		c.env.originalToken = &original
		c.env.token = value
	}
	c.Token = value
}

// defaultConfig returns a CLIConfig populated with sensible defaults.
func defaultConfig() CLIConfig {
	cfg := CLIConfig{}
	cfg.Display.Mode = "auto"
	cfg.OutputFormat = "table"
	cfg.Pager = "auto"
	cfg.TUIEnabled = true
	cfg.TUITheme = "dark"
	cfg.TUIMouse = true
	cfg.TUIUnicode = true
	cfg.LogLevel = "warn"
	cfg.LogRotate = "weekly,50MB"
	cfg.LogKeep = "none"
	cfg.CacheEnabled = true
	cfg.CacheTTL = "5m"
	cfg.CacheMaxSize = "100MB"
	cfg.Update.Auto = false
	cfg.Update.CheckInterval = "per_invocation"
	cfg.APIVersion = "v1"
	cfg.AdminPath = "administration"
	cfg.Timeout = "30s"
	cfg.Retry = 3
	cfg.RetryDelay = "1s"
	cfg.Lang = "en"
	cfg.Color = "auto"
	return cfg
}

type serverConfigYAML struct {
	Primary    string   `yaml:"primary"`
	Cluster    []string `yaml:"cluster"`
	APIVersion string   `yaml:"api_version"`
	AdminPath  string   `yaml:"admin_path"`
	Timeout    string   `yaml:"timeout"`
	Retry      int      `yaml:"retry"`
	RetryDelay string   `yaml:"retry_delay"`
}

type authConfigYAML struct {
	Token     string `yaml:"token"`
	TokenFile string `yaml:"token_file"`
}

type outputConfigYAML struct {
	Format  string `yaml:"format"`
	Color   string `yaml:"color"`
	Emoji   *bool  `yaml:"emoji,omitempty"`
	Pager   string `yaml:"pager"`
	Quiet   bool   `yaml:"quiet"`
	Verbose bool   `yaml:"verbose"`
}

type tuiConfigYAML struct {
	Enabled bool   `yaml:"enabled"`
	Theme   string `yaml:"theme"`
	Mouse   bool   `yaml:"mouse"`
	Unicode bool   `yaml:"unicode"`
}

type updateConfigYAML struct {
	Auto          bool   `yaml:"auto"`
	CheckInterval string `yaml:"check_interval"`
}

type loggingConfigYAML struct {
	Level  string `yaml:"level"`
	File   string `yaml:"file"`
	Rotate string `yaml:"rotate"`
	Keep   string `yaml:"keep"`
}

type cacheConfigYAML struct {
	Enabled bool   `yaml:"enabled"`
	TTL     string `yaml:"ttl"`
	MaxSize string `yaml:"max_size"`
}

func (c *CLIConfig) UnmarshalYAML(node *yaml.Node) error {
	var raw struct {
		Server           yaml.Node         `yaml:"server"`
		Auth             yaml.Node         `yaml:"auth"`
		Output           yaml.Node         `yaml:"output"`
		TUI              yaml.Node         `yaml:"tui"`
		Update           yaml.Node         `yaml:"update"`
		Logging          yaml.Node         `yaml:"logging"`
		Cache            yaml.Node         `yaml:"cache"`
		Lang             string            `yaml:"lang"`
		Debug            bool              `yaml:"debug"`
		Defaults         map[string]string `yaml:"defaults"`
		LegacyCluster    []string          `yaml:"cluster"`
		LegacyAPIVersion string            `yaml:"api_version"`
		LegacyToken      string            `yaml:"token"`
		LegacyColor      string            `yaml:"color"`
		LegacyDisplay    struct {
			Mode string `yaml:"mode"`
		} `yaml:"display"`
		LegacyRefresh int64 `yaml:"cluster_refreshed_at"`
	}
	if err := node.Decode(&raw); err != nil {
		return err
	}
	*c = defaultConfig()
	c.Debug, c.Defaults = raw.Debug, raw.Defaults
	if raw.Lang != "" {
		c.Lang = raw.Lang
	}
	if raw.LegacyCluster != nil {
		c.Cluster = raw.LegacyCluster
	}
	if raw.LegacyAPIVersion != "" {
		c.APIVersion = raw.LegacyAPIVersion
	}
	if raw.LegacyToken != "" {
		c.Token = raw.LegacyToken
	}
	if raw.LegacyColor != "" {
		c.Color = raw.LegacyColor
	}
	if raw.LegacyRefresh != 0 {
		c.ClusterRefreshedAt = raw.LegacyRefresh
	}
	if raw.LegacyDisplay.Mode != "" {
		c.Display.Mode = raw.LegacyDisplay.Mode
	}
	switch raw.Server.Kind {
	case yaml.ScalarNode:
		c.Server = raw.Server.Value
	case yaml.MappingNode:
		var server serverConfigYAML
		if err := raw.Server.Decode(&server); err != nil {
			return err
		}
		c.Server, c.Cluster = server.Primary, server.Cluster
		if server.APIVersion != "" {
			c.APIVersion = server.APIVersion
		}
		if server.AdminPath != "" {
			c.AdminPath = server.AdminPath
		}
		if server.Timeout != "" {
			c.Timeout = server.Timeout
		}
		if server.Retry != 0 {
			c.Retry = server.Retry
		}
		if server.RetryDelay != "" {
			c.RetryDelay = server.RetryDelay
		}
	}
	if raw.Auth.Kind == yaml.MappingNode {
		var auth authConfigYAML
		if err := raw.Auth.Decode(&auth); err != nil {
			return err
		}
		c.Token, c.TokenFile = auth.Token, auth.TokenFile
	}
	if raw.Output.Kind == yaml.MappingNode {
		var output outputConfigYAML
		if err := raw.Output.Decode(&output); err != nil {
			return err
		}
		if output.Format != "" {
			c.OutputFormat = output.Format
		}
		if output.Color != "" {
			c.Color = output.Color
			c.ColorSet = output.Color != "auto"
		}
		c.Emoji = output.Emoji
		if output.Pager != "" {
			c.Pager = output.Pager
		}
		c.Quiet, c.Verbose = output.Quiet, output.Verbose
	}
	if raw.TUI.Kind == yaml.MappingNode {
		var tui struct {
			Enabled *bool  `yaml:"enabled"`
			Theme   string `yaml:"theme"`
			Mouse   *bool  `yaml:"mouse"`
			Unicode *bool  `yaml:"unicode"`
		}
		if err := raw.TUI.Decode(&tui); err != nil {
			return err
		}
		if tui.Enabled != nil {
			c.TUIEnabled = *tui.Enabled
		}
		if tui.Theme != "" {
			c.TUITheme = tui.Theme
		}
		if tui.Mouse != nil {
			c.TUIMouse = *tui.Mouse
		}
		if tui.Unicode != nil {
			c.TUIUnicode = *tui.Unicode
		}
		if !c.TUIEnabled {
			c.Display.Mode = "cli"
		}
	}
	if raw.Update.Kind == yaml.MappingNode {
		var update updateConfigYAML
		if err := raw.Update.Decode(&update); err != nil {
			return err
		}
		c.Update.Auto, c.Update.CheckInterval = update.Auto, update.CheckInterval
	}
	if raw.Logging.Kind == yaml.MappingNode {
		var logging loggingConfigYAML
		if err := raw.Logging.Decode(&logging); err != nil {
			return err
		}
		if logging.Level != "" {
			c.LogLevel = logging.Level
		}
		c.LogFile = logging.File
		if logging.Rotate != "" {
			c.LogRotate = logging.Rotate
		}
		if logging.Keep != "" {
			c.LogKeep = logging.Keep
		}
	}
	if raw.Cache.Kind == yaml.MappingNode {
		var cache struct {
			Enabled *bool  `yaml:"enabled"`
			TTL     string `yaml:"ttl"`
			MaxSize string `yaml:"max_size"`
		}
		if err := raw.Cache.Decode(&cache); err != nil {
			return err
		}
		if cache.Enabled != nil {
			c.CacheEnabled = *cache.Enabled
		}
		if cache.TTL != "" {
			c.CacheTTL = cache.TTL
		}
		if cache.MaxSize != "" {
			c.CacheMaxSize = cache.MaxSize
		}
	}
	if c.Display.Mode == "" {
		c.Display.Mode = "auto"
	}
	if c.Update.CheckInterval == "" {
		c.Update.CheckInterval = "per_invocation"
	}
	return nil
}

func (c CLIConfig) MarshalYAML() (any, error) {
	if c.env != nil {
		if c.env.timeout != nil {
			c.Timeout = *c.env.timeout
		}
		if c.env.outputFormat != nil {
			c.OutputFormat = *c.env.outputFormat
		}
		if c.env.emoji != nil {
			c.Emoji = *c.env.emoji
		}
		if c.env.debug != nil {
			c.Debug = *c.env.debug
		}
		if c.env.originalServer != nil && c.Server == c.env.server {
			c.Server = *c.env.originalServer
		}
		if c.env.originalToken != nil && c.Token == c.env.token {
			c.Token = *c.env.originalToken
		}
	}
	mode := c.Display.Mode
	if !c.TUIEnabled {
		mode = "cli"
	}
	return struct {
		Server   serverConfigYAML  `yaml:"server"`
		Auth     authConfigYAML    `yaml:"auth"`
		Output   outputConfigYAML  `yaml:"output"`
		TUI      tuiConfigYAML     `yaml:"tui"`
		Update   updateConfigYAML  `yaml:"update"`
		Logging  loggingConfigYAML `yaml:"logging"`
		Cache    cacheConfigYAML   `yaml:"cache"`
		Lang     string            `yaml:"lang"`
		Debug    bool              `yaml:"debug"`
		Defaults map[string]string `yaml:"defaults,omitempty"`
	}{
		Server:  serverConfigYAML{Primary: c.Server, Cluster: c.Cluster, APIVersion: c.APIVersion, AdminPath: c.AdminPath, Timeout: c.Timeout, Retry: c.Retry, RetryDelay: c.RetryDelay},
		Auth:    authConfigYAML{Token: c.Token, TokenFile: c.TokenFile},
		Output:  outputConfigYAML{Format: c.OutputFormat, Color: c.Color, Emoji: c.Emoji, Pager: c.Pager, Quiet: c.Quiet, Verbose: c.Verbose},
		TUI:     tuiConfigYAML{Enabled: mode != "cli", Theme: c.TUITheme, Mouse: c.TUIMouse, Unicode: c.TUIUnicode},
		Update:  updateConfigYAML{Auto: c.Update.Auto, CheckInterval: c.Update.CheckInterval},
		Logging: loggingConfigYAML{Level: c.LogLevel, File: c.LogFile, Rotate: c.LogRotate, Keep: c.LogKeep},
		Cache:   cacheConfigYAML{Enabled: c.CacheEnabled, TTL: c.CacheTTL, MaxSize: c.CacheMaxSize},
		Lang:    c.Lang, Debug: c.Debug, Defaults: c.Defaults,
	}, nil
}

// GetConfigDir returns the platform-appropriate directory for caslink-cli config.
//
//   - Unix:    ~/.config/webappsgo/caslink/
//   - Windows: %APPDATA%\webappsgo\caslink\
func GetConfigDir() (string, error) {
	if runtime.GOOS == "windows" {
		appData := os.Getenv("APPDATA")
		if appData == "" {
			return "", fmt.Errorf("APPDATA environment variable not set")
		}
		return filepath.Join(appData, "webappsgo", "caslink"), nil
	}

	// Unix: respect XDG_CONFIG_HOME
	configHome := os.Getenv("XDG_CONFIG_HOME")
	if configHome == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot determine home directory: %w", err)
		}
		configHome = filepath.Join(home, ".config")
	}
	return filepath.Join(configHome, "webappsgo", "caslink"), nil
}

// configFilePath returns the path to cli.yml.
func configFilePath(configName ...string) (string, error) {
	if len(configName) > 0 && strings.TrimSpace(configName[0]) != "" {
		return ResolveConfigPath(configName[0])
	}
	dir, err := GetConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "cli.yml"), nil
}

// GetTokenFile returns the path to the standalone token file.
func GetTokenFile() (string, error) {
	dir, err := GetConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "token"), nil
}

// LoadCLIConfig reads cli.yml from the platform config directory.
// If the file does not exist, a default config is returned without error.
// Returns an error when the file permissions or Windows ACL are not private.
func LoadCLIConfig(configName ...string) (*CLIConfig, error) {
	path, err := configFilePath(configName...)
	if err != nil {
		return nil, err
	}

	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		cfg := defaultConfig()
		cfg.ConfigPath = path
		if err := SaveCLIConfig(&cfg); err != nil {
			return nil, fmt.Errorf("create default CLI config: %w", err)
		}
		return &cfg, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("config path %s is not a regular file", path)
	}

	if err := validatePrivateFile(path, info); err != nil {
		return nil, err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	cfg := defaultConfig()
	cfg.ConfigPath = path
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	cfg.CachedToken = cfg.Token

	return &cfg, nil
}

// ReadTokenFile validates private-file permissions before reading a standalone credential.
func ReadTokenFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if err := validatePrivateFile(path, info); err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read token file %s: %w", path, err)
	}
	return strings.TrimSpace(string(data)), nil
}

// SaveCLIConfig writes cfg to cli.yml with 0600 permissions.
// The directory is created with 0700 if it does not exist.
func SaveCLIConfig(cfg *CLIConfig) error {
	if cfg.Update.CheckInterval == "" {
		cfg.Update.CheckInterval = "per_invocation"
	}
	path := cfg.ConfigPath
	if path == "" {
		var err error
		path, err = configFilePath()
		if err != nil {
			return err
		}
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create config dir %s: %w", dir, err)
	}
	defaultDir, defaultErr := GetConfigDir()
	if defaultErr == nil {
		rel, relErr := filepath.Rel(defaultDir, dir)
		if relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
			if err := securePrivateDir(dir); err != nil {
				return fmt.Errorf("secure config dir %s: %w", dir, err)
			}
		}
	}

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	// Create a private temporary file and atomically replace the config.
	tmp, err := os.CreateTemp(dir, ".cli-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary config: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure temporary config: %w", err)
	}
	if err := securePrivateFile(tmpPath); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure temporary config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary config: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace config file: %w", err)
	}
	if err := securePrivateFile(path); err != nil {
		return fmt.Errorf("secure config file: %w", err)
	}
	directory, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open config directory: %w", err)
	}
	defer func() { _ = directory.Close() }()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync config directory: %w", err)
	}
	return nil
}
