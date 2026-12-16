package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	serverconfig "github.com/webappsgo/caslink/src/config"
)

// ApplyEnvironmentOverrides applies the client configuration variables
// explicitly supported by AI.md. Empty values leave the file value intact.
func ApplyEnvironmentOverrides(cfg *CLIConfig) error {
	if cfg == nil {
		return fmt.Errorf("client config is nil")
	}
	if value := strings.TrimSpace(os.Getenv("CASLINK_SERVER_TIMEOUT")); value != "" {
		timeout, err := time.ParseDuration(value)
		if err != nil || timeout <= 0 {
			return fmt.Errorf("CASLINK_SERVER_TIMEOUT must be a positive duration")
		}
		if cfg.env == nil {
			cfg.env = &clientEnvironmentOverrides{}
		}
		if cfg.env.timeout == nil {
			original := cfg.Timeout
			cfg.env.timeout = &original
		}
		cfg.Timeout = value
	}
	if value := strings.TrimSpace(os.Getenv("CASLINK_OUTPUT_FORMAT")); value != "" {
		switch value {
		case "table", "json", "csv":
		default:
			return fmt.Errorf("CASLINK_OUTPUT_FORMAT must be table, json, or csv")
		}
		if cfg.env == nil {
			cfg.env = &clientEnvironmentOverrides{}
		}
		if cfg.env.outputFormat == nil {
			original := cfg.OutputFormat
			cfg.env.outputFormat = &original
		}
		cfg.OutputFormat = value
	}
	if value := strings.TrimSpace(os.Getenv("CASLINK_OUTPUT_EMOJI")); value != "" {
		emojiDefault := false
		if cfg.Emoji != nil {
			emojiDefault = *cfg.Emoji
		}
		emoji := serverconfig.ParseBoolOrDefault("CASLINK_OUTPUT_EMOJI", value, emojiDefault)
		if cfg.env == nil {
			cfg.env = &clientEnvironmentOverrides{}
		}
		if cfg.env.emoji == nil {
			original := cfg.Emoji
			cfg.env.emoji = &original
		}
		cfg.Emoji = &emoji
	}
	if value := strings.TrimSpace(os.Getenv("CASLINK_DEBUG")); value != "" {
		debug := serverconfig.ParseBoolOrDefault("CASLINK_DEBUG", value, cfg.Debug)
		if cfg.env == nil {
			cfg.env = &clientEnvironmentOverrides{}
		}
		if cfg.env.debug == nil {
			original := cfg.Debug
			cfg.env.debug = &original
		}
		cfg.Debug = debug
	}
	return nil
}
