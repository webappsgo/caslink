package server

import (
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
)

func (s *Server) applyReloadableSettings(updated *config.ServerConfig) error {
	if s.log != nil {
		if err := s.log.ConfigureDebug(updated.Logs.Debug.Enabled); err != nil {
			return err
		}
		if err := s.log.ConfigureLevel(updated.Logs.Level); err != nil {
			return err
		}
		s.log.ConfigureSyslogRedactions(logger.ConfiguredSecretValues(updated))
		if err := s.log.ConfigureLogFormatsAt(updated.Logs, filepath.Join(s.configDir, "ssl")); err != nil {
			return err
		}
		if err := s.log.ConfigureLokiFromConfig(updated, s.configDir); err != nil {
			return err
		}
		audit := updated.Logs.Audit
		s.log.ConfigureAudit(logger.AuditConfig{
			Enabled: audit.Enabled, Format: audit.Format, ProductVersion: updated.Version, PCIEnabled: updated.Server.Compliance.PCIDSS, Compliance: updated.Server.Compliance, Events: audit.Events, MaskUsernames: audit.MaskUsernames,
			IncludeUserAgent: audit.IncludeUserAgent, Rotate: audit.Rotate, Keep: audit.Keep, Compress: audit.AuditCompression(updated.Logs.Compress),
		})
	}
	if s.scheduler != nil {
		s.scheduler.SetLogRotationConfig(updated.Logs)
	}
	if s.rateLimiter != nil {
		s.rateLimiter.SetPolicy(updated.RateLimit)
	}
	if s.trustedProxies != nil {
		s.trustedProxies.UpdateAdditional(updated.Server.TrustedProxies.Additional)
		s.trustedProxies.UpdateClientIPHeader(updated.Server.TrustedProxies.ClientIPHeader)
	}
	webHeaders := updated.Web.Headers
	s.webHeaders.Store(&webHeaders)
	if s.store != nil {
		if s.allowlist == nil {
			s.allowlist = NewAllowlistLookup()
		}
		if err := s.reloadAllowlistFrom(updated); err != nil {
			return err
		}
		if s.config != nil {
			s.config.Security.Allowlist = append([]config.AllowlistConfigEntry{}, updated.Security.Allowlist...)
			s.config.Server.Security.Allowlist = append([]config.AllowlistConfigEntry{}, updated.Server.Security.Allowlist...)
		}
	}
	if s.authService != nil {
		s.authService.SetReservedUsernames(updated.User.ReservedNames)
	}
	if s.config != nil {
		s.config.Healthz = updated.Healthz
		s.config.User.ReservedNames = append([]string(nil), updated.User.ReservedNames...)
		s.config.Server.Users.ReservedNames = append([]string(nil), updated.User.ReservedNames...)
	}
	s.rootHealthAlias.Store(updated.Healthz.RootAlias)
	config.ConfigureURLDetection(updated.Server.URLDetection, updated.Server.Domains...)
	return nil
}

func unappliedReloadConfigKeys(current, updated *config.ServerConfig) []string {
	if current == nil || updated == nil {
		return []string{"configuration"}
	}
	before, after := *current, *updated
	for _, candidate := range []*config.ServerConfig{&before, &after} {
		candidate.Server.Port = 0
		candidate.Server.Address = ""
		candidate.Server.Mode = ""
		candidate.Server.Daemonize = false
		candidate.Server.PIDFile = false
		candidate.Data.Dir = ""
		candidate.CacheDir = nil
		candidate.Backup.Dir = ""
		candidate.Healthz = config.HealthzConfig{}
		candidate.Server.SSL.Enabled = false
		candidate.Server.SSL.EnabledMode = ""
		candidate.Server.SSL.Cert = ""
		candidate.Server.SSL.Key = ""
		candidate.Server.SSL.MinVersion = ""
		candidate.SSL.Enabled = false
		candidate.SSL.EnabledMode = ""
		candidate.SSL.Cert = ""
		candidate.SSL.Key = ""
		candidate.SSL.MinVersion = ""
		candidate.Server.Database = config.DatabaseConfig{}
		candidate.Database = config.DatabaseConfig{}
		candidate.User.ReservedNames = nil
		candidate.Server.Users.ReservedNames = nil
		candidate.RateLimit = config.RateLimitConfig{}
		candidate.Proxy = config.ProxyConfig{}
		candidate.Server.URLDetection = config.URLDetectionConfig{}
		candidate.Security.Allowlist = nil
		candidate.Server.Security.Allowlist = nil
		candidate.Web.Headers.COOP = ""
		candidate.Web.Headers.COEP = ""
		candidate.Web.Headers.CORP = ""
		candidate.Web.Headers.OriginAgentCluster = false
		candidate.Web.Headers.CrossDomainPolicies = ""
		candidate.Web.Headers.DNSPrefetchControl = ""
		candidate.Logs.Level = ""
		candidate.Logs.Dir = ""
		candidate.Logs.Custom = ""
		candidate.Logs.Rotate = ""
		candidate.Logs.Keep = ""
		candidate.Logs.Compress = false
		candidate.Logs.Access = config.AccessLogConfig{}
		candidate.Logs.Server = config.LogTypeConfig{}
		candidate.Logs.Error = config.ErrorLogConfig{}
		candidate.Logs.Security = config.SecurityLogConfig{}
		candidate.Logs.Syslog = config.SyslogLogConfig{}
		candidate.Logs.Debug = config.DebugLogConfig{}
		candidate.Logs.Audit.Enabled = false
		candidate.Logs.Audit.Events = nil
		candidate.Logs.Audit.MaskUsernames = false
		candidate.Logs.Audit.IncludeUserAgent = false
		candidate.Logs.Audit.Rotate = ""
		candidate.Logs.Audit.Keep = ""
		candidate.Logs.Audit.Compress = nil
		candidate.Logs.Audit.Group = ""
		candidate.Logs.Audit.Filename = ""
		candidate.Paths = config.ServerPaths{}
	}
	beforeValues := flattenRestartConfig("", reflect.ValueOf(before))
	afterValues := flattenRestartConfig("", reflect.ValueOf(after))
	changes := make([]string, 0)
	for key, value := range afterValues {
		if !reflect.DeepEqual(beforeValues[key], value) {
			changes = append(changes, strings.TrimPrefix(key, "."))
		}
	}
	sort.Strings(changes)
	return changes
}

func changedConfigKeys(current, updated *config.ServerConfig) []string {
	if current == nil || updated == nil {
		return []string{"configuration"}
	}
	before := flattenRestartConfig("", reflect.ValueOf(*current))
	after := flattenRestartConfig("", reflect.ValueOf(*updated))
	changes := make([]string, 0)
	for key, value := range after {
		if previous, exists := before[key]; !exists || !reflect.DeepEqual(previous, value) {
			changes = append(changes, strings.TrimPrefix(key, "."))
		}
	}
	for key := range before {
		if _, exists := after[key]; !exists {
			changes = append(changes, strings.TrimPrefix(key, "."))
		}
	}
	if current.Server.HTTPSPort != updated.Server.HTTPSPort && !containsConfigKey(changes, "server.port") {
		changes = append(changes, "server.port")
	}
	sort.Strings(changes)
	return changes
}

func containsConfigKey(keys []string, key string) bool {
	for _, candidate := range keys {
		if candidate == key {
			return true
		}
	}
	return false
}

func restartRequiredConfigChanges(initial, updated *config.ServerConfig) []string {
	if initial == nil || updated == nil {
		return nil
	}
	changes := make([]string, 0)
	if initial.Server.Port != updated.Server.Port || initial.Server.HTTPSPort != updated.Server.HTTPSPort {
		changes = append(changes, "server.port")
	}
	if initial.Server.Address != updated.Server.Address {
		changes = append(changes, "server.address")
	}
	if initial.Server.Mode != updated.Server.Mode {
		changes = append(changes, "server.mode")
	}
	if initial.Server.Daemonize != updated.Server.Daemonize {
		changes = append(changes, "server.daemonize")
	}
	if initial.Server.PIDFile != updated.Server.PIDFile {
		changes = append(changes, "server.pid_file")
	}
	if initial.Server.SSL.Enabled != updated.Server.SSL.Enabled || initial.Server.SSL.EnabledMode != updated.Server.SSL.EnabledMode {
		changes = append(changes, "ssl.enabled")
	}
	if initial.Server.SSL.Cert != updated.Server.SSL.Cert {
		changes = append(changes, "ssl.cert")
	}
	if initial.Server.SSL.Key != updated.Server.SSL.Key {
		changes = append(changes, "ssl.key")
	}
	if initial.Server.SSL.MinVersion != updated.Server.SSL.MinVersion {
		changes = append(changes, "ssl.min_version")
	}
	initialDB := flattenRestartConfig("db", reflect.ValueOf(initial.Server.Database))
	updatedDB := flattenRestartConfig("db", reflect.ValueOf(updated.Server.Database))
	for key, value := range updatedDB {
		if !reflect.DeepEqual(initialDB[key], value) {
			changes = append(changes, key)
		}
	}
	if initial.Logs.Audit.Group != updated.Logs.Audit.Group {
		changes = append(changes, "logging.audit_log.group")
	}
	if initial.Logs.Audit.Filename != updated.Logs.Audit.Filename {
		changes = append(changes, "logging.audit_log.file")
	}
	for _, path := range []struct {
		key         string
		initialPath string
		updatedPath string
	}{
		{key: "config.dir", initialPath: initial.Paths.Config, updatedPath: updated.Paths.Config},
		{key: "data.dir", initialPath: initial.Paths.Data, updatedPath: updated.Paths.Data},
		{key: "cache.dir", initialPath: initial.Paths.Cache, updatedPath: updated.Paths.Cache},
		{key: "logging.dir", initialPath: initial.Paths.Log, updatedPath: updated.Paths.Log},
		{key: "backup.dir", initialPath: initial.Paths.Backup, updatedPath: updated.Paths.Backup},
	} {
		if path.initialPath != path.updatedPath {
			changes = append(changes, path.key)
		}
	}
	sort.Strings(changes)
	return changes
}

func flattenRestartConfig(prefix string, value reflect.Value) map[string]any {
	result := make(map[string]any)
	flattenRestartConfigInto(result, prefix, value)
	return result
}

func flattenRestartConfigInto(result map[string]any, prefix string, value reflect.Value) {
	if value.Kind() == reflect.Pointer {
		if value.IsNil() {
			result[prefix] = nil
			return
		}
		value = value.Elem()
	}
	if value.Kind() != reflect.Struct {
		result[prefix] = value.Interface()
		return
	}
	typeOf := value.Type()
	for index := 0; index < value.NumField(); index++ {
		field := typeOf.Field(index)
		if !field.IsExported() {
			continue
		}
		name := strings.Split(field.Tag.Get("yaml"), ",")[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = strings.ToLower(field.Name)
		}
		flattenRestartConfigInto(result, prefix+"."+name, value.Field(index))
	}
}
