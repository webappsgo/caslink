package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/paths"
)

var loadedConfigFiles sync.Map
var unresolvedURLWarning sync.Once
var invalidAccentWarning sync.Once
var libSQLCAWarning sync.Once
var legacyDropInWarnings sync.Map
var symlinkDropInWarnings sync.Map
var privateConfigWarnings sync.Map
var hstsMaxAgeWarning sync.Once

func unresolvedHostname() bool {
	for _, candidate := range []string{systemHostname(), os.Getenv("HOSTNAME")} {
		if IsValidHost(candidate, false, "caslink") {
			return false
		}
	}
	return publicIP() == ""
}

// ServerConfig is the complete process configuration passed to the app package.
type ServerConfig struct {
	Data                  DataConfig      `yaml:"data"`
	Database              DatabaseConfig  `yaml:"db" json:"-"`
	Cache                 CacheConfig     `yaml:"cache" json:"-"`
	Scheduler             SchedulerConfig `yaml:"scheduler" json:"-"`
	Logs                  LogsConfig      `yaml:"log"`
	SSL                   SSLConfig       `yaml:"ssl,omitempty" json:"-"`
	Server                ServerSettings  `yaml:"server"`
	Web                   WebConfig       `yaml:"web"`
	RateLimit             RateLimitConfig `yaml:"limit"`
	Security              SecurityConfig  `yaml:"security" json:"-"`
	Proxy                 ProxyConfig     `yaml:"proxy"`
	User                  UserConfig      `yaml:"user"`
	Caslink               CaslinkConfig   `yaml:"caslink"`
	Output                OutputConfig    `yaml:"output"`
	Client                ClientConfig    `yaml:"cli"`
	CLI                   ServerCLI       `yaml:"-" json:"-"`
	Paths                 ServerPaths     `yaml:"-" json:"-"`
	Version               string          `yaml:"-" json:"-"`
	CommitID              string          `yaml:"-" json:"-"`
	BuildEpoch            string          `yaml:"-" json:"-"`
	OfficialSite          string          `yaml:"-" json:"-"`
	ConfigConflict        bool            `yaml:"-" json:"-"`
	ConfigMigrationFailed bool            `yaml:"-" json:"-"`
}

func (cfg *ServerConfig) UnmarshalYAML(node *yaml.Node) error {
	type plainServerConfig ServerConfig
	decoded := plainServerConfig(*cfg)
	decoded.Scheduler = decoded.Server.Scheduler
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	root := node
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}
	if findYAMLConfigPath(root, []string{"db"}) != nil {
		decoded.Server.Database = decoded.Database
	} else {
		if legacy := findYAMLConfigPath(root, []string{"server", "database"}); legacy != nil {
			var legacyDatabase DatabaseConfig
			if err := legacy.Decode(&legacyDatabase); err != nil {
				return err
			}
			decoded.Server.Database = legacyDatabase
		}
		decoded.Database = decoded.Server.Database
	}
	if findYAMLConfigPath(root, []string{"cache"}) != nil {
		decoded.Server.Cache = decoded.Cache
	} else {
		decoded.Cache = decoded.Server.Cache
	}
	if findYAMLConfigPath(root, []string{"ssl"}) != nil {
		decoded.Server.SSL = decoded.SSL
	} else {
		decoded.SSL = decoded.Server.SSL
	}
	if findYAMLConfigPath(root, []string{"security"}) != nil {
		decoded.Server.Security = decoded.Security
	} else {
		decoded.Security = decoded.Server.Security
	}
	if findYAMLConfigPath(root, []string{"web", "csrf"}) != nil {
		decoded.Server.CSRF = decoded.Web.CSRF
	} else {
		decoded.Web.CSRF = decoded.Server.CSRF
	}
	if findYAMLConfigPath(root, []string{"proxy"}) != nil {
		decoded.Server.TrustedProxies = decoded.Proxy.trustedProxiesConfig()
	} else if legacy := findYAMLConfigPath(root, []string{"server", "trusted_proxies"}); legacy != nil {
		var trusted TrustedProxiesConfig
		if err := legacy.Decode(&trusted); err != nil {
			return err
		}
		decoded.Server.TrustedProxies = trusted
		decoded.Proxy = ProxyConfigFromTrustedProxies(trusted)
	}
	*cfg = ServerConfig(decoded)
	cfg.Server.Scheduler = cfg.Scheduler
	return nil
}

func (cfg ServerConfig) MarshalYAML() (any, error) {
	type plainServerConfig ServerConfig
	encoded := plainServerConfig(cfg)
	encoded.Database = cfg.Server.Database
	encoded.Cache = cfg.Server.Cache
	encoded.Scheduler = cfg.Server.Scheduler
	encoded.SSL = cfg.Server.SSL
	encoded.Server.SSL = SSLConfig{}
	encoded.Server.Cache = CacheConfig{}
	encoded.Security = cfg.Server.Security
	encoded.Proxy = ProxyConfigFromTrustedProxies(cfg.Server.TrustedProxies)
	encoded.Server.Security = SecurityConfig{}
	encoded.Web.CSRF = cfg.Server.CSRF
	encoded.Server.CSRF = CSRFConfig{}
	return encoded, nil
}

// DataConfig controls external data sets stored beneath {data_dir}/security.
type DataConfig struct {
	CVE   CVEDataConfig   `yaml:"cve"`
	Trivy TrivyDataConfig `yaml:"trivy"`
}

// CVEDataConfig configures the NVD CVE API integration.
type CVEDataConfig struct {
	Source      string `yaml:"source"`
	FilterByCPE bool   `yaml:"filter_by_cpe"`
	APIKey      string `yaml:"api_key"`
}

// TrivyDataConfig configures the optional Trivy OCI database.
type TrivyDataConfig struct {
	Enabled bool   `yaml:"enabled"`
	Source  string `yaml:"source"`
}

// OutputConfig contains explicit terminal display preferences for the server.
type OutputConfig struct {
	Color string `yaml:"color"`
	Emoji *bool  `yaml:"emoji,omitempty"`
}

// ServerSettings holds the settings stored under the server YAML section.
type ServerSettings struct {
	Port           int                  `yaml:"port"`
	HTTPSPort      int                  `yaml:"-" json:"-"`
	ListenPort     int                  `yaml:"-" json:"-"`
	TLSListenPort  int                  `yaml:"-" json:"-"`
	Address        string               `yaml:"address"`
	Mode           string               `yaml:"mode"`
	FQDN           string               `yaml:"fqdn"`
	Domains        []string             `yaml:"-" json:"-"`
	BaseURL        string               `yaml:"baseurl"`
	URLDetection   URLDetectionConfig   `yaml:"url_detection"`
	PublicOrigin   string               `yaml:"public_origin"`
	APIVersion     string               `yaml:"api_version"`
	AdminPath      string               `yaml:"admin_path"`
	Daemonize      bool                 `yaml:"daemonize"`
	PIDFile        bool                 `yaml:"pidfile"`
	Healthz        HealthzConfig        `yaml:"healthz"`
	Maintenance    MaintenanceConfig    `yaml:"maintenance"`
	Branding       BrandingConfig       `yaml:"branding"`
	SEO            SEOConfig            `yaml:"seo"`
	Admin          AdminConfig          `yaml:"-"`
	Contact        ContactConfig        `yaml:"contact"`
	SSL            SSLConfig            `yaml:"-"`
	Database       DatabaseConfig       `yaml:"-"`
	Cache          CacheConfig          `yaml:"cache"`
	Limits         LimitsConfig         `yaml:"limits"`
	Compression    CompressionConfig    `yaml:"compression"`
	TrustedProxies TrustedProxiesConfig `yaml:"-"`
	Session        SessionConfig        `yaml:"session"`
	CSRF           CSRFConfig           `yaml:"-" json:"-"`
	I18n           I18nConfig           `yaml:"i18n"`
	Tracking       TrackingConfig       `yaml:"tracking"`
	Scheduler      SchedulerConfig      `yaml:"-" json:"-"`
	Update         UpdateConfig         `yaml:"update"`
	Security       SecurityConfig       `yaml:"-" json:"-"`
	Auth           AuthConfig           `yaml:"auth"`
	Features       FeaturesConfig       `yaml:"features"`
	Orgs           OrganizationsConfig  `yaml:"orgs"`
	Users          UsersConfig          `yaml:"users"`
	Notifications  NotificationsConfig  `yaml:"notifications"`
	Metrics        MetricsConfig        `yaml:"metrics"`
	GeoIP          GeoIPConfig          `yaml:"geoip"`
	Tor            TorConfig            `yaml:"tor"`
	I2P            I2PConfig            `yaml:"i2p"`
	Backup         BackupConfig         `yaml:"backup"`
	Restore        RestoreConfig        `yaml:"restore"`
	Compliance     ComplianceConfig     `yaml:"compliance"`
	Privacy        PrivacyConfig        `yaml:"privacy"`
	Pages          PagesConfig          `yaml:"pages"`
	Cluster        ClusterConfig        `yaml:"cluster"`
}

// ClusterConfig contains node identity and the shared stale-node pruning policy.
type ClusterConfig struct {
	NodeID      string `yaml:"node_id"`
	DisplayName string `yaml:"display_name"`
	PublicURL   string `yaml:"public_url"`
	PruneAfter  string `yaml:"prune_after"`
}

// ParseClusterPruneAfter parses the documented cluster pruning duration.
// Bare numbers are hours; 0 disables automatic pruning.
func ParseClusterPruneAfter(value string) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "0" {
		return 0, true
	}
	unit := byte('h')
	if len(value) > 0 {
		last := value[len(value)-1]
		if last == 'm' || last == 'h' || last == 'd' {
			unit = last
			value = value[:len(value)-1]
		}
	}
	amount, err := strconv.ParseInt(value, 10, 64)
	if err != nil || amount <= 0 {
		return 0, false
	}
	var duration time.Duration
	switch unit {
	case 'm':
		if amount > int64((time.Duration(1<<63-1))/time.Minute) {
			return 0, false
		}
		duration = time.Duration(amount) * time.Minute
	case 'h':
		if amount > int64((time.Duration(1<<63-1))/time.Hour) {
			return 0, false
		}
		duration = time.Duration(amount) * time.Hour
	case 'd':
		if amount > int64((time.Duration(1<<63-1))/(24*time.Hour)) {
			return 0, false
		}
		duration = time.Duration(amount) * 24 * time.Hour
	}
	if duration < time.Minute {
		return 0, false
	}
	return duration, true
}

// LogsConfig contains per-channel log settings.
type LogsConfig struct {
	Level    string          `yaml:"level"`
	Custom   string          `yaml:"custom"`
	Rotate   string          `yaml:"rotate"`
	Keep     string          `yaml:"keep"`
	Compress bool            `yaml:"compress"`
	Access   AccessLogConfig `yaml:"access"`
	Server   LogTypeConfig   `yaml:"server"`
	Error    ErrorLogConfig  `yaml:"error"`
	Security LogTypeConfig   `yaml:"security"`
	Syslog   SyslogLogConfig `yaml:"syslog"`
	Debug    DebugLogConfig  `yaml:"debug"`
	Audit    AuditLogConfig  `yaml:"audit"`
}

// AccessLogConfig controls the request log output format.
type AccessLogConfig struct {
	Type   string `yaml:"type"`
	Custom string `yaml:"custom"`
	File   string `yaml:"file"`
	Rotate string `yaml:"rotate"`
}

// LogTypeConfig selects a format for a non-access log stream.
type LogTypeConfig struct {
	Type string `yaml:"type"`
}

// ErrorLogConfig selects the error format and optional log file name.
type ErrorLogConfig struct {
	Type string `yaml:"type"`
	File string `yaml:"file"`
}

// LogRotationPolicy describes one local log's effective rotation settings.
type LogRotationPolicy struct {
	Kind     string
	File     string
	Rotate   string
	Keep     string
	Compress bool
}

// LogRotationPolicies resolves each kind's overrides against global defaults.
func (c LogsConfig) LogRotationPolicies() []LogRotationPolicy {
	rotate := firstLogSetting(c.Rotate, "weekly,50MB")
	keep := firstLogSetting(c.Keep, "none")
	filename := func(value, fallback string) string {
		value = strings.TrimSpace(value)
		if value == "" || filepath.Base(value) != value || strings.ContainsAny(value, "/\\\x00\r\n") {
			return fallback
		}
		return value
	}
	return []LogRotationPolicy{
		{Kind: "access", File: filename(c.Access.File, "access.log"), Rotate: firstLogSetting(c.Access.Rotate, rotate), Keep: keep, Compress: c.Compress},
		{Kind: "server", File: "server.log", Rotate: rotate, Keep: keep, Compress: c.Compress},
		{Kind: "error", File: filename(c.Error.File, "error.log"), Rotate: rotate, Keep: keep, Compress: c.Compress},
		{Kind: "audit", File: filename(c.Audit.Filename, "audit.log"), Rotate: firstLogSetting(c.Audit.Rotate, rotate), Keep: firstLogSetting(c.Audit.Keep, keep), Compress: c.Audit.AuditCompression(c.Compress)},
		{Kind: "security", File: "security.log", Rotate: rotate, Keep: keep, Compress: c.Compress},
		{Kind: "debug", File: "debug.log", Rotate: rotate, Keep: keep, Compress: c.Compress},
	}
}

func firstLogSetting(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

// SyslogLogConfig controls RFC 5424 formatting and the optional syslog
// transport settings used by the logging subsystem.
type SyslogLogConfig struct {
	Enabled           bool   `yaml:"enabled"`
	ForwardDebug      bool   `yaml:"forward_debug"`
	Address           string `yaml:"address"`
	Transport         string `yaml:"transport"`
	AppName           string `yaml:"app_name"`
	Facility          string `yaml:"facility"`
	TLSVerifyPeer     bool   `yaml:"tls_verify_peer"`
	TLSCAFile         string `yaml:"tls_ca_file"`
	TLSClientCertFile string `yaml:"tls_client_cert_file"`
	TLSClientKeyFile  string `yaml:"tls_client_key_file"`
}

// LogFormatTypes returns the formats allowed for one log kind.
func LogFormatTypes(kind string) []string {
	switch kind {
	case "access":
		return []string{"apache", "nginx", "json", "custom"}
	case "server", "error", "debug":
		return []string{"text", "json"}
	case "audit":
		return []string{"json"}
	case "security":
		return []string{"fail2ban", "syslog", "cef", "json", "text"}
	default:
		return nil
	}
}

// ValidateLogFormat checks a format against the documented formats for kind.
func ValidateLogFormat(kind, format string) error {
	for _, allowed := range LogFormatTypes(kind) {
		if format == allowed {
			return nil
		}
	}
	return fmt.Errorf("unsupported %s log format", kind)
}

var customLogVariables = map[string]struct{}{
	"time": {}, "date": {}, "datetime": {}, "remote_ip": {}, "method": {}, "path": {}, "query": {},
	"status": {}, "bytes": {}, "latency": {}, "latency_ms": {}, "user_agent": {}, "referer": {},
	"request_id": {}, "fqdn": {}, "protocol": {}, "tls_version": {}, "country": {}, "asn": {},
}

var customLogVariablePattern = regexp.MustCompile(`\{([^{}]+)\}`)

// ValidateCustomLogFormat rejects unknown or malformed format variables.
func ValidateCustomLogFormat(format string) error {
	if strings.ContainsAny(customLogVariablePattern.ReplaceAllString(format, ""), "{}") {
		return errors.New("malformed custom log variable")
	}
	for _, match := range customLogVariablePattern.FindAllStringSubmatch(format, -1) {
		if _, ok := customLogVariables[match[1]]; !ok {
			return fmt.Errorf("unknown custom log variable %q", match[1])
		}
	}
	return nil
}

// ValidateSyslogAddress checks a host or host:port without performing DNS.
func ValidateSyslogAddress(address string) error {
	address = strings.TrimSpace(address)
	if strings.HasPrefix(address, "unix://") {
		path := strings.TrimPrefix(address, "unix://")
		if filepath.IsAbs(path) && !strings.ContainsRune(path, '\x00') {
			return nil
		}
		return errors.New("syslog Unix socket must be an absolute path")
	}
	if filepath.IsAbs(address) && !strings.ContainsAny(address, "\x00\r\n") {
		return nil
	}
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") && net.ParseIP(strings.Trim(address, "[]")) != nil {
		return nil
	}
	if address == "" || strings.ContainsAny(address, "/@?# \t\r\n") {
		return errors.New("syslog address must be a host and optional port")
	}
	host, port, err := net.SplitHostPort(address)
	if err == nil {
		if host == "" {
			return errors.New("syslog address host is required")
		}
		value, parseErr := strconv.Atoi(port)
		if parseErr != nil || value < 1 || value > 65535 {
			return errors.New("syslog address port must be between 1 and 65535")
		}
		return nil
	}
	if net.ParseIP(address) != nil || validSyslogHostname(address) {
		return nil
	}
	return errors.New("syslog address must be a valid host and optional port")
}

func validSyslogHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			valid := (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '-'
			if !valid {
				return false
			}
		}
	}
	return true
}

type DebugLogConfig struct {
	Enabled bool   `yaml:"enabled"`
	Format  string `yaml:"type"`
}

// AuditLogConfig controls audit event recording and sensitive-field display.
type AuditLogConfig struct {
	Enabled          bool            `yaml:"enabled"`
	Filename         string          `yaml:"file"`
	Format           string          `yaml:"type"`
	Rotate           string          `yaml:"rotate"`
	Keep             string          `yaml:"keep"`
	Compress         *bool           `yaml:"compress"`
	Group            string          `yaml:"group"`
	Events           map[string]bool `yaml:"events"`
	MaskUsernames    bool            `yaml:"mask_usernames"`
	IncludeUserAgent bool            `yaml:"include_user_agent"`
}

// AuditCompression resolves the audit override, where nil means inherit the
// global log compression setting.
func (c AuditLogConfig) AuditCompression(global bool) bool {
	if c.Compress != nil {
		return *c.Compress
	}
	return global
}

type URLDetectionConfig struct {
	Learning     bool   `yaml:"learning"`
	MinSamples   int    `yaml:"min_samples"`
	SampleWindow string `yaml:"sample_window"`
	LogChanges   bool   `yaml:"log_changes"`
	LiveReload   bool   `yaml:"live_reload"`
}

// MaintenanceConfig controls automatic retry behavior after a critical
// startup failure. Self-healing is always enabled; these fields only set its
// pacing and optional failed-attempt limit.
type MaintenanceConfig struct {
	SelfHealing MaintenanceSelfHealingConfig `yaml:"self_healing"`
	Cleanup     MaintenanceCleanupConfig     `yaml:"cleanup"`
	Notify      MaintenanceNotifyConfig      `yaml:"notify"`
}

// MaintenanceNotifyConfig controls operational email notices on mode changes.
type MaintenanceNotifyConfig struct {
	OnEnter bool `yaml:"on_enter"`
	OnExit  bool `yaml:"on_exit"`
}

// UpdateConfig defines the single source of truth for application updates.
type UpdateConfig struct {
	Branch          string `yaml:"branch"`
	AutoInstall     bool   `yaml:"auto_install"`
	DeferDays       int    `yaml:"defer_days"`
	CLIMinVersion   string `yaml:"cli_min_version"`
	AgentMinVersion string `yaml:"agent_min_version"`
}

// ClientConfig controls server-provisioned CLI binary downloads.
type ClientConfig struct {
	BinaryDownload CLIBinaryDownloadConfig `yaml:"binary_download"`
}

// CLIBinaryDownloadConfig selects the operator-provisioned CLI release files.
type CLIBinaryDownloadConfig struct {
	Dir         string `yaml:"dir"`
	RequireAuth bool   `yaml:"require_auth"`
}

type MaintenanceSelfHealingConfig struct {
	RetryInterval string `yaml:"retry_interval"`
	MaxAttempts   int    `yaml:"max_attempts"`
}

// MaintenanceCleanupConfig controls disk-pressure cleanup behavior.
type MaintenanceCleanupConfig struct {
	DiskThreshold    int `yaml:"disk_threshold"`
	LogRetentionDays int `yaml:"log_retention_days"`
}

// ServerPaths contains the resolved paths used for this process lifetime.
type ServerPaths struct {
	Config         string
	Data           string
	Cache          string
	Backup         string
	Log            string
	PID            string
	Database       string
	ConfigSource   string
	DataSource     string
	CacheSource    string
	BackupSource   string
	LogSource      string
	DatabaseSource string
}

// ServerCLI contains command-line options consumed by app.Run.
type ServerCLI struct {
	BinaryName         string
	ShowHelp           bool
	ShowVersion        bool
	ShowStatus         bool
	AppMode            string
	ListenAddress      string
	ListenPort         string
	BaseURL            string
	ColorMode          string
	ColorFlagSet       bool
	Language           string
	ShellCommand       string
	ServiceCommand     string
	Daemonize          bool
	Debug              bool
	DebugSet           bool
	I2PEnabled         bool
	I2PSet             bool
	MaintenanceCommand string
	UpdateCommand      string
	Args               []string
}

// UnmarshalYAML accepts both the legacy numeric port and the dual-port string.
func (s *ServerSettings) UnmarshalYAML(node *yaml.Node) error {
	type plain ServerSettings
	filtered := *node
	filtered.Content = make([]*yaml.Node, 0, len(node.Content))
	var portNode *yaml.Node
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		if key.Value == "port" {
			portNode = value
			continue
		}
		filtered.Content = append(filtered.Content, key, value)
	}
	if err := filtered.Decode((*plain)(s)); err != nil {
		return err
	}
	if portNode == nil {
		return nil
	}
	value := strings.TrimSpace(portNode.Value)
	parts := strings.Split(value, ",")
	if len(parts) > 2 {
		return fmt.Errorf("server.port must contain one or two ports")
	}
	first, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return fmt.Errorf("invalid server.port: %w", err)
	}
	s.Port = first
	s.HTTPSPort = 0
	if len(parts) == 2 {
		second, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil {
			return fmt.Errorf("invalid HTTPS port: %w", err)
		}
		s.HTTPSPort = second
	}
	return nil
}

// MarshalYAML preserves the documented quoted dual-port representation.
func (s ServerSettings) MarshalYAML() (any, error) {
	type plain ServerSettings
	encoded, err := yaml.Marshal(plain(s))
	if err != nil {
		return nil, err
	}
	values := make(map[string]any)
	if err := yaml.Unmarshal(encoded, &values); err != nil {
		return nil, err
	}
	value := any(s.Port)
	if s.HTTPSPort > 0 {
		value = &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!str",
			Value: fmt.Sprintf("%d,%d", s.Port, s.HTTPSPort),
			Style: yaml.DoubleQuotedStyle,
		}
	}
	values["port"] = value
	return values, nil
}

// EffectivePort returns the bound listener port when startup selected one
// dynamically, otherwise the configured port.
func (s ServerSettings) EffectivePort() int {
	if s.ListenPort > 0 {
		return s.ListenPort
	}
	return s.Port
}

// EffectivePortForProto selects the runtime listener matching the resolved
// external request scheme, falling back to its configured public listener.
func (s ServerSettings) EffectivePortForProto(proto string) int {
	if proto == "https" {
		if s.TLSListenPort > 0 {
			return s.TLSListenPort
		}
		if s.HTTPSPort > 0 {
			return s.HTTPSPort
		}
		if s.SSL.Enabled || s.Port == 443 {
			return s.EffectivePort()
		}
		return 0
	}
	return s.EffectivePort()
}

// PagesConfig controls public pages whose behavior is configurable.
type PagesConfig struct {
	Contact ContactPageConfig `yaml:"contact"`
	Help    HelpPageConfig    `yaml:"help"`
}

type ContactPageConfig struct {
	Enabled          bool            `yaml:"enabled"`
	Captcha          string          `yaml:"captcha"`
	CaptchaSiteKey   string          `yaml:"captcha_site_key"`
	CaptchaSecretKey string          `yaml:"-"`
	SuccessMessage   string          `yaml:"success_message"`
	Antispam         ContactAntispam `yaml:"antispam"`
}

type ContactAntispam struct {
	Honeypot             bool     `yaml:"honeypot"`
	MinFillSeconds       int      `yaml:"min_fill_seconds"`
	MaxAgeSeconds        int      `yaml:"max_age_seconds"`
	PerIP                int      `yaml:"per_ip"`
	PerEmail             int      `yaml:"per_email"`
	Global               int      `yaml:"global"`
	Window               string   `yaml:"window"`
	MaxLinks             int      `yaml:"max_links"`
	RejectMarkup         bool     `yaml:"reject_markup"`
	BlockedWords         []string `yaml:"blocked_words"`
	BlockedEmailDomains  []string `yaml:"blocked_email_domains"`
	Strikes              int      `yaml:"strikes"`
	BanHours             int      `yaml:"ban_hours"`
	ReviewMinSeconds     int      `yaml:"review_min_seconds"`
	ReviewMaxSeconds     int      `yaml:"review_max_seconds"`
	DuplicateWindowHours int      `yaml:"duplicate_window_hours"`
}

type HelpPageConfig struct {
	Content string `yaml:"content"`
	MCP     string `yaml:"mcp"`
}

// ResolvedAPIVersion returns the configured API version URL segment (PART 14),
// falling back to "v1" when unset or invalid. A valid segment is lowercase
// alphanumeric (e.g. "v1", "v2beta"). Per the config rule, an invalid value is
// substituted with the default rather than causing a crash.
func (s ServerSettings) ResolvedAPIVersion() string {
	v := strings.ToLower(strings.TrimSpace(s.APIVersion))
	if v == "" || !isValidAPIVersion(v) {
		return "v1"
	}
	return v
}

// APIBasePath returns the mount prefix for all versioned API routes, e.g.
// "/api/v1" (PART 13/14). Never hardcode "/api/v1" — always use this.
func (s ServerSettings) APIBasePath() string {
	return "/api/" + s.ResolvedAPIVersion()
}

// isValidAPIVersion reports whether v is a valid API version URL segment:
// non-empty and composed only of lowercase letters and digits.
func isValidAPIVersion(v string) bool {
	if v == "" {
		return false
	}
	for _, r := range v {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// HealthzConfig controls the health endpoints per AI.md PART 13. The
// versioned /api/v1/server/healthz and the /server/healthz page are always
// registered; the bare-root /healthz alias is opt-in.
type HealthzConfig struct {
	Root HealthzRootConfig `yaml:"root"`
}

// HealthzRootConfig gates the optional root-level /healthz alias. Default
// false: /healthz is only served when server.healthz.root.enabled is true.
type HealthzRootConfig struct {
	Enabled bool `yaml:"enabled"`
}

// BackupConfig holds backup encryption/retention configuration per AI.md
// PART 22. The encryption password itself is NEVER stored here — only
// whether one has been set (Encryption.Enabled).
type BackupConfig struct {
	Encryption BackupEncryptionConfig `yaml:"encryption"`
	Retention  BackupRetentionConfig  `yaml:"retention"`
}

// RestoreConfig bounds disaster-recovery archive parsing per AI.md PART 22.
type RestoreConfig struct {
	MaxArchiveSize  string `yaml:"max_archive_size"`
	MaxExpandedSize string `yaml:"max_expanded_size"`
	MaxFiles        int    `yaml:"max_files"`
	MaxPathLength   int    `yaml:"max_path_length"`
}

// BackupEncryptionConfig tracks whether a backup password has been
// configured. Enabled is set true when an admin sets a password via the
// WebUI/API/setup wizard; the password itself is prompted on-demand and
// never persisted to server.yml.
type BackupEncryptionConfig struct {
	Enabled bool `yaml:"enabled"`
}

// BackupRetentionConfig controls how many backups are kept per AI.md
// PART 22 "Backup Retention". MaxTotalSize accepts a percentage ("10%"),
// an absolute size ("50G"), or a falsey value ("0", "false", "off", ...)
// to disable the cap.
type BackupRetentionConfig struct {
	MaxBackups   int    `yaml:"max_backups"`
	KeepWeekly   int    `yaml:"keep_weekly"`
	KeepMonthly  int    `yaml:"keep_monthly"`
	KeepYearly   int    `yaml:"keep_yearly"`
	MaxTotalSize string `yaml:"max_total_size"`
}

// ComplianceConfig selects individual standards; compliance mode is derived
// from whether any standard is enabled, per AI.md PART 22.
type ComplianceConfig struct {
	GDPR     bool `yaml:"gdpr"`
	CCPA     bool `yaml:"ccpa"`
	HIPAA    bool `yaml:"hipaa"`
	SOC2     bool `yaml:"soc2"`
	PCIDSS   bool `yaml:"pci_dss"`
	ISO27001 bool `yaml:"iso27001"`
	FedRAMP  bool `yaml:"fedramp"`
	LGPD     bool `yaml:"lgpd"`
	PIPEDA   bool `yaml:"pipeda"`
	APPI     bool `yaml:"appi"`
	PDPA     bool `yaml:"pdpa"`
}

// IsEnabled reports whether any configured compliance standard is enabled.
func (c ComplianceConfig) IsEnabled() bool {
	return c.GDPR || c.CCPA || c.HIPAA || c.SOC2 || c.PCIDSS || c.ISO27001 || c.FedRAMP || c.LGPD || c.PIPEDA || c.APPI || c.PDPA
}

// GeoIPConfig holds GeoIP database configuration per AI.md PART 20.
// Databases are sourced from sapics/ip-location-db (no API key required).
type GeoIPConfig struct {
	DenyCountries       []string            `yaml:"deny_countries" json:"deny_countries"`
	AllowCountries      []string            `yaml:"allow_countries" json:"allow_countries"`
	UnknownBehavior     string              `yaml:"unknown_behavior" json:"unknown_behavior"`
	TorBehavior         string              `yaml:"tor_behavior" json:"tor_behavior"`
	ContentRestrictions map[string][]string `yaml:"content_restrictions" json:"content_restrictions"`
	Presets             map[string][]string `yaml:"presets" json:"presets"`
}

// TorConfig holds Tor hidden service + outbound network configuration per
// AI.md PART 32. Hidden service is auto-enabled when the tor binary is found
// on PATH; this struct holds the service, network, performance, and bandwidth
// settings. Timeout values are integer seconds. Server.tor.binary is
// auto-detected when blank.
type TorConfig struct {
	Expose                    bool   `yaml:"expose"`
	Binary                    string `yaml:"binary"`
	ContactEmail              string `yaml:"contact_email"`
	StartupTimeout            int    `yaml:"startup_timeout"`
	UseNetwork                bool   `yaml:"use_network"`
	AllowUserPreference       bool   `yaml:"allow_user_preference"`
	MaxCircuits               int    `yaml:"max_circuits"`
	CircuitTimeout            int    `yaml:"circuit_timeout"`
	BootstrapTimeout          int    `yaml:"bootstrap_timeout"`
	SafeLogging               bool   `yaml:"safe_logging"`
	MaxStreamsPerCircuit      int    `yaml:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit bool   `yaml:"close_circuit_on_stream_limit"`
	BandwidthRate             string `yaml:"bandwidth_rate"`
	BandwidthBurst            string `yaml:"bandwidth_burst"`
	MaxMonthlyBandwidth       string `yaml:"max_monthly_bandwidth"`
	NumIntroPoints            int    `yaml:"num_intro_points"`
	VirtualPort               int    `yaml:"virtual_port"`
}

// UnmarshalYAML accepts historical duration strings for the two Tor timeout
// settings while normalizing them to the integer-seconds schema.
func (cfg *TorConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain TorConfig
	copyNode := *node
	copyNode.Content = make([]*yaml.Node, 0, len(node.Content))
	var circuitTimeout, bootstrapTimeout *yaml.Node
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		switch key.Value {
		case "circuit_timeout":
			circuitTimeout = value
		case "bootstrap_timeout":
			bootstrapTimeout = value
		default:
			copyNode.Content = append(copyNode.Content, key, value)
		}
	}
	var decoded plain
	if err := copyNode.Decode(&decoded); err != nil {
		return err
	}
	if circuitTimeout != nil {
		seconds, err := parseTorSeconds(circuitTimeout)
		if err != nil {
			return fmt.Errorf("server.tor.circuit_timeout: %w", err)
		}
		decoded.CircuitTimeout = seconds
	}
	if bootstrapTimeout != nil {
		seconds, err := parseTorSeconds(bootstrapTimeout)
		if err != nil {
			return fmt.Errorf("server.tor.bootstrap_timeout: %w", err)
		}
		decoded.BootstrapTimeout = seconds
	}
	*cfg = TorConfig(decoded)
	return nil
}

func parseTorSeconds(node *yaml.Node) (int, error) {
	if node.Tag == "!!int" {
		var seconds int
		if err := node.Decode(&seconds); err != nil {
			return 0, err
		}
		return seconds, nil
	}
	value := strings.TrimSpace(node.Value)
	if seconds, err := strconv.Atoi(value); err == nil {
		return seconds, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 || duration%time.Second != 0 {
		return 0, fmt.Errorf("must be a positive integer number of seconds")
	}
	return int(duration / time.Second), nil
}

// I2PConfig configures the optional I2P eepsite. Enabled defaults to the
// runtime container classification and is serialized only when explicitly
// configured or saved by an administrator.
type I2PConfig struct {
	Enabled        bool   `yaml:"enabled" json:"enabled"`
	Expose         bool   `yaml:"expose" json:"expose"`
	Binary         string `yaml:"binary" json:"binary"`
	SAMAddress     string `yaml:"sam_address" json:"sam_address"`
	EnabledSet     bool   `yaml:"-" json:"-"`
	PersistEnabled bool   `yaml:"-" json:"-"`
}

func (c I2PConfig) MarshalYAML() (any, error) {
	type output struct {
		Enabled    *bool  `yaml:"enabled,omitempty"`
		Expose     bool   `yaml:"expose"`
		Binary     string `yaml:"binary"`
		SAMAddress string `yaml:"sam_address"`
	}
	var enabled *bool
	if c.PersistEnabled {
		value := c.Enabled
		enabled = &value
	}
	return output{enabled, c.Expose, c.Binary, c.SAMAddress}, nil
}

// SetEnabled records an explicit configuration choice. Persist controls whether
// Save writes the value to server.yml (runtime environment/CLI overrides do not).
func (c *I2PConfig) SetEnabled(enabled, persist bool) {
	c.Enabled, c.EnabledSet, c.PersistEnabled = enabled, true, persist
}

func isContainerDefault() bool {
	return detectServiceManager() == "container"
}

func detectServiceManager() string {
	pid1 := ""
	if comm, err := os.ReadFile("/proc/1/comm"); err == nil {
		pid1 = strings.TrimSpace(string(comm))
	}
	return detectServiceManagerWith(isContainer, pid1, fileExists("/run/openrc"))
}

func detectServiceManagerWith(containerDetected func() bool, pid1 string, openRC bool) string {
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("RC_SVCNAME") != "" {
		if os.Getenv("INVOCATION_ID") != "" {
			return "systemd"
		}
		return "openrc"
	}
	if pid1 == "systemd" {
		return "systemd"
	}
	if pid1 == "openrc-init" || pid1 == "init" && openRC {
		return "openrc"
	}
	if os.Getenv("SVDIR") != "" {
		return "runit"
	}
	if os.Getenv("S6_LOGGING") != "" {
		return "s6"
	}
	if containerDetected() {
		return "container"
	}
	return "manual"
}

func isContainer() bool {
	for _, path := range []string{"/.dockerenv", "/.containerenv", "/run/.containerenv", "/dev/lxc"} {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	for _, key := range []string{"container", "CONTAINER", "DOCKER_CONTAINER", "KUBERNETES_SERVICE_HOST"} {
		if os.Getenv(key) != "" {
			return true
		}
	}
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		value := strings.ToLower(string(data))
		if strings.Contains(value, "docker") || strings.Contains(value, "kubepods") || strings.Contains(value, "lxc") {
			return true
		}
	}
	if data, err := os.ReadFile("/proc/" + strconv.Itoa(os.Getppid()) + "/comm"); err == nil {
		switch strings.TrimSpace(strings.ToLower(string(data))) {
		case "tini", "dumb-init", "s6-svscan", "runsv", "runsvdir", "catatonit", "docker-init", "caslink":
			return true
		}
	}
	return false
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// SecurityConfig holds security policy configuration per AI.md PART 17.
type SecurityConfig struct {
	Password       PasswordPolicyConfig  `yaml:"password"`
	MFA            MFAConfig             `yaml:"mfa"`
	AccountLockout AccountLockoutConfig  `yaml:"account_lockout"`
	Tokens         TokenPolicyConfig     `yaml:"tokens"`
	Blocklists     BlocklistsConfig      `yaml:"blocklists"`
	Blocklist      BlocklistConfig       `yaml:"blocklist,omitempty"`
	IPBlocks       IPBlocksConfig        `yaml:"ip_block"`
	Reports        SecurityReportsConfig `yaml:"reports"`

	// EncryptionKey is the canonical at-rest AES-256-GCM key per AI.md
	// PART 11 ("Cryptographic Keys"): base64-encoded 32 random bytes,
	// auto-generated on first run and persisted to secrets.yml. Used for
	// 2FA secrets and any other data the spec calls out as "encrypted at
	// rest" (security report bodies fall back to this key when no PGP
	// keypair exists).
	EncryptionKey string `yaml:"encryption_key,omitempty"`
	// EncryptionKeyVersion is incremented on every "Rotate Encryption Key"
	// admin action; starts at 1.
	EncryptionKeyVersion int `yaml:"encryption_key_version,omitempty"`
	runtimeKey           *runtimeEncryptionKey
}

type UserConfig struct {
	Auth UserAuthConfig `yaml:"auth"`
}

type UserAuthConfig struct {
	Require2FA        bool   `yaml:"require_2fa"`
	Allow2FA          bool   `yaml:"allow_2fa"`
	PartialSessionTTL string `yaml:"partial_session_ttl"`
}

type MFAConfig struct {
	Enabled bool     `yaml:"enabled"`
	Methods []string `yaml:"methods"`
}

// TokenPolicyConfig sets API token lifetime and rotation reminder defaults.
type TokenPolicyConfig struct {
	DefaultExpiry    string `yaml:"default_expiry"`
	MaxExpiry        string `yaml:"max_expiry"`
	RotationReminder string `yaml:"rotation_reminder"`
}

type AccountLockoutConfig struct {
	SoftLockAttempts      int    `yaml:"soft_lock_attempts"`
	SoftLockWindow        string `yaml:"soft_lock_window"`
	SoftLockDuration      string `yaml:"soft_lock_duration"`
	HardLockAttempts      int    `yaml:"hard_lock_attempts"`
	HardLockWindow        string `yaml:"hard_lock_window"`
	HardLockDuration      string `yaml:"hard_lock_duration"`
	PermanentLockAttempts int    `yaml:"permanent_lock_attempts"`
	PermanentLockWindow   string `yaml:"permanent_lock_window"`
}

// SecurityReportsConfig controls retention for closed coordinated-disclosure reports.
type SecurityReportsConfig struct {
	RetentionDays int `yaml:"retention_days"`
}

type IPBlocksConfig struct {
	HistoryRetentionDays int `yaml:"history_retention_days"`
}

// BlocklistsConfig controls IP and domain list enforcement.
type BlocklistsConfig struct {
	Enabled       bool                   `yaml:"enabled"`
	AutoUpdate    bool                   `yaml:"auto_update"`
	ExtraSources  []BlocklistExtraSource `yaml:"extra_sources"`
	Action        string                 `yaml:"action"`
	RejectMessage string                 `yaml:"reject_message,omitempty"`
	LogBlocked    bool                   `yaml:"log_blocked"`
}

// BlocklistExtraSource describes an operator-provided list.
type BlocklistExtraSource struct {
	ID      string `yaml:"id" json:"id"`
	Type    string `yaml:"type" json:"type"`
	URL     string `yaml:"url" json:"url"`
	Format  string `yaml:"format" json:"format"`
	Enabled *bool  `yaml:"enabled" json:"enabled"`
}

// IsEnabled resolves the source default without losing an explicit false.
func (s BlocklistExtraSource) IsEnabled() bool {
	return s.Enabled == nil || *s.Enabled
}

// BlocklistConfig holds IP/domain blocklist source configuration per AI.md PART 19.
// When Sources is empty the blocklist_update scheduler task silently skips.
type BlocklistConfig struct {
	// Sources lists remote blocklist files to download and cache locally.
	Sources []BlocklistSource `yaml:"sources"`
	// Dir overrides the default storage path ({data_dir}/security/blocklists).
	Dir string `yaml:"dir"`
}

// BlocklistSource describes a single remote blocklist feed.
type BlocklistSource struct {
	// Name is a human-readable label used in logs and the admin panel.
	Name string `yaml:"name"`
	// URL is the HTTP(S) address of the blocklist file (one entry per line).
	URL string `yaml:"url"`
	// Type is "ip", "domain", or "mixed".
	Type string `yaml:"type"`
	// Enabled controls whether this source is downloaded. Defaults to true.
	Enabled bool `yaml:"enabled"`
}

// PasswordPolicyConfig holds password complexity requirements per AI.md PART 17.
// Complexity checks are off by default; compliance mode enables uppercase,
// number, and special-character checks as specified by AI.md PART 5.
type PasswordPolicyConfig struct {
	MinLength        int  `yaml:"min_length"`        // minimum password length (default 8)
	RequireUppercase bool `yaml:"require_uppercase"` // at least one A-Z
	RequireLowercase bool `yaml:"require_lowercase"` // at least one a-z
	RequireNumber    bool `yaml:"require_number"`    // at least one 0-9
	RequireSpecial   bool `yaml:"require_special"`   // at least one !@#$%^&*…
	MaxAgeDays       int  `yaml:"max_age_days"`
	HistoryCount     int  `yaml:"history_count"`
}

// EffectivePasswordPolicy applies the minimum password controls required by
// HIPAA, SOC2, or PCI-DSS while preserving stricter configured values.
func EffectivePasswordPolicy(policy PasswordPolicyConfig, compliance ComplianceConfig) PasswordPolicyConfig {
	if compliance.HIPAA || compliance.SOC2 || compliance.PCIDSS {
		if policy.MinLength < 12 {
			policy.MinLength = 12
		}
		policy.RequireUppercase = true
		policy.RequireNumber = true
		policy.RequireSpecial = true
		if policy.MaxAgeDays < 90 {
			policy.MaxAgeDays = 90
		}
		if policy.HistoryCount < 12 {
			policy.HistoryCount = 12
		}
	}
	if policy.MinLength <= 0 {
		policy.MinLength = 8
	}
	return policy
}

// LimitsConfig holds HTTP request limits per AI.md PART 12.
type LimitsConfig struct {
	MaxBodySize  string `yaml:"max_body_size"` // e.g., "10MB"
	ReadTimeout  int    `yaml:"read_timeout"`  // seconds
	WriteTimeout int    `yaml:"write_timeout"` // seconds
	IdleTimeout  int    `yaml:"idle_timeout"`  // seconds
}

// CompressionConfig holds response compression settings per AI.md PART 12.
type CompressionConfig struct {
	Enabled bool     `yaml:"enabled"`
	Level   int      `yaml:"level"` // 1–9
	Types   []string `yaml:"types"` // MIME types to compress
}

// TrustedProxiesConfig holds X-Forwarded-* trust gate config per AI.md PART 12.
type TrustedProxiesConfig struct {
	// Additional public IP addresses or CIDRs.
	Additional     []string `yaml:"additional"`
	ClientIPHeader string   `yaml:"client_ip_header"`
}

// ProxyConfig contains the canonical proxy settings stored at the config root.
type ProxyConfig struct {
	Trusted  []string `yaml:"trusted"`
	IPHeader string   `yaml:"ip_header"`
}

func ProxyConfigFromTrustedProxies(trusted TrustedProxiesConfig) ProxyConfig {
	return ProxyConfig{Trusted: append([]string(nil), trusted.Additional...), IPHeader: trusted.ClientIPHeader}
}

func (p ProxyConfig) trustedProxiesConfig() TrustedProxiesConfig {
	return TrustedProxiesConfig{Additional: append([]string(nil), p.Trusted...), ClientIPHeader: p.IPHeader}
}

// SessionConfig holds admin and user session cookie settings per AI.md PART 12.
type SessionConfig struct {
	Admin            SessionCookieConfig `yaml:"admin"`
	User             SessionCookieConfig `yaml:"user"`
	ExtendOnActivity bool                `yaml:"extend_on_activity"`
	Secure           string              `yaml:"secure"` // auto|true|false
	HTTPOnly         bool                `yaml:"http_only"`
	SameSite         string              `yaml:"same_site"` // strict|lax|none
	Timeout          string              `yaml:"timeout"`   // e.g. "24h"
}

// SessionCookieConfig holds per-role session cookie settings.
type SessionCookieConfig struct {
	CookieName  string `yaml:"cookie_name"`
	MaxAge      int    `yaml:"max_age"`      // seconds
	IdleTimeout int    `yaml:"idle_timeout"` // seconds
}

// CSRFConfig controls CSRF validation on server-rendered frontend routes.
type CSRFConfig struct {
	Enabled     bool     `yaml:"enabled"`
	Secure      string   `yaml:"secure"`
	ExemptPaths []string `yaml:"exempt_paths"`
}

// ParseSessionTimeoutDuration accepts Go durations and whole-day values such as 7d.
func ParseSessionTimeoutDuration(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if strings.HasSuffix(strings.ToLower(value), "d") {
		days, err := strconv.ParseInt(value[:len(value)-1], 10, 64)
		if err != nil || days <= 0 || days > int64((1<<63-1)/int64(24*time.Hour)) {
			return 0, fmt.Errorf("invalid session timeout")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, fmt.Errorf("invalid session timeout")
	}
	return duration, nil
}

// ParseTokenPolicyDuration accepts Go durations, whole-day values, and an
// optional zero value for policies where zero means no automatic expiry.
func ParseTokenPolicyDuration(value string, allowZero bool) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if allowZero && value == "0" {
		return 0, nil
	}
	return ParseSessionTimeoutDuration(value)
}

// I18nConfig holds internationalisation settings per AI.md PART 12.
type I18nConfig struct {
	DefaultLanguage string   `yaml:"default_language"`
	Supported       []string `yaml:"supported"`
}

// TrackingConfig holds analytics platform configuration per AI.md PART 12.
// Only active when the user explicitly sets Type — telemetry is opt-in.
type TrackingConfig struct {
	Type string `yaml:"type"` // google|matomo|plausible|umami|fathom|simple|cloudflare
	ID   string `yaml:"id"`   // tracking / measurement ID
	URL  string `yaml:"url"`  // self-hosted instance URL (required for some types)
}

// PrivacyConfig holds server-wide privacy settings, including the always-on
// cookie-consent banner (GDPR/CCPA) per AI.md PART 12. The banner is never
// disabled — sessions and preferences use cookies — but its text adapts to
// whether user data is sold (Data.Sold).
type PrivacyConfig struct {
	HashReportIPs bool                 `yaml:"hash_report_ips"`
	Data          PrivacyDataConfig    `yaml:"data"`
	Consent       ConsentConfig        `yaml:"consent"`
	Cookies       PrivacyCookiesConfig `yaml:"cookies"`
	Retention     PrivacyRetention     `yaml:"retention"`
	ThirdParty    PrivacyThirdParty    `yaml:"third_party"`
}

// PrivacyDataConfig drives dynamic CCPA "Do Not Sell" messaging.
type PrivacyDataConfig struct {
	Sold           bool             `yaml:"sold" json:"sold"`
	StoredOnServer bool             `yaml:"stored_on_server" json:"stored_on_server"`
	Sharing        []PrivacySharing `yaml:"sharing" json:"sharing"`
}

type PrivacySharing struct {
	Condition string `yaml:"condition" json:"condition"`
	When      string `yaml:"when" json:"when"`
	Data      string `yaml:"data" json:"data"`
}

type PrivacyCookiesConfig struct {
	Essential   PrivacyCookieCategory `yaml:"essential" json:"essential"`
	Preferences PrivacyCookieCategory `yaml:"preferences" json:"preferences"`
	Analytics   AnalyticsCookie       `yaml:"analytics" json:"analytics"`
}

type PrivacyCookieCategory struct {
	Enabled     bool   `yaml:"enabled" json:"enabled"`
	Description string `yaml:"description" json:"description"`
}

// AnalyticsCookie adds the sold-state copy suffixes to the analytics category.
type AnalyticsCookie struct {
	Enabled                  bool   `yaml:"enabled" json:"enabled"`
	Description              string `yaml:"description" json:"description"`
	DescriptionSuffixNotSold string `yaml:"description_suffix_not_sold" json:"description_suffix_not_sold"`
	DescriptionSuffixSold    string `yaml:"description_suffix_sold" json:"description_suffix_sold"`
}

type PrivacyRetention struct {
	Period            string `yaml:"period" json:"period"`
	ExportAvailable   bool   `yaml:"export_available" json:"export_available"`
	DeletionAvailable bool   `yaml:"deletion_available" json:"deletion_available"`
}

type PrivacyThirdParty struct {
	Services []PrivacyThirdPartyService `yaml:"services" json:"services"`
}

type PrivacyThirdPartyService struct {
	Name      string `yaml:"name" json:"name"`
	Purpose   string `yaml:"purpose" json:"purpose"`
	DataSent  string `yaml:"data_sent" json:"data_sent"`
	PolicyURL string `yaml:"policy_url" json:"policy_url"`
}

// ConsentConfig configures the cookie-consent banner text, links, and buttons.
type ConsentConfig struct {
	Message               string         `yaml:"message" json:"message"`
	MessageIfSold         string         `yaml:"message_if_sold" json:"message_if_sold"`
	Policy                ConsentPolicy  `yaml:"policy" json:"policy"`
	Buttons               ConsentButtons `yaml:"buttons" json:"buttons"`
	Position              string         `yaml:"position" json:"position"`
	ShowPreferences       bool           `yaml:"show_preferences" json:"show_preferences"`
	PreferencesText       string         `yaml:"preferences_text" json:"preferences_text"`
	ShowUntilAcknowledged bool           `yaml:"show_until_acknowledged" json:"show_until_acknowledged"`
}

// ConsentPolicy is the inline privacy-policy link shown in the banner.
type ConsentPolicy struct {
	Text    string `yaml:"text" json:"text"`
	URL     string `yaml:"url" json:"url"`
	Version string `yaml:"version" json:"version"`
}

// ConsentButtons holds the accept/decline button labels.
type ConsentButtons struct {
	Accept  string `yaml:"accept" json:"accept"`
	Decline string `yaml:"decline" json:"decline"`
}

// GetConsentMessage returns the banner message appropriate to the data-sold
// setting: MessageIfSold when data is sold (and set), otherwise Message.
func (p PrivacyConfig) GetConsentMessage() string {
	if p.Data.Sold && p.Consent.MessageIfSold != "" {
		return p.Consent.MessageIfSold
	}
	return p.Consent.Message
}

// GetAnalyticsDescription returns the configured analytics description and
// the suffix matching the current data-sale policy.
func (p PrivacyConfig) GetAnalyticsDescription() string {
	description := strings.TrimSpace(p.Cookies.Analytics.Description)
	suffix := p.Cookies.Analytics.DescriptionSuffixNotSold
	if p.Data.Sold {
		suffix = p.Cookies.Analytics.DescriptionSuffixSold
	}
	if suffix = strings.TrimSpace(suffix); suffix != "" {
		if description != "" {
			return description + " " + suffix
		}
		return suffix
	}
	return description
}

// ContactConfig holds unified notification recipient config per AI.md PART 12.
type ContactConfig struct {
	Admin    ContactRecipient `yaml:"admin"`
	Security ContactRecipient `yaml:"security"`
	Abuse    ContactRecipient `yaml:"abuse"`
	General  ContactRecipient `yaml:"general"`
	DPO      DPOContact       `yaml:"dpo"`
}

// DPOContact identifies the optional data protection officer contact.
type DPOContact struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

// ContactRecipient holds a single notification role's target address and optional
// webhook transports. Webhook fields are keyed by provider name.
type ContactRecipient struct {
	Email    string            `yaml:"email"`
	Webhooks map[string]string `yaml:"webhooks,omitempty"` // provider → URL
}

// MetricsConfig holds Prometheus metrics configuration per AI.md PART 21.
type MetricsConfig struct {
	Enabled         bool              `yaml:"enabled"`
	Root            MetricsRootConfig `yaml:"root"`
	Auth            MetricsAuthConfig `yaml:"auth"`
	IncludeSystem   bool              `yaml:"include_system"`
	IncludeRuntime  bool              `yaml:"include_runtime"`
	Loki            MetricsLokiConfig `yaml:"loki"`
	DurationBuckets []float64         `yaml:"duration_buckets"`
	SizeBuckets     []float64         `yaml:"size_buckets"`
}

type MetricsRootConfig struct {
	Enabled bool `yaml:"enabled"`
}

type MetricsAuthConfig struct {
	AllowUnauthenticated bool                 `yaml:"allow_unauthenticated"`
	Tokens               MetricsServiceTokens `yaml:"-" json:"-"`
}

type MetricsServiceTokens struct {
	Prometheus string `yaml:"-" json:"-"`
	Grafana    string `yaml:"-" json:"-"`
	Loki       string `yaml:"-" json:"-"`
}

type MetricsLokiConfig struct {
	Enabled     bool   `yaml:"enabled"`
	URL         string `yaml:"url"`
	Tenant      string `yaml:"tenant"`
	Environment string `yaml:"environment"`
	Debug       bool   `yaml:"debug"`
}

// NotificationsConfig holds notification channel configuration per AI.md
// PART 18. The Email sub-struct mirrors the spec's
// cfg.Server.Notifications.Email.SMTP.{Host,Port,Username,...} access path.
type NotificationsConfig struct {
	RetentionDays int         `yaml:"retention_days"`
	WebUI         WebUIConfig `yaml:"webui"`
	Email         EmailConfig `yaml:"email"`
}

// WebUIConfig controls the appearance and timing of in-page notifications.
type WebUIConfig struct {
	Position        string `yaml:"position"`
	Duration        int    `yaml:"duration"`
	WarningDuration int    `yaml:"warning_duration"`
}

// EmailConfig holds SMTP / sender configuration. When SMTP.Host is empty
// the EmailService treats email as unconfigured and silently skips sends
// per PART 26 "No SMTP = No emails".
type EmailConfig struct {
	Enabled bool            `yaml:"-"`
	From    EmailFromConfig `yaml:"from"`
	Events  map[string]bool `yaml:"events"`
	SMTP    SMTPConfig      `yaml:"smtp"`
}

type EmailFromConfig struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

func defaultNotificationEmailEvents() map[string]bool {
	return map[string]bool{
		"startup": false, "shutdown": false, "backup_complete": false, "backup_failed": true,
		"ssl_expiring": true, "ssl_renewed": false, "ssl_renewal_failed": true, "login_alert": true,
		"security_alert": true, "scheduler_error": true, "password_changed": true, "token_regenerated": true,
		"update_available": false, "update_installed": true, "update_failed": true, "update_staged": true,
	}
}

// SMTPConfig holds SMTP server connection details. Host is the only
// required field; everything else has a sane default (port 587, no auth,
// auto-TLS).
type SMTPConfig struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	TLS      string `yaml:"tls"`
}

// BrandingConfig holds branding settings
type BrandingConfig struct {
	Title        string                `yaml:"title"`
	Tagline      string                `yaml:"tagline"`
	Description  string                `yaml:"description"`
	LogoURL      string                `yaml:"logo"`
	FaviconURL   string                `yaml:"favicon"`
	DefaultTheme string                `yaml:"-"`
	PrimaryColor string                `yaml:"-"`
	Content      BrandingContentConfig `yaml:"content"`
}

// BrandingContentConfig contains operator-authored page extensions.
type BrandingContentConfig struct {
	Header  OperatorContentConfig `yaml:"header"`
	About   OperatorContentConfig `yaml:"about"`
	Privacy OperatorContentConfig `yaml:"privacy"`
	Footer  OperatorContentConfig `yaml:"footer"`
	Terms   OperatorContentConfig `yaml:"terms"`
}

// OperatorContentConfig supports one shared body string or a localized body map.
type OperatorContentConfig struct {
	Format string `yaml:"format,omitempty"`
	Body   any    `yaml:"body,omitempty"`
}

// SEOConfig holds SEO settings
type SEOConfig struct {
	Keywords []string `yaml:"keywords"`
}

// AdminConfig holds legacy in-memory aliases for admin settings.
type AdminConfig struct {
	// Email and Path are in-memory compatibility aliases. Persisted values live
	// at server.contact.admin.email and server.admin_path.
	Email string `yaml:"-"`
	Path  string `yaml:"-"`
}

const defaultAdminPath = "administration"

var reservedAdminPaths = map[string]struct{}{
	"about": {}, "api": {}, "assets": {}, "auth": {}, "contact": {},
	"docs": {}, "health": {}, "healthz": {}, "help": {}, "metrics": {},
	"preferences": {}, "privacy": {}, "security": {}, "static": {},
	"terms": {}, "version": {}, ".well-known": {},
}

func adminPathProblem(path string) string {
	if len(path) < 2 || len(path) > 32 {
		return "must be between 2 and 32 characters"
	}
	if path[0] == '-' || path[len(path)-1] == '-' {
		return "must not begin or end with a hyphen"
	}
	for _, r := range path {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return "must contain only lowercase letters, numbers, and hyphens"
		}
	}
	if _, reserved := reservedAdminPaths[path]; reserved {
		return "is a reserved route path"
	}
	return ""
}

// ValidateAdminPath checks the configured admin route segment and its reserved
// route names.
func ValidateAdminPath(path string) error {
	if problem := adminPathProblem(path); problem != "" {
		return fmt.Errorf("invalid admin_path %q: %s", path, problem)
	}
	return nil
}

// SSLConfig holds SSL/TLS settings
type SSLConfig struct {
	Enabled     bool              `yaml:"enabled"`
	Cert        string            `yaml:"cert"`
	Key         string            `yaml:"key"`
	MinVersion  string            `yaml:"min_version"`
	LetsEncrypt LetsEncryptConfig `yaml:"letsencrypt"`
}

func (c SSLConfig) IsZero() bool {
	return !c.Enabled && c.Cert == "" && c.Key == "" && c.MinVersion == "" && c.LetsEncrypt.IsZero()
}

// LetsEncryptConfig holds Let's Encrypt settings
type LetsEncryptConfig struct {
	Enabled     bool     `yaml:"enabled"`
	Email       string   `yaml:"email"`
	Challenge   string   `yaml:"challenge"`
	Staging     bool     `yaml:"staging"`
	DNSProvider string   `yaml:"dns_provider"`
	Domains     []string `yaml:"domains"`
}

func (c LetsEncryptConfig) IsZero() bool {
	return !c.Enabled && c.Email == "" && c.Challenge == "" && !c.Staging && c.DNSProvider == "" && len(c.Domains) == 0
}

// DatabaseConfig holds database settings
type DatabaseConfig struct {
	Driver   string                  `yaml:"driver"`
	URL      string                  `yaml:"url"`
	Host     string                  `yaml:"host"`
	Port     int                     `yaml:"port,omitempty"`
	Name     string                  `yaml:"name"`
	Username string                  `yaml:"username"`
	Password string                  `yaml:"password"`
	Token    string                  `yaml:"token"`
	SSLMode  string                  `yaml:"sslmode"`
	SSLCA    string                  `yaml:"ssl_ca"`
	SSLCert  string                  `yaml:"ssl_cert"`
	SSLKey   string                  `yaml:"ssl_key"`
	Cache    DatabaseMirrorConfig    `yaml:"cache"`
	Replicas []DatabaseReplicaConfig `yaml:"replicas,omitempty"`
	Sync     DatabaseSyncConfig      `yaml:"sync"`
}

// DatabaseReplicaConfig describes one per-node downstream mixed-mode replica.
type DatabaseReplicaConfig struct {
	Name     string `yaml:"name"`
	Driver   string `yaml:"driver"`
	URL      string `yaml:"url"`
	ReadOnly bool   `yaml:"read_only"`
	Sync     *bool  `yaml:"sync,omitempty"`
}

// DatabaseSyncConfig controls the primary outbox publisher and replica pollers.
type DatabaseSyncConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Interval string `yaml:"interval"`
}

// DatabaseMirrorConfig defines the always-on SQLite mirror used with remote
// primary databases.
type DatabaseMirrorConfig struct {
	Path         string `yaml:"path"`
	SyncInterval string `yaml:"sync_interval"`
	MaxAge       string `yaml:"max_age"`
}

// CacheConfig defines the local or shared cache connection per AI.md PART 12.
type CacheConfig struct {
	Type          string   `yaml:"type"`
	URL           string   `yaml:"url"`
	Host          string   `yaml:"host"`
	Port          int      `yaml:"port"`
	Username      string   `yaml:"username"`
	Password      string   `yaml:"password"`
	DB            int      `yaml:"db"`
	TLS           bool     `yaml:"tls"`
	TLSSkipVerify bool     `yaml:"tls_skip_verify"`
	TLSCA         string   `yaml:"tls_ca"`
	TLSCert       string   `yaml:"tls_cert"`
	TLSKey        string   `yaml:"tls_key"`
	PoolSize      int      `yaml:"pool_size"`
	MinIdle       int      `yaml:"min_idle"`
	Timeout       string   `yaml:"timeout"`
	Prefix        string   `yaml:"prefix"`
	TTL           string   `yaml:"ttl"`
	Cluster       bool     `yaml:"cluster"`
	ClusterNodes  []string `yaml:"cluster_nodes"`
}

// RateLimitClass defines one sliding-window request class.
type RateLimitClass struct {
	Requests int `yaml:"requests"`
	Window   int `yaml:"window"`
}

// RateLimitAuthFailureConfig defines independent failed-authentication budgets.
type RateLimitAuthFailureConfig struct {
	Requests       int `yaml:"requests"`
	Window         int `yaml:"window"`
	PrefixRequests int `yaml:"prefix_requests"`
	GlobalRequests int `yaml:"global_requests"`
}

// RateLimitConfig holds the always-on endpoint-class rate-limit policy.
type RateLimitConfig struct {
	Read         RateLimitClass             `yaml:"read"`
	Write        RateLimitClass             `yaml:"write"`
	Health       RateLimitClass             `yaml:"health"`
	Strict       RateLimitClass             `yaml:"strict"`
	AuthFailures RateLimitAuthFailureConfig `yaml:"auth_failures"`
	FileUpload   RateLimitClass             `yaml:"file_upload"`
	GlobalBurst  int                        `yaml:"global_burst"`
}

const (
	MaxRateLimitRequests = 1_000_000
	MaxRateLimitWindow   = 86_400
)

func defaultRateLimitConfig() RateLimitConfig {
	return RateLimitConfig{
		Read:         RateLimitClass{Requests: 120, Window: 60},
		Write:        RateLimitClass{Requests: 10, Window: 60},
		Health:       RateLimitClass{Requests: 120, Window: 60},
		Strict:       RateLimitClass{Requests: 10, Window: 900},
		AuthFailures: RateLimitAuthFailureConfig{Requests: 5, Window: 900, PrefixRequests: 20, GlobalRequests: 1000},
		FileUpload:   RateLimitClass{Requests: 10, Window: 3600},
		GlobalBurst:  240,
	}
}

// SchedulerConfig holds scheduler settings per AI.md PART 19. Task settings
// are keyed by task ID; the legacy fields remain internal runtime adapters.
type SchedulerConfig struct {
	Enabled bool `yaml:"-"`

	// Timezone used to evaluate cron expressions (PART 19 "Core Requirements").
	// Empty or invalid falls back to UTC.
	Timezone string `yaml:"timezone"`

	// CatchUpWindow: run missed tasks on startup if the missed next_run falls
	// within this duration of now (PART 19 "Startup Behavior"). Duration
	// string, e.g. "1h".
	CatchUpWindow string `yaml:"catch_up_window"`

	Tasks SchedulerTasksConfig `yaml:"tasks"`

	// MaxRetries/RetryDelay are internal fallback values; the persistent retry
	// policy is configured per task under Tasks.
	MaxRetries int    `yaml:"-"`
	RetryDelay string `yaml:"-"`

	SessionCleanupCron    string `yaml:"-"`
	SessionCleanupEnabled bool   `yaml:"-"`

	TokenCleanupCron    string `yaml:"-"`
	TokenCleanupEnabled bool   `yaml:"-"`

	ExpireURLsCron    string `yaml:"-"`
	ExpireURLsEnabled bool   `yaml:"-"`

	LogRotationCron    string `yaml:"-"`
	LogRotationEnabled bool   `yaml:"-"`

	BackupCron    string `yaml:"-"`
	BackupEnabled bool   `yaml:"-"`

	BackupHourlyCron    string `yaml:"-"`
	BackupHourlyEnabled bool   `yaml:"-"`

	SSLRenewalCron    string `yaml:"-"`
	SSLRenewalEnabled bool   `yaml:"-"`

	GeoIPUpdateCron    string `yaml:"-"`
	GeoIPUpdateEnabled bool   `yaml:"-"`

	BlocklistUpdateCron    string `yaml:"-"`
	BlocklistUpdateEnabled bool   `yaml:"-"`

	CVEUpdateCron    string `yaml:"-"`
	CVEUpdateEnabled bool   `yaml:"-"`

	// These runtime values are copied from ServerSettings.Update before the
	// scheduler starts; persisted update settings live under server.update.
	UpdateCheckCron    string `yaml:"-"`
	UpdateCheckEnabled bool   `yaml:"-"`
	UpdateBranch       string `yaml:"-" json:"-"`
	UpdateAutoInstall  bool   `yaml:"-" json:"-"`
	UpdateDeferDays    int    `yaml:"-" json:"-"`
	UpdateBuildEpoch   string `yaml:"-" json:"-"`

	HealthcheckCron    string `yaml:"-"`
	HealthcheckEnabled bool   `yaml:"-"`

	TorHealthCron    string `yaml:"-"`
	TorHealthEnabled bool   `yaml:"-"`
	I2PHealthCron    string `yaml:"-"`
	I2PHealthEnabled bool   `yaml:"-"`

	// ClusterHeartbeatCron/Enabled implement `cluster_heartbeat` (PART 19);
	// the task is a no-op when the node is not running in cluster mode.
	ClusterHeartbeatCron    string `yaml:"-"`
	ClusterHeartbeatEnabled bool   `yaml:"-"`

	// DomainVerificationCron/Enabled implement the custom-domain maintenance
	// task (PART 36): retry pending/failed DNS-TXT verifications still inside
	// the verification_ttl window and clean up domains left unverified past it.
	// The task is a no-op when the custom_domains feature is disabled.
	DomainVerificationCron    string `yaml:"-"`
	DomainVerificationEnabled bool   `yaml:"-"`

	CustomDomainSSLRenewalCron    string `yaml:"-"`
	CustomDomainSSLRenewalEnabled bool   `yaml:"-"`
}

type SchedulerTasksConfig map[string]SchedulerTaskConfig

func (cfg SchedulerConfig) MarshalYAML() (any, error) {
	values := make(map[string]any, len(cfg.Tasks)+2)
	if cfg.Timezone != "" {
		values["timezone"] = cfg.Timezone
	}
	if cfg.CatchUpWindow != "" {
		values["catch_up_window"] = cfg.CatchUpWindow
	}
	for id, task := range cfg.Tasks {
		values[id] = task
	}
	return values, nil
}

func (cfg *SchedulerConfig) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("scheduler configuration must be a mapping")
	}
	if cfg.Tasks == nil {
		cfg.Tasks = make(SchedulerTasksConfig)
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index].Value, node.Content[index+1]
		switch key {
		case "timezone":
			if err := value.Decode(&cfg.Timezone); err != nil {
				return fmt.Errorf("decode scheduler.timezone: %w", err)
			}
		case "catch_up_window":
			if err := value.Decode(&cfg.CatchUpWindow); err != nil {
				return fmt.Errorf("decode scheduler.catch_up_window: %w", err)
			}
		default:
			task := cfg.Tasks[key]
			if err := value.Decode(&task); err != nil {
				return fmt.Errorf("decode scheduler.%s: %w", key, err)
			}
			cfg.Tasks[key] = task
		}
	}
	return nil
}

type SchedulerTaskConfig struct {
	Schedule    string `yaml:"schedule"`
	Enabled     bool   `yaml:"enabled"`
	RetryOnFail bool   `yaml:"retry_on_fail"`
	RetryDelay  string `yaml:"retry_delay"`
	Timeout     string `yaml:"timeout"`
}

// WebConfig holds web frontend settings
type WebConfig struct {
	UI            UIConfig            `yaml:"ui"`
	CORS          string              `yaml:"cors"`
	Security      WebSecurityConfig   `yaml:"security"`
	Headers       WebHeadersConfig    `yaml:"headers"`
	CSP           WebCSPConfig        `yaml:"csp"`
	HSTS          WebHSTSConfig       `yaml:"hsts"`
	CSRF          CSRFConfig          `yaml:"csrf"`
	Reports       WebReportsConfig    `yaml:"reports"`
	Announcements AnnouncementsConfig `yaml:"announcements"`
	LLMS          LLMSConfig          `yaml:"llms"`
}

// AnnouncementsConfig contains site-wide service notices shown to visitors.
type AnnouncementsConfig struct {
	Enabled  bool                 `yaml:"enabled"`
	Messages []AnnouncementConfig `yaml:"messages"`
}

// AnnouncementConfig is one scheduled site-wide service notice.
type AnnouncementConfig struct {
	ID          string `yaml:"id"`
	Type        string `yaml:"type"`
	Title       string `yaml:"title"`
	Message     string `yaml:"message"`
	Start       string `yaml:"start"`
	End         string `yaml:"end"`
	Dismissible bool   `yaml:"dismissible"`
}

// WebCSPConfig controls Content Security Policy report sampling.
type WebCSPConfig struct {
	Enabled           bool    `yaml:"enabled"`
	Mode              string  `yaml:"mode"`
	ReportsEnabled    bool    `yaml:"reports_enabled"`
	ReportsSampleRate float64 `yaml:"reports_sample_rate"`
}

type WebHSTSConfig struct {
	Enabled           bool `yaml:"enabled"`
	MaxAgeSeconds     int  `yaml:"max_age_seconds"`
	IncludeSubdomains bool `yaml:"include_subdomains"`
	Preload           bool `yaml:"preload"`
}

// WebReportsConfig controls public browser-report intake limits.
type WebReportsConfig struct {
	RateLimitPerMinute  int `yaml:"rate_limit_per_minute"`
	RateLimitPerIPBurst int `yaml:"rate_limit_per_ip_burst"`
}

// WebHeadersConfig controls browser privacy-signal handling.
type WebHeadersConfig struct {
	HonorSecGPC                      bool `yaml:"honor_sec_gpc" json:"honor_sec_gpc"`
	HonorDNT                         bool `yaml:"honor_dnt" json:"honor_dnt"`
	ClearSiteDataOnLogout            bool `yaml:"clear_site_data_on_logout" json:"clear_site_data_on_logout"`
	ClearSiteDataOnAccountDelete     bool `yaml:"clear_site_data_on_account_delete" json:"clear_site_data_on_account_delete"`
	ClearSiteDataOnConsentWithdrawal bool `yaml:"clear_site_data_on_consent_withdrawal" json:"clear_site_data_on_consent_withdrawal"`
	ClearSiteDataExecutionContexts   bool `yaml:"clear_site_data_execution_contexts" json:"clear_site_data_execution_contexts"`
}

// LLMSConfig controls optional detail in the generated llms.txt document.
type LLMSConfig struct {
	IncludeEndpoints bool                `yaml:"include_endpoints"`
	IncludeSchemas   bool                `yaml:"include_schemas"`
	CustomSections   []LLMSCustomSection `yaml:"custom_sections"`
}

// LLMSCustomSection is an operator-authored Markdown section in llms.txt.
type LLMSCustomSection struct {
	Title   string `yaml:"title"`
	Content string `yaml:"content"`
}

// WebSecurityConfig controls public security-report publication settings.
type WebSecurityConfig struct {
	Keyservers []string `yaml:"keyservers"`
	Policy     string   `yaml:"policy"`
}

// UIConfig holds UI settings
type UIConfig struct {
	Theme  string `yaml:"theme"`
	Accent string `yaml:"accent"`
}

// FeaturesConfig holds feature flags and settings
type FeaturesConfig struct {
	CustomDomains   CustomDomainsConfig `yaml:"custom_domains"`
	Billing         BillingConfig       `yaml:"billing"`
	Federation      FederationConfig    `yaml:"federation"`
	TOTPIssuer      string              `yaml:"totp_issuer"`      // issuer name shown in authenticator apps
	WebAuthnDisplay string              `yaml:"webauthn_display"` // display name for WebAuthn/FIDO2
}

// UsersConfig holds user management settings
type UsersConfig struct {
	Enabled      bool               `yaml:"enabled"`
	Registration RegistrationConfig `yaml:"registration"`
	Roles        UserRolesConfig    `yaml:"roles"`
	Profile      ProfileConfig      `yaml:"profile"`
}

// UserRolesConfig describes YAML-seeded roles for regular-user accounts.
type UserRolesConfig struct {
	Available   []string            `yaml:"available"`
	Default     string              `yaml:"default"`
	Permissions map[string][]string `yaml:"permissions"`
}

// RegistrationConfig holds registration settings
type RegistrationConfig struct {
	Enabled                  bool   `yaml:"enabled"`
	Mode                     string `yaml:"mode"`
	RequireEmailVerification bool   `yaml:"require_email_verification"`
	RequireApproval          bool   `yaml:"require_approval"`
	AllowDisposableEmails    bool   `yaml:"allow_disposable_emails"`
	InviteExpiration         string `yaml:"invite_expiration"`
}

const DefaultInviteExpiration = "7d"

// NormalizedInviteExpiration returns a configured invite lifetime or the
// documented 7-day default when the value is absent or unsupported.
func (r RegistrationConfig) NormalizedInviteExpiration() string {
	switch strings.TrimSpace(r.InviteExpiration) {
	case "1h", "6h", "24h", "48h", "7d":
		return strings.TrimSpace(r.InviteExpiration)
	default:
		return DefaultInviteExpiration
	}
}

// InviteExpirationDuration converts a normalized invite lifetime to a Go duration.
func (r RegistrationConfig) InviteExpirationDuration() time.Duration {
	switch r.NormalizedInviteExpiration() {
	case "1h":
		return time.Hour
	case "6h":
		return 6 * time.Hour
	case "24h":
		return 24 * time.Hour
	case "48h":
		return 48 * time.Hour
	default:
		return 7 * 24 * time.Hour
	}
}

// NormalizedMode returns the registration mode lowercased and trimmed,
// substituting the "open" default for an empty or unrecognized value (PART 34).
func (r RegistrationConfig) NormalizedMode() string {
	switch m := strings.ToLower(strings.TrimSpace(r.Mode)); m {
	case "open", "invite", "admin_only", "disabled":
		return m
	default:
		return "open"
	}
}

// PublicSelfRegistrationAllowed reports whether an unauthenticated visitor may
// create their own account. Only the "open" mode permits public self-service
// registration (PART 34); invite, admin_only, and disabled all forbid it, as
// does disabling registration entirely.
func (r RegistrationConfig) PublicSelfRegistrationAllowed() bool {
	return r.Enabled && r.NormalizedMode() == "open"
}

// InviteAcceptanceAllowed reports whether a valid user-registration invite or
// activation link may still be consumed under the current mode. Invites are
// honored in open, invite, and admin_only modes, but the disabled mode rejects
// every existing unused link (PART 34); disabling the feature honors none.
func (r RegistrationConfig) InviteAcceptanceAllowed() bool {
	if !r.Enabled {
		return false
	}
	switch r.NormalizedMode() {
	case "open", "invite", "admin_only":
		return true
	default:
		return false
	}
}

// ProfileConfig holds user profile settings
type ProfileConfig struct {
	AllowDisplayName bool `yaml:"allow_display_name"`
	AllowAvatar      bool `yaml:"allow_avatar"`
	AllowBio         bool `yaml:"allow_bio"`
}

// OrganizationsConfig holds organization settings
type OrganizationsConfig struct {
	Enabled    bool              `yaml:"enabled"`
	Creation   OrgCreationConfig `yaml:"creation"`
	MaxPerUser int               `yaml:"max_per_user"`
	Roles      []string          `yaml:"roles"`
	Invites    OrgInvitesConfig  `yaml:"invites"`
	Tokens     OrgTokensConfig   `yaml:"tokens"`
	Profile    OrgProfileConfig  `yaml:"profile"`
	Members    OrgMembersConfig  `yaml:"members"`
}

// OrgInvitesConfig controls organization invitation lifetimes.
type OrgInvitesConfig struct {
	ExpirationDays int `yaml:"expiration_days"`
}

// Duration returns the configured organization invite lifetime.
func (c OrgInvitesConfig) Duration() time.Duration {
	switch c.ExpirationDays {
	case 1, 7, 14, 30:
		return time.Duration(c.ExpirationDays) * 24 * time.Hour
	default:
		return 7 * 24 * time.Hour
	}
}

// OrgTokensConfig controls organization token lifetimes.
type OrgTokensConfig struct {
	ExpirationDays int `yaml:"expiration_days"`
	MaxExpiryDays  int `yaml:"max_expiry_days"`
}

// OrgProfileConfig controls default organization profile behavior.
type OrgProfileConfig struct {
	DefaultVisibility string `yaml:"default_visibility"`
}

// OrgMembersConfig controls organization membership defaults.
type OrgMembersConfig struct {
	DefaultRole  string `yaml:"default_role"`
	Require2FA   bool   `yaml:"require_2fa"`
	AllowInvites bool   `yaml:"allow_invites"`
}

// OrgCreationConfig holds the server-level organization creation policy.
type OrgCreationConfig struct {
	Mode string `yaml:"mode"`
}

// NormalizedCreationMode returns the org creation mode lowercased and trimmed,
// substituting the "open" default for an empty or unrecognized value (PART 35).
func (o OrganizationsConfig) NormalizedCreationMode() string {
	switch m := strings.ToLower(strings.TrimSpace(o.Creation.Mode)); m {
	case "open", "invite", "admin_only", "disabled":
		return m
	default:
		return "open"
	}
}

// AuthenticatedCreationAllowed reports whether an ordinary authenticated user
// may create a new organization through the self-service routes. Only the
// "open" mode permits it (PART 35); invite, admin_only, and disabled route
// creation elsewhere or forbid it.
func (o OrganizationsConfig) AuthenticatedCreationAllowed() bool {
	return o.Enabled && o.NormalizedCreationMode() == "open"
}

// OrgCreationInviteAllowed reports whether a valid organization-creation invite
// may be consumed to create an organization under the current mode. Creation
// invites apply to the invite mode (the open mode already allows unconditional
// creation); admin_only routes creation through an administrator and disabled
// forbids it entirely (PART 35).
func (o OrganizationsConfig) OrgCreationInviteAllowed() bool {
	if !o.Enabled {
		return false
	}
	switch o.NormalizedCreationMode() {
	case "open", "invite":
		return true
	default:
		return false
	}
}

// CustomDomainsConfig holds custom domain settings
type CustomDomainsConfig struct {
	Enabled           bool          `yaml:"-"`
	MaxDomainsPerUser int           `yaml:"max_domains_per_user"`
	MaxDomainsPerOrg  int           `yaml:"max_domains_per_org"`
	RequireSSL        bool          `yaml:"require_ssl"`
	AllowApex         bool          `yaml:"allow_apex"`
	AllowSubdomain    bool          `yaml:"allow_subdomain"`
	AllowWildcard     bool          `yaml:"allow_wildcard"`
	VerificationTTL   time.Duration `yaml:"verification_ttl"`
	Reserved          []string      `yaml:"reserved"`
	BlockedPatterns   []string      `yaml:"blocked_patterns"`
}

func (cfg *CustomDomainsConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain CustomDomainsConfig
	decoded := plain(*cfg)
	copyNode := *node
	copyNode.Content = make([]*yaml.Node, 0, len(node.Content))
	var verificationTTL *yaml.Node
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		if key.Value == "verification_ttl" {
			verificationTTL = value
			continue
		}
		copyNode.Content = append(copyNode.Content, key, value)
	}
	if err := copyNode.Decode(&decoded); err != nil {
		return err
	}
	if verificationTTL != nil {
		if verificationTTL.Kind != yaml.ScalarNode {
			return errors.New("verification_ttl must be a duration string")
		}
		duration, err := time.ParseDuration(strings.TrimSpace(verificationTTL.Value))
		if err != nil || duration <= 0 {
			return errors.New("verification_ttl must be a positive duration")
		}
		decoded.VerificationTTL = duration
	}
	*cfg = CustomDomainsConfig(decoded)
	return nil
}

// BillingConfig holds billing settings
type BillingConfig struct {
	Enabled   bool     `yaml:"enabled"`
	StripeKey string   `yaml:"stripe_key"`
	Plans     []string `yaml:"plans"`
}

// FederationConfig holds federation settings
type FederationConfig struct {
	Enabled bool `yaml:"enabled"`
}

// CaslinkConfig holds caslink-specific settings
type CaslinkConfig struct {
	URL       URLConfig       `yaml:"url"`
	Analytics AnalyticsConfig `yaml:"analytics"`
	QR        QRConfig        `yaml:"qr"`
}

// URLConfig holds URL shortening settings
type URLConfig struct {
	MinRandomLength        int      `yaml:"min_random_length"`
	MaxCustomLength        int      `yaml:"max_custom_length"`
	DefaultExpiration      string   `yaml:"default_expiration"`
	AllowAnonymousCreation bool     `yaml:"allow_anonymous_creation"`
	AllowCustomCodes       bool     `yaml:"allow_custom_codes"`
	PerUserLimit           int      `yaml:"per_user_limit"`
	PerOrgLimit            int      `yaml:"per_org_limit"`
	ReservedWords          []string `yaml:"reserved_words"`
}

// AnalyticsConfig holds analytics settings
type AnalyticsConfig struct {
	Enabled           bool `yaml:"enabled"`
	EnableGeolocation bool `yaml:"enable_geolocation"`
	AnonymizeIPs      bool `yaml:"anonymize_ips"`
	RetentionDays     int  `yaml:"retention_days"`
}

// QRConfig holds QR code settings
type QRConfig struct {
	DefaultSize     int    `yaml:"default_size"`
	MaxSize         int    `yaml:"max_size"`
	DefaultFormat   string `yaml:"default_format"`
	ErrorCorrection string `yaml:"error_correction"`
}

func defaultConfigMap() (map[string]any, error) {
	defaults := *DefaultConfig()
	defaults.Scheduler = defaults.Server.Scheduler
	data, err := yaml.Marshal(&defaults)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := yaml.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

func configPathValue(root map[string]any, path string) (any, bool) {
	var current any = root
	for _, key := range strings.Split(path, ".") {
		mapping, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = mapping[key]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func setConfigPath(root map[string]any, path string, value any, exists bool) {
	parts := strings.Split(path, ".")
	current := root
	for _, key := range parts[:len(parts)-1] {
		next, ok := current[key].(map[string]any)
		if !ok {
			next = map[string]any{}
			current[key] = next
		}
		current = next
	}
	if exists {
		current[parts[len(parts)-1]] = value
	} else {
		delete(current, parts[len(parts)-1])
	}
}

func mergeConfigValue(dst, src any, path string) any {
	if path == "server.auth.ldap.providers" || path == "server.auth.oidc.providers" || path == "server.auth.saml.providers" {
		return mergeNamedProviders(dst, src, path)
	}
	dm, dok := dst.(map[string]any)
	sm, sok := src.(map[string]any)
	if !dok || !sok {
		return src
	}
	out := make(map[string]any, len(dm)+len(sm))
	for key, value := range dm {
		out[key] = value
	}
	for key, value := range sm {
		child := key
		if path != "" {
			child = path + "." + key
		}
		if previous, ok := out[key]; ok {
			out[key] = mergeConfigValue(previous, value, child)
		} else {
			out[key] = value
		}
	}
	return out
}

func mergeNamedProviders(dst, src any, path string) any {
	base, okBase := dst.([]any)
	updates, okUpdates := src.([]any)
	if !okBase || !okUpdates {
		return src
	}
	out := append([]any(nil), base...)
	indices := make(map[string]int, len(out))
	for i, item := range out {
		if entry, ok := item.(map[string]any); ok {
			if name, ok := entry["name"].(string); ok {
				indices[name] = i
			}
		}
	}
	for _, item := range updates {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		entry = normalizeNamedProviderEntry(entry, path)
		name, ok := entry["name"].(string)
		if !ok || name == "" {
			continue
		}
		if index, exists := indices[name]; exists {
			out[index] = mergeConfigValue(out[index], entry, "")
		} else {
			indices[name] = len(out)
			out = append(out, entry)
		}
	}
	return out
}

func normalizeNamedProviderEntry(entry map[string]any, path string) map[string]any {
	if path != "server.auth.saml.providers" {
		return entry
	}
	privateKey, ok := entry["sp_private_key"]
	if !ok {
		return entry
	}
	copy := make(map[string]any, len(entry))
	for key, value := range entry {
		copy[key] = value
	}
	if _, exists := copy["sp_private_key_pem"]; !exists {
		copy["sp_private_key_pem"] = privateKey
	}
	delete(copy, "sp_private_key")
	return copy
}

type configInvalidKey struct {
	path string
	line int
	why  string
}

func collectInvalidConfigKeys(node *yaml.Node, path string, invalid *[]configInvalidKey) {
	if node.Kind == yaml.DocumentNode {
		for _, child := range node.Content {
			collectInvalidConfigKeys(child, path, invalid)
		}
		return
	}
	if node.Tag == "!!null" {
		if path != "" {
			*invalid = append(*invalid, configInvalidKey{path: path, line: node.Line, why: "null is not a valid reset"})
		}
		return
	}
	if node.Kind != yaml.MappingNode {
		for _, child := range node.Content {
			collectInvalidConfigKeys(child, path, invalid)
		}
		return
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		keyNode, valueNode := node.Content[i], node.Content[i+1]
		key := keyNode.Value
		child := key
		if path != "" {
			child = path + "." + key
		}
		if seen[key] {
			*invalid = append(*invalid, configInvalidKey{path: child, line: keyNode.Line, why: "duplicate key"})
		} else {
			seen[key] = true
		}
		collectInvalidConfigKeys(valueNode, child, invalid)
	}
}

func decodeConfigNode(node *yaml.Node) (any, error) {
	return decodeConfigNodeWithAncestors(node, make(map[*yaml.Node]bool))
}

func decodeConfigNodeWithAncestors(node *yaml.Node, ancestors map[*yaml.Node]bool) (any, error) {
	if node == nil {
		return nil, errors.New("empty YAML configuration node")
	}
	if node.Kind == yaml.DocumentNode || node.Kind == yaml.MappingNode || node.Kind == yaml.SequenceNode {
		if ancestors[node] {
			return nil, errors.New("recursive YAML aliases are not supported")
		}
		ancestors[node] = true
		defer delete(ancestors, node)
	}
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) == 0 {
			return map[string]any{}, nil
		}
		return decodeConfigNodeWithAncestors(node.Content[0], ancestors)
	case yaml.MappingNode:
		out := make(map[string]any, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			var key string
			if err := node.Content[i].Decode(&key); err != nil {
				return nil, err
			}
			value, err := decodeConfigNodeWithAncestors(node.Content[i+1], ancestors)
			if err != nil {
				return nil, err
			}
			out[key] = value
		}
		return out, nil
	case yaml.SequenceNode:
		out := make([]any, 0, len(node.Content))
		for _, child := range node.Content {
			value, err := decodeConfigNodeWithAncestors(child, ancestors)
			if err != nil {
				return nil, err
			}
			out = append(out, value)
		}
		return out, nil
	case yaml.AliasNode:
		if node.Alias == nil {
			return nil, errors.New("empty yaml alias")
		}
		if ancestors[node.Alias] {
			return nil, errors.New("recursive YAML aliases are not supported")
		}
		return decodeConfigNodeWithAncestors(node.Alias, ancestors)
	default:
		var value any
		if err := node.Decode(&value); err != nil {
			return nil, err
		}
		return value, nil
	}
}

func parseConfigFile(data []byte) (map[string]any, []configInvalidKey, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, nil, err
	}
	decoded, err := decodeConfigNode(&document)
	if err != nil {
		return nil, nil, err
	}
	value, ok := decoded.(map[string]any)
	if !ok {
		return nil, nil, errors.New("configuration root must be a mapping")
	}
	if value == nil {
		value = map[string]any{}
	}
	var invalid []configInvalidKey
	collectInvalidConfigKeys(&document, "", &invalid)
	return value, invalid, nil
}

func configLeafPaths(value any, path string, paths *[]string) {
	if mapping, ok := value.(map[string]any); ok {
		for key, child := range mapping {
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			configLeafPaths(child, childPath, paths)
		}
		return
	}
	if path != "" {
		*paths = append(*paths, path)
	}
}

func cloneConfigValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		copy := make(map[string]any, len(typed))
		for key, child := range typed {
			copy[key] = cloneConfigValue(child)
		}
		return copy
	case []any:
		copy := make([]any, len(typed))
		for i, child := range typed {
			copy[i] = cloneConfigValue(child)
		}
		return copy
	default:
		return value
	}
}

func configValueDecodes(defaults, layer map[string]any, path string) bool {
	value, exists := configPathValue(layer, path)
	if !exists {
		return true
	}
	probe := cloneConfigValue(defaults).(map[string]any)
	setConfigPath(probe, path, value, true)
	data, err := yaml.Marshal(probe)
	if err != nil {
		return false
	}
	var cfg ServerConfig
	return yaml.Unmarshal(data, &cfg) == nil
}

func configLineForPath(data []byte, path string) int {
	var document yaml.Node
	if yaml.Unmarshal(data, &document) != nil {
		return 1
	}
	parts := strings.Split(path, ".")
	var find func(*yaml.Node, int) int
	find = func(node *yaml.Node, index int) int {
		if node.Kind == yaml.DocumentNode {
			for _, child := range node.Content {
				if line := find(child, index); line > 0 {
					return line
				}
			}
		}
		if node.Kind != yaml.MappingNode || index >= len(parts) {
			return 0
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value != parts[index] {
				continue
			}
			if index+1 == len(parts) {
				return node.Content[i+1].Line
			}
			return find(node.Content[i+1], index+1)
		}
		return 0
	}
	if line := find(&document, 0); line > 0 {
		return line
	}
	return 1
}

func readRememberedConfig(name string) ([]byte, error) {
	if value, ok := loadedConfigFiles.Load(name); ok {
		return append([]byte(nil), value.([]byte)...), nil
	}
	return nil, fs.ErrNotExist
}

func loadConfigLayer(name string, allowRemembered bool) (map[string]any, []configInvalidKey, []byte, bool) {
	data, err := os.ReadFile(name)
	if err != nil {
		if allowRemembered {
			if previous, prevErr := readRememberedConfig(name); prevErr == nil {
				data = previous
			} else {
				return nil, nil, nil, false
			}
		} else if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil, false
		} else {
			fmt.Fprintf(os.Stderr, "config: warning: ignoring %s: %v\n", name, err)
			return nil, nil, nil, false
		}
	}
	value, invalid, parseErr := parseConfigFile(data)
	if parseErr != nil {
		if previous, prevErr := readRememberedConfig(name); prevErr == nil {
			data = previous
			value, invalid, parseErr = parseConfigFile(data)
		}
		if parseErr != nil {
			fmt.Fprintf(os.Stderr, "config: warning: ignoring unparseable config file %s: %v\n", name, parseErr)
			return nil, nil, nil, false
		}
	}
	return value, invalid, data, true
}

func mergeInvalidDefaults(merged, defaults map[string]any, invalid []configInvalidKey, name string) {
	for _, item := range invalid {
		defaultValue, exists := configPathValue(defaults, item.path)
		setConfigPath(merged, item.path, defaultValue, exists)
		fmt.Fprintf(os.Stderr, "config: warning: invalid %s line %d key %s: %s; using default\n", name, item.line, item.path, item.why)
	}
}

func loadDropInFiles(configDir string) []string {
	dir := resolveDropInDirectory(configDir)
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || (!info.IsDir() && info.Mode()&os.ModeSymlink == 0) {
		fmt.Fprintf(os.Stderr, "config: warning: ignoring invalid drop-in directory %s\n", dir)
		return nil
	}
	if err := os.Chmod(dir, 0700); err != nil {
		fmt.Fprintf(os.Stderr, "config: warning: cannot set drop-in directory %s mode 0700: %v; reading existing files\n", dir, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: warning: cannot read drop-in directory %s: %v\n", dir, err)
		return nil
	}
	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		path := filepath.Join(dir, name)
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(os.Stderr, "config: warning: ignoring drop-in %s: %v\n", path, err)
			}
			continue
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 {
			if info.Mode().Perm()&0022 != 0 {
				warnSymlinkDropIn(path, "group- or world-writable target is ignored")
				continue
			}
			if info.Mode().Perm() != 0600 {
				warnSymlinkDropIn(path, "read-only target is used without changing its permissions")
			}
		} else {
			if err := os.Chmod(resolved, 0600); err != nil {
				fmt.Fprintf(os.Stderr, "config: warning: cannot set drop-in %s mode 0600: %v\n", path, err)
				if info.Mode().Perm()&0022 != 0 {
					continue
				}
			}
		}
		paths = append(paths, path)
	}
	sort.Strings(paths)
	clusterFile := filepath.Join(dir, "cluster.yml")
	for index, path := range paths {
		if path == clusterFile && index != len(paths)-1 {
			paths = append(append(paths[:index], paths[index+1:]...), clusterFile)
			break
		}
	}
	return paths
}

func resolveDropInDirectory(configDir string) string {
	current := filepath.Join(configDir, "server.d")
	legacy := filepath.Join(configDir, "yaml.d")
	currentInfo, currentErr := os.Lstat(current)
	_, legacyErr := os.Lstat(legacy)
	currentExists := currentErr == nil
	legacyExists := legacyErr == nil
	if legacyExists && !currentExists {
		if err := os.Rename(legacy, current); err == nil {
			return current
		}
		warnLegacyDropIn(configDir, "cannot rename yaml.d to server.d; reading the legacy directory")
		return legacy
	}
	if currentExists && legacyExists {
		warnLegacyDropIn(configDir, "server.d exists; ignoring legacy yaml.d")
	}
	if currentExists && currentInfo.Mode()&os.ModeSymlink != 0 {
		return current
	}
	return current
}

func warnLegacyDropIn(configDir, message string) {
	if _, loaded := legacyDropInWarnings.LoadOrStore(configDir, struct{}{}); !loaded {
		fmt.Fprintf(os.Stderr, "config: warning: %s\n", message)
	}
}

func warnSymlinkDropIn(path, message string) {
	if _, warned := symlinkDropInWarnings.LoadOrStore(path, struct{}{}); !warned {
		fmt.Fprintf(os.Stderr, "config: warning: symlinked drop-in %s: %s\n", path, message)
	}
}

func normalizeLegacySchedulerLayer(layer map[string]any, name string, data []byte, canonicalIDs map[string]bool) {
	server, ok := layer["server"].(map[string]any)
	if !ok {
		return
	}
	legacyValue, exists := server["schedule"]
	if !exists {
		return
	}
	delete(server, "schedule")
	legacyTasks, ok := legacyValue.(map[string]any)
	if !ok {
		return
	}
	knownTasks := defaultSchedulerTasks(SchedulerConfig{})
	scheduler, _ := layer["scheduler"].(map[string]any)
	if scheduler == nil {
		scheduler = make(map[string]any)
		layer["scheduler"] = scheduler
	}
	for id, rawSchedule := range legacyTasks {
		if _, known := knownTasks[id]; !known {
			path := "server.schedule." + id
			fmt.Fprintf(os.Stderr, "config: warning: %s line %d key %s is unknown; ignoring\n", name, configLineForPath(data, path), path)
			continue
		}
		schedule, valid := rawSchedule.(string)
		if !valid || strings.TrimSpace(schedule) == "" {
			path := "server.schedule." + id
			fmt.Fprintf(os.Stderr, "config: warning: %s line %d key %s is malformed; ignoring\n", name, configLineForPath(data, path), path)
			continue
		}
		if canonicalIDs[id] {
			continue
		}
		task, _ := scheduler[id].(map[string]any)
		if task == nil {
			task = make(map[string]any)
			scheduler[id] = task
		}
		if _, canonicalExists := task["schedule"]; !canonicalExists {
			task["schedule"] = schedule
		}
	}
}

func ignoreUnknownSchedulerTaskKeys(layer map[string]any, name string, data []byte) {
	rawTasks, exists := configPathValue(layer, "scheduler")
	if !exists {
		return
	}
	tasks, ok := rawTasks.(map[string]any)
	if !ok {
		return
	}
	allowed := map[string]bool{
		"enabled": true, "schedule": true, "retry_on_fail": true,
		"retry_delay": true, "timeout": true,
	}
	knownTasks := defaultSchedulerTasks(SchedulerConfig{})
	for id, rawTask := range tasks {
		if id == "timezone" || id == "catch_up_window" {
			continue
		}
		if _, known := knownTasks[id]; !known {
			delete(tasks, id)
			path := "scheduler." + id
			fmt.Fprintf(os.Stderr, "config: warning: %s line %d key %s is unknown; ignoring\n", name, configLineForPath(data, path), path)
			continue
		}
		settings, ok := rawTask.(map[string]any)
		if !ok {
			continue
		}
		for key := range settings {
			if allowed[key] {
				continue
			}
			delete(settings, key)
			path := "scheduler." + id + "." + key
			fmt.Fprintf(os.Stderr, "config: warning: %s line %d key %s is unknown; ignoring\n", name, configLineForPath(data, path), path)
		}
	}
}

func schedulerCanonicalDestinations(files []string) map[string]bool {
	canonical := make(map[string]bool)
	for _, path := range files {
		layer, _, _, ok := loadConfigLayer(path, true)
		if !ok {
			continue
		}
		tasks, ok := layer["scheduler"].(map[string]any)
		if !ok {
			continue
		}
		for id, rawTask := range tasks {
			if task, ok := rawTask.(map[string]any); ok {
				if _, exists := task["schedule"]; exists {
					canonical[id] = true
				}
			}
		}
	}
	return canonical
}

func mergeConfigFile(merged, defaults map[string]any, name string, allowRemembered bool) map[string]any {
	return mergeConfigFileWithSchedulerDestinations(merged, defaults, name, allowRemembered, nil, nil)
}

func mergeConfigFileWithSchedulerDestinations(merged, defaults map[string]any, name string, allowRemembered bool, canonicalIDs, canonicalDatabasePaths map[string]bool) map[string]any {
	layer, invalid, data, ok := loadConfigLayer(name, allowRemembered)
	if !ok {
		return merged
	}
	normalizeMetricsLayer(layer)
	normalizeLegacyRateLimitLayer(layer)
	normalizeLegacyWebCSRFLayer(layer)
	normalizeLegacySecurityLayer(layer)
	normalizeLegacySSLLayer(layer)
	normalizeLegacyDatabaseLayer(layer, canonicalDatabasePaths)
	normalizeLegacyProxyLayer(layer)
	invalidProxyTrusted := false
	if raw, exists := configPathValue(layer, "proxy.trusted"); exists {
		var entries []string
		encoded, encodeErr := yaml.Marshal(raw)
		if encodeErr != nil || yaml.Unmarshal(encoded, &entries) != nil {
			invalidProxyTrusted = true
		} else if _, valid := NormalizeTrustedProxyEntries(entries); !valid {
			invalidProxyTrusted = true
		}
		if invalidProxyTrusted {
			removeConfigMapPath(layer, []string{"proxy", "trusted"})
		}
	}
	normalizeLegacySchedulerLayer(layer, name, data, canonicalIDs)
	ignoreUnknownSchedulerTaskKeys(layer, name, data)
	candidate, ok := mergeConfigValue(merged, layer, "").(map[string]any)
	if !ok {
		fmt.Fprintf(os.Stderr, "config: warning: ignoring invalid config file %s\n", name)
		return merged
	}
	mergeInvalidDefaults(candidate, defaults, invalid, name)
	if invalidProxyTrusted {
		value, exists := configPathValue(merged, "proxy.trusted")
		setConfigPath(candidate, "proxy.trusted", value, exists)
		fmt.Fprintf(os.Stderr, "config: invalid %s line %d key proxy.trusted: expected IP addresses or CIDRs; using lower-layer value\n", name, configLineForPath(data, "proxy.trusted"))
	}
	if raw, exists := configPathValue(layer, "server.privacy"); exists {
		encodedPrivacy, encodeErr := yaml.Marshal(raw)
		var privacy PrivacyConfig
		if encodeErr == nil {
			encodeErr = yaml.Unmarshal(encodedPrivacy, &privacy)
		}
		if encodeErr == nil {
			if invalidPrivacy := ValidatePrivacy(privacy); len(invalidPrivacy) > 0 {
				for _, path := range invalidPrivacy {
					layerPath := path
					if bracket := strings.IndexByte(layerPath, '['); bracket >= 0 {
						layerPath = layerPath[:bracket]
					}
					if _, explicitlySet := configPathValue(layer, "server.privacy."+layerPath); !explicitlySet {
						continue
					}
					fullPath := "server.privacy." + path
					value, found := configPathValue(merged, fullPath)
					setConfigPath(candidate, fullPath, value, found)
					fmt.Fprintf(os.Stderr, "config: invalid %s key %s; using lower-layer value\n", name, fullPath)
				}
			}
		}
	}
	invalidPaths := make(map[string]bool, len(invalid))
	for _, item := range invalid {
		invalidPaths[item.path] = true
	}
	encoded, err := yaml.Marshal(candidate)
	if err == nil {
		var check ServerConfig
		err = yaml.Unmarshal(encoded, &check)
	}
	if err != nil {
		var leafPaths []string
		configLeafPaths(layer, "", &leafPaths)
		for _, path := range leafPaths {
			if invalidPaths[path] || configValueDecodes(defaults, layer, path) {
				continue
			}
			defaultValue, exists := configPathValue(defaults, path)
			setConfigPath(candidate, path, defaultValue, exists)
			fmt.Fprintf(os.Stderr, "config: invalid %s line %d key %s: value has the wrong type; using default\n", name, configLineForPath(data, path), path)
		}
		encoded, err = yaml.Marshal(candidate)
		if err == nil {
			var check ServerConfig
			err = yaml.Unmarshal(encoded, &check)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: warning: ignoring invalid config values in %s: %v\n", name, err)
		return merged
	}
	loadedConfigFiles.Store(name, append([]byte(nil), data...))
	fmt.Fprintf(os.Stderr, "config: loaded %s\n", name)
	return candidate
}

func normalizeLegacyProxyLayer(layer map[string]any) {
	server, ok := layer["server"].(map[string]any)
	if !ok {
		return
	}
	legacy, ok := server["trusted_proxies"].(map[string]any)
	if !ok {
		return
	}
	canonical, ok := layer["proxy"].(map[string]any)
	if _, exists := layer["proxy"]; exists && !ok {
		delete(server, "trusted_proxies")
		return
	}
	if !ok {
		canonical = make(map[string]any)
		layer["proxy"] = canonical
	}
	for oldKey, newKey := range map[string]string{"additional": "trusted", "client_ip_header": "ip_header"} {
		if value, exists := legacy[oldKey]; exists {
			if _, alreadySet := canonical[newKey]; !alreadySet {
				canonical[newKey] = value
			}
		}
	}
	delete(server, "trusted_proxies")
}

// ValidatePrivacy returns invalid server.privacy paths defined by AI.md PART 12.
func ValidatePrivacy(p PrivacyConfig) []string {
	var invalid []string
	add := func(path string, bad bool) {
		if bad {
			invalid = append(invalid, path)
		}
	}
	length := func(value string, max int) bool {
		return utf8.ValidString(value) && utf8.RuneCountInString(value) <= max
	}
	add("consent.message", !length(p.Consent.Message, 2000))
	add("consent.message_if_sold", !length(p.Consent.MessageIfSold, 2000))
	add("retention.period", !length(p.Retention.Period, 2000))
	add("consent.buttons.accept", !length(p.Consent.Buttons.Accept, 40))
	add("consent.buttons.decline", !length(p.Consent.Buttons.Decline, 40))
	add("consent.preferences_text", !length(p.Consent.PreferencesText, 40))
	add("consent.policy.text", !length(p.Consent.Policy.Text, 80))
	version := p.Consent.Policy.Version
	validVersion := utf8.ValidString(version) && len(version) >= 1 && len(version) <= 32
	for _, r := range version {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', strings.ContainsRune("._-", r):
		default:
			validVersion = false
		}
	}
	add("consent.policy.version", !validVersion)
	policyURL := p.Consent.Policy.URL
	parsed, err := url.Parse(policyURL)
	validURL := err == nil && ((strings.HasPrefix(policyURL, "/") && !strings.HasPrefix(policyURL, "//") && parsed.Scheme == "" && parsed.Host == "") || (parsed.Scheme == "https" && parsed.Host != ""))
	add("consent.policy.url", !validURL)
	add("cookies.essential.enabled", !p.Cookies.Essential.Enabled)
	for path, value := range map[string]string{
		"cookies.essential.description":                 p.Cookies.Essential.Description,
		"cookies.preferences.description":               p.Cookies.Preferences.Description,
		"cookies.analytics.description":                 p.Cookies.Analytics.Description,
		"cookies.analytics.description_suffix_not_sold": p.Cookies.Analytics.DescriptionSuffixNotSold,
		"cookies.analytics.description_suffix_sold":     p.Cookies.Analytics.DescriptionSuffixSold,
	} {
		add(path, !length(value, 500))
	}
	add("third_party.services", len(p.ThirdParty.Services) > 50)
	for i, service := range p.ThirdParty.Services {
		prefix := fmt.Sprintf("third_party.services[%d]", i)
		add(prefix+".name", !length(service.Name, 200))
		add(prefix+".purpose", !length(service.Purpose, 200))
		add(prefix+".data_sent", !length(service.DataSent, 200))
		u, e := url.Parse(service.PolicyURL)
		add(prefix+".policy_url", e != nil || u.Scheme != "https" || u.Host == "")
	}
	add("data.sharing", len(p.Data.Sharing) > 20)
	for i, item := range p.Data.Sharing {
		prefix := fmt.Sprintf("data.sharing[%d]", i)
		add(prefix+".data", !length(item.Data, 500))
		add(prefix+".when", !length(item.When, 500))
		add(prefix+".condition", !length(item.Condition, 500))
	}
	return invalid
}

func configPathWasSet(files []string, path string) bool {
	canonicalDatabasePaths := databaseCanonicalDestinations(files)
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			if previous, previousErr := readRememberedConfig(name); previousErr == nil {
				data = previous
			} else {
				continue
			}
		}
		values, _, err := parseConfigFile(data)
		if err == nil {
			normalizeMetricsLayer(values)
			normalizeLegacyDatabaseLayer(values, canonicalDatabasePaths)
			if _, exists := configPathValue(values, path); exists {
				return true
			}
		}
	}
	return false
}

// Load loads configuration from server.yml, ordered server.d drop-ins, and secrets.yml.
func LoadServerConfigFromDir(configDir string) (*ServerConfig, error) {
	if info, err := os.Stat(configDir); err == nil {
		if !info.IsDir() {
			return nil, fmt.Errorf("configuration path is not a directory: %s", configDir)
		}
		if _, err := os.ReadDir(configDir); err != nil {
			return nil, fmt.Errorf("cannot read configuration directory %s: %w", configDir, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("cannot inspect configuration directory %s: %w", configDir, err)
	}
	if err := ensurePrivateConfigSources(configDir); err != nil {
		return nil, err
	}
	resolveDropInDirectory(configDir)
	secretsStatusErr := SecretsFileStatus(configDir)
	secretsReadable := secretsStatusErr == nil
	configPath := filepath.Join(configDir, "server.yml")
	secretsPath := filepath.Join(configDir, "secrets.yml")
	_, statErr := os.Stat(configPath)
	firstRun := errors.Is(statErr, os.ErrNotExist)
	if firstRun {
		cfg := DefaultConfig()
		if secretsReadable {
			if err := restoreExistingEncryptionKey(configDir, cfg); err != nil {
				return nil, fmt.Errorf("load existing encryption key: %w", err)
			}
			if err := ensureEncryptionKey(cfg); err != nil {
				return nil, err
			}
			cfg.Security = cfg.Server.Security
		}
		if err := Save(configDir, cfg); err != nil {
			return nil, fmt.Errorf("failed to create default config: %w", err)
		}
		if secretsReadable {
			if err := SetSecretConfigValues(configDir, map[string]any{
				"security.encryption_key":         cfg.Server.Security.EncryptionKey,
				"security.encryption_key_version": cfg.Server.Security.EncryptionKeyVersion,
			}); err != nil {
				return nil, fmt.Errorf("failed to persist generated encryption key: %w", err)
			}
			if err := seedFirstRunEnvironment(configDir, cfg); err != nil {
				return nil, fmt.Errorf("failed to save first-run environment settings: %w", err)
			}
		}
	} else if statErr != nil {
		fmt.Fprintf(os.Stderr, "config: warning: cannot inspect server.yml: %v\n", statErr)
	}
	if err := os.Chmod(configPath, 0600); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "config: warning: cannot set server.yml mode 0600: %v\n", err)
		}
	}
	defaults, err := defaultConfigMap()
	if err != nil {
		return nil, fmt.Errorf("create defaults: %w", err)
	}
	migrationFiles := append([]string{configPath}, loadDropInFiles(configDir)...)
	canonicalSchedulerIDs := schedulerCanonicalDestinations(migrationFiles)
	if err := migrateLegacyDatabaseConfig(migrationFiles); err != nil {
		fmt.Fprintf(os.Stderr, "config: warning: legacy database settings could not be migrated: %v; reading legacy values for this start\n", err)
	}
	legacyConfigMigrationFailed := false
	if err := migrateLegacyRateLimitConfig(migrationFiles); err != nil {
		legacyConfigMigrationFailed = true
		fmt.Fprintf(os.Stderr, "config: warning: legacy rate-limit settings could not be migrated: %v; reading legacy values for this start\n", err)
	}
	if err := migrateLegacyWebSecurityConfig(migrationFiles); err != nil {
		legacyConfigMigrationFailed = true
		fmt.Fprintf(os.Stderr, "config: warning: legacy web security settings could not be migrated: %v; reading legacy values for this start\n", err)
	}
	if err := migrateLegacySecurityConfig(migrationFiles); err != nil {
		legacyConfigMigrationFailed = true
		fmt.Fprintf(os.Stderr, "config: warning: legacy security settings could not be migrated: %v; reading legacy values for this start\n", err)
	}
	if secretsReadable {
		if err := migrateLegacyMetricsConfig(migrationFiles, configDir); err != nil {
			fmt.Fprintf(os.Stderr, "config: warning: legacy metrics settings could not be migrated: %v; reading legacy values for this start\n", err)
		}
	}
	if err := migrateLegacySchedulerConfig(migrationFiles); err != nil {
		fmt.Fprintf(os.Stderr, "config: warning: legacy scheduler settings could not be migrated: %v; reading the legacy values for this start\n", err)
	}
	if err := migrateLegacySSLSection(migrationFiles); err != nil {
		fmt.Fprintf(os.Stderr, "config: warning: legacy SSL settings could not be migrated: %v; reading the legacy values for this start\n", err)
	}
	if err := migrateLegacyProxyConfig(migrationFiles); err != nil {
		legacyConfigMigrationFailed = true
		fmt.Fprintf(os.Stderr, "config: warning: legacy proxy settings could not be migrated: %v; reading legacy values for this start\n", err)
	}
	canonicalDatabasePaths := databaseCanonicalDestinations(migrationFiles)
	merged := mergeConfigFileWithSchedulerDestinations(defaults, defaults, configPath, true, canonicalSchedulerIDs, canonicalDatabasePaths)
	configFiles := []string{configPath}
	dropIns := loadDropInFiles(configDir)
	for _, path := range dropIns {
		configFiles = append(configFiles, path)
		merged = mergeConfigFileWithSchedulerDestinations(merged, defaults, path, true, canonicalSchedulerIDs, canonicalDatabasePaths)
	}
	if secretsReadable {
		if _, err := os.Stat(secretsPath); err == nil {
			if err := os.Chmod(secretsPath, 0600); err != nil {
				fmt.Fprintf(os.Stderr, "config: warning: cannot set secrets.yml mode 0600: %v\n", err)
			}
			configFiles = append(configFiles, secretsPath)
			secretDatabasePaths := databaseCanonicalDestinations([]string{secretsPath})
			merged = mergeConfigFileWithSchedulerDestinations(merged, defaults, secretsPath, true, canonicalSchedulerIDs, secretDatabasePaths)
		}
	}
	data, err := yaml.Marshal(merged)
	if err != nil {
		return nil, fmt.Errorf("failed to encode merged config: %w", err)
	}
	cfg := *DefaultConfig()
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse merged config: %w", err)
	}
	cfg.Server.Scheduler = cfg.Scheduler
	if secretsReadable {
		if err := migrateCVEAPIKey(configDir, configFiles, &cfg); err != nil {
			return nil, fmt.Errorf("migrate NVD API key: %w", err)
		}
		if err := migrateLegacySecuritySecrets(configDir, migrationFiles, cfg.Server.Security.EncryptionKey, cfg.Server.Security.EncryptionKeyVersion); err != nil {
			legacyConfigMigrationFailed = true
			fmt.Fprintf(os.Stderr, "config: warning: legacy encryption-key settings could not be moved to secrets.yml: %v\n", err)
		}
	}
	if cfg.Server.Scheduler.Tasks == nil {
		cfg.Server.Scheduler.Tasks = make(SchedulerTasksConfig)
	}
	geoIPTask := cfg.Server.Scheduler.Tasks["geoip_update"]
	var legacyGeoIPEnabled *bool
	if configPathWasSet(configFiles, "scheduler.geoip_update.schedule") {
		cfg.Server.Scheduler.GeoIPUpdateCron = geoIPTask.Schedule
	} else {
		geoIPTask.Schedule = cfg.Server.Scheduler.GeoIPUpdateCron
	}
	if configPathWasSet(configFiles, "scheduler.geoip_update.enabled") {
		cfg.Server.Scheduler.GeoIPUpdateEnabled = geoIPTask.Enabled
	} else {
		geoIPTask.Enabled = cfg.Server.Scheduler.GeoIPUpdateEnabled
	}
	cfg.Server.Scheduler.Tasks["geoip_update"] = geoIPTask

	var legacy struct {
		Server struct {
			HTTPSPort int `yaml:"https_port"`
			Branding  struct {
				LogoURL      string `yaml:"logo_url"`
				FaviconURL   string `yaml:"favicon_url"`
				DefaultTheme string `yaml:"default_theme"`
				PrimaryColor string `yaml:"primary_color"`
			} `yaml:"branding"`
			Admin struct {
				Email string `yaml:"email"`
				Path  string `yaml:"path"`
			} `yaml:"admin"`
			Scheduler struct {
				GeoIPUpdateCron    string `yaml:"geoip_update_cron"`
				GeoIPUpdateEnabled *bool  `yaml:"geoip_update_enabled"`
			} `yaml:"scheduler"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &legacy); err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}
	if legacy.Server.Branding.LogoURL != "" && !configPathWasSet(configFiles, "server.branding.logo") {
		cfg.Server.Branding.LogoURL = legacy.Server.Branding.LogoURL
	}
	if legacy.Server.Branding.FaviconURL != "" && !configPathWasSet(configFiles, "server.branding.favicon") {
		cfg.Server.Branding.FaviconURL = legacy.Server.Branding.FaviconURL
	}
	if legacy.Server.Branding.DefaultTheme != "" && !configPathWasSet(configFiles, "web.ui.theme") {
		cfg.Web.UI.Theme = legacy.Server.Branding.DefaultTheme
	}
	if legacy.Server.Branding.PrimaryColor != "" && !configPathWasSet(configFiles, "web.ui.accent") {
		cfg.Web.UI.Accent = legacy.Server.Branding.PrimaryColor
	}
	legacyGeoIPEnabled = legacy.Server.Scheduler.GeoIPUpdateEnabled
	if legacy.Server.Scheduler.GeoIPUpdateCron != "" && !configPathWasSet(configFiles, "scheduler.geoip_update.schedule") {
		geoIPTask.Schedule = legacy.Server.Scheduler.GeoIPUpdateCron
		cfg.Server.Scheduler.GeoIPUpdateCron = legacy.Server.Scheduler.GeoIPUpdateCron
	}
	if legacyGeoIPEnabled != nil && !configPathWasSet(configFiles, "scheduler.geoip_update.enabled") {
		geoIPTask.Enabled = *legacyGeoIPEnabled
		cfg.Server.Scheduler.GeoIPUpdateEnabled = *legacyGeoIPEnabled
	}
	cfg.Server.Scheduler.Tasks["geoip_update"] = geoIPTask

	var i2pPresence struct {
		Server struct {
			I2P struct {
				Enabled *bool `yaml:"enabled"`
			} `yaml:"i2p"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &i2pPresence); err != nil {
		return nil, fmt.Errorf("failed to parse I2P config presence: %w", err)
	}
	cfg.Server.I2P.EnabledSet = i2pPresence.Server.I2P.Enabled != nil
	cfg.Server.I2P.PersistEnabled = cfg.Server.I2P.EnabledSet
	if !cfg.Server.I2P.EnabledSet {
		cfg.Server.I2P.Enabled = isContainerDefault()
	}
	if legacy.Server.Admin.Path != "" && !configPathWasSet(configFiles, "server.admin_path") {
		cfg.Server.AdminPath = legacy.Server.Admin.Path
	}
	if legacy.Server.HTTPSPort > 0 {
		if cfg.Server.HTTPSPort == 0 {
			cfg.Server.HTTPSPort = legacy.Server.HTTPSPort
		}
	}
	if legacy.Server.Admin.Email != "" && !configPathWasSet(configFiles, "server.contact.admin.email") {
		cfg.Server.Contact.Admin.Email = legacy.Server.Admin.Email
	}
	cfg.Server.Admin.Email = cfg.Server.Contact.Admin.Email
	cfg.Server.Admin.Path = cfg.Server.AdminPath
	if len(cfg.Server.Security.Blocklist.Sources) > 0 && !configPathWasSet(configFiles, "security.blocklists.extra_sources") {
		cfg.Server.Security.Blocklists.ExtraSources = migrateLegacyBlocklists(cfg.Server.Security.Blocklist)
		values := map[string]any{"security.blocklists.extra_sources": cfg.Server.Security.Blocklists.ExtraSources}
		if err := SetDropInValues(configDir, "security.yml", values); err != nil {
			return nil, fmt.Errorf("failed to migrate legacy blocklist sources: %w", err)
		}
	}

	// First-run / upgrade path: generate security.encryption_key if
	// this config predates it (AI.md PART 11 "Cryptographic Keys"), then
	// persist it so it survives a restart.
	if secretsReadable && cfg.Server.Security.EncryptionKey == "" {
		if err := ensureEncryptionKey(&cfg); err != nil {
			return nil, err
		}
		cfg.Security = cfg.Server.Security
		if err := SetSecretConfigValues(configDir, map[string]any{
			"security.encryption_key":         cfg.Server.Security.EncryptionKey,
			"security.encryption_key_version": cfg.Server.Security.EncryptionKeyVersion,
		}); err != nil {
			return nil, fmt.Errorf("failed to persist generated encryption key: %w", err)
		}
	}
	if secretsReadable {
		if err := migrateDNSCredentialInputs(configDir, configFiles, &cfg); err != nil {
			return nil, err
		}
		smtpPassword, found, err := GetSecretValue(configDir, "notify.email.smtp_password")
		if err != nil {
			return nil, fmt.Errorf("load SMTP password: %w", err)
		}
		if found {
			cfg.Server.Notifications.Email.SMTP.Password = smtpPassword
		}
	}

	if err := decryptConnectionSecrets(&cfg); err != nil {
		return nil, err
	}
	if secretsReadable {
		if err := normalizeLibSQLURL(configDir, &cfg); err != nil {
			return nil, err
		}
	}
	if normalizeDatabaseDriver(cfg.Server.Database.Driver) == "libsql" && cfg.Server.Database.SSLCA != "" {
		libSQLCAWarning.Do(func() {
			fmt.Fprintln(os.Stderr, "config: db.ssl_ca is ignored for libSQL; add the CA to the system trust store")
		})
	}
	if err := Validate(&cfg); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	if legacy.Server.Admin.Path != "" || legacy.Server.Admin.Email != "" {
		if err := migrateLegacyAdminConfig(configFiles); err != nil {
			fmt.Fprintf(os.Stderr, "config: warning: legacy administrator settings remain active for this start: %v\n", err)
		}
	}
	if legacy.Server.HTTPSPort > 0 {
		if err := migrateLegacyHTTPSPort(configFiles); err != nil {
			fmt.Fprintf(os.Stderr, "config: warning: legacy HTTPS port remains active for this start: %v\n", err)
		}
	}
	if !firstRun {
		warnIgnoredInitEnvironment(&cfg)
	}
	// Apply the PART 5 runtime environment variables.
	applyEnvOverrides(&cfg)

	// Re-validate after env overrides so out-of-range env values are caught.
	if err := Validate(&cfg); err != nil {
		return nil, fmt.Errorf("invalid config after env overrides: %w", err)
	}
	cfg.ConfigConflict = hasLegacyRateLimitConflict(migrationFiles)
	cfg.ConfigMigrationFailed = legacyConfigMigrationFailed

	return &cfg, nil
}

// LoadServerConfigForReload loads a candidate from an isolated copy so legacy
// migrations and normalization cannot rewrite an operator's rejected edit.
func LoadServerConfigForReload(configDir string) (candidate *ServerConfig, resultErr error) {
	if err := ValidateReloadSources(configDir); err != nil {
		return nil, err
	}
	tempRoot, err := paths.GetProjectTempRoot()
	if err != nil {
		return nil, fmt.Errorf("resolve project temporary directory: %w", err)
	}
	runsDir := filepath.Join(tempRoot, "runs")
	if err := os.MkdirAll(runsDir, 0700); err != nil {
		return nil, fmt.Errorf("create configuration reload temp root: %w", err)
	}
	if err := os.Chmod(runsDir, 0700); err != nil {
		return nil, fmt.Errorf("secure configuration reload temp root: %w", err)
	}
	workingDir, err := os.MkdirTemp(runsDir, "caslink-")
	if err != nil {
		return nil, fmt.Errorf("create configuration reload workspace: %w", err)
	}
	defer func() {
		if cleanupErr := os.RemoveAll(workingDir); cleanupErr != nil {
			candidate = nil
			resultErr = errors.Join(resultErr, fmt.Errorf("remove configuration reload workspace: %w", cleanupErr))
		}
	}()
	if err := os.Chmod(workingDir, 0700); err != nil {
		return nil, fmt.Errorf("secure configuration reload workspace: %w", err)
	}
	if err := copyReloadSources(configDir, workingDir); err != nil {
		return nil, err
	}
	return LoadServerConfigFromDir(workingDir)
}

func copyReloadSources(sourceDir, destinationDir string) error {
	for _, name := range []string{"server.yml", "secrets.yml"} {
		source := filepath.Join(sourceDir, name)
		data, err := os.ReadFile(source)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read reload source %s: %w", source, err)
		}
		if err := os.WriteFile(filepath.Join(destinationDir, name), data, 0600); err != nil {
			return fmt.Errorf("copy reload source %s: %w", source, err)
		}
	}
	dropInDir := filepath.Join(sourceDir, "server.d")
	if _, err := os.Lstat(dropInDir); errors.Is(err, os.ErrNotExist) {
		dropInDir = filepath.Join(sourceDir, "yaml.d")
	}
	entries, err := os.ReadDir(dropInDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read reload drop-ins %s: %w", dropInDir, err)
	}
	destinationDropIns := filepath.Join(destinationDir, "server.d")
	if err := os.Mkdir(destinationDropIns, 0700); err != nil {
		return fmt.Errorf("create reload drop-in directory: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dropInDir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read reload drop-in %s: %w", name, err)
		}
		if err := os.WriteFile(filepath.Join(destinationDropIns, name), data, 0600); err != nil {
			return fmt.Errorf("copy reload drop-in %s: %w", name, err)
		}
	}
	return nil
}

// ValidateReloadSources checks every current configuration source before the
// reload loader runs migrations or normalizes persisted values.
func ValidateReloadSources(configDir string) error {
	if err := ensurePrivateConfigSources(configDir); err != nil {
		return err
	}
	paths := []string{filepath.Join(configDir, "server.yml"), filepath.Join(configDir, "secrets.yml")}
	dropInDir := filepath.Join(configDir, "server.d")
	if _, err := os.Lstat(dropInDir); errors.Is(err, os.ErrNotExist) {
		dropInDir = filepath.Join(configDir, "yaml.d")
	}
	info, err := os.Stat(dropInDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect configuration drop-in directory %s: %w", dropInDir, err)
	}
	if err == nil && !info.IsDir() {
		return fmt.Errorf("configuration drop-in path %s is not a directory", dropInDir)
	}
	if err == nil {
		entries, readErr := os.ReadDir(dropInDir)
		if readErr != nil {
			return fmt.Errorf("read configuration drop-in directory %s: %w", dropInDir, readErr)
		}
		for _, entry := range entries {
			if !entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") && (strings.HasSuffix(entry.Name(), ".yml") || strings.HasSuffix(entry.Name(), ".yaml")) {
				paths = append(paths, filepath.Join(dropInDir, entry.Name()))
			}
		}
	}
	for _, path := range paths {
		data, readErr := os.ReadFile(path)
		if errors.Is(readErr, os.ErrNotExist) {
			continue
		}
		if readErr != nil {
			return fmt.Errorf("read configuration source %s: %w", path, readErr)
		}
		var candidate ServerConfig
		if parseErr := yaml.Unmarshal(data, &candidate); parseErr != nil {
			return fmt.Errorf("invalid configuration source %s: %w", path, parseErr)
		}
	}
	return nil
}

func migrateCVEAPIKey(configDir string, files []string, cfg *ServerConfig) error {
	stored, found, err := GetSecretValue(configDir, "data.cve.api_key")
	if err != nil {
		return err
	}
	type sourceFile struct {
		path     string
		original []byte
		document yaml.Node
	}
	var sources []sourceFile
	apiKey := ""
	for _, path := range files {
		if path == filepath.Join(configDir, "secrets.yml") {
			continue
		}
		original, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var document yaml.Node
		if yaml.Unmarshal(original, &document) != nil || len(document.Content) == 0 {
			continue
		}
		value := findYAMLConfigPath(document.Content[0], []string{"data", "cve", "api_key"})
		if value == nil {
			continue
		}
		if value.Kind == yaml.ScalarNode && strings.TrimSpace(value.Value) != "" {
			apiKey = value.Value
		}
		sources = append(sources, sourceFile{path: path, original: original, document: document})
	}
	if found && stored != "" {
		cfg.Data.CVE.APIKey = stored
	} else if apiKey != "" {
		if err := SetSecretConfigValues(configDir, map[string]any{"data.cve.api_key": apiKey}); err != nil {
			fmt.Fprintf(os.Stderr, "config: warning: could not move data.cve.api_key to secrets.yml: %v\n", err)
			return nil
		}
		cfg.Data.CVE.APIKey = apiKey
	}
	for _, source := range sources {
		removeYAMLConfigPath(source.document.Content[0], []string{"data", "cve", "api_key"})
		if err := writeLegacyConfigWithBackup(source.path, source.original, &source.document); err != nil {
			fmt.Fprintf(os.Stderr, "config: warning: could not remove data.cve.api_key from %s: %v\n", source.path, err)
		}
	}
	return nil
}

func normalizeLibSQLURL(configDir string, cfg *ServerConfig) error {
	if cfg == nil || normalizeDatabaseDriver(cfg.Server.Database.Driver) != "libsql" || cfg.Server.Database.URL == "" {
		return nil
	}
	parsed, err := url.Parse(cfg.Server.Database.URL)
	if err != nil || parsed.RawQuery == "" {
		return nil
	}
	query := parsed.Query()
	var queryToken string
	for _, key := range []string{"authToken", "auth_token", "jwt"} {
		values := query[key]
		if len(values) == 0 {
			continue
		}
		if queryToken == "" {
			queryToken = values[0]
		}
		query.Del(key)
	}
	if queryToken != "" {
		if cfg.Server.Database.Token == "" {
			if err := setInitialConnectionValue(configDir, cfg, "db", "token", queryToken); err != nil {
				return fmt.Errorf("persist libSQL database token securely: %w", err)
			}
			cfg.Server.Database.Token = queryToken
		} else if cfg.Server.Database.Token != queryToken {
			fmt.Fprintln(os.Stderr, "config: db.token overrides the libSQL URL token; URL token removed")
		}
	}
	for key := range query {
		fmt.Fprintf(os.Stderr, "config: unsupported libSQL URL option %q removed\n", key)
	}
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	cfg.Server.Database.URL = parsed.String()
	if err := RemoveSecretValue(configDir, "db.url"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove normalized libSQL URL from secrets: %w", err)
	}
	if err := SetServerValues(configDir, map[string]any{"db.url": cfg.Server.Database.URL}); err != nil {
		return fmt.Errorf("persist libSQL database URL without query options: %w", err)
	}
	return nil
}

func seedFirstRunEnvironment(configDir string, cfg *ServerConfig) error {
	if value, present := os.LookupEnv("I2P_ENABLED"); present {
		if enabled, err := ParseBool(value, cfg.Server.I2P.Enabled); err == nil {
			if err := SetServerValues(configDir, map[string]any{"server.i2p.enabled": enabled}); err != nil {
				return fmt.Errorf("persist first-run I2P setting: %w", err)
			}
		} else {
			fmt.Fprintln(os.Stderr, "config: invalid I2P_ENABLED value — keeping configured default")
		}
	}
	name := strings.TrimSpace(os.Getenv("APPLICATION_NAME"))
	tagline := strings.TrimSpace(os.Getenv("APPLICATION_TAGLINE"))
	if name != "" || tagline != "" {
		branding := make(map[string]any)
		if name != "" {
			branding["server.branding.title"] = name
		}
		if tagline != "" {
			branding["server.branding.tagline"] = tagline
		}
		if err := SetServerValues(configDir, branding); err != nil {
			return fmt.Errorf("persist first-run branding settings: %w", err)
		}
	}
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	cacheURL := strings.TrimSpace(os.Getenv("CACHE_URL"))
	if dbURL != "" {
		if err := setInitialConnectionValue(configDir, cfg, "db", "url", dbURL); err != nil {
			return err
		}
		driver := databaseDriverFromURL(dbURL)
		if driver != "" {
			if err := SetServerValues(configDir, map[string]any{"db.driver": driver}); err != nil {
				return err
			}
		}
		if ignored := nonEmptyEnvironmentNames("DB_TYPE", "DATABASE_DRIVER", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"); len(ignored) > 0 {
			fmt.Fprintf(os.Stderr, "config: DATABASE_URL takes precedence; ignoring %s\n", strings.Join(ignored, ", "))
		}
	} else if err := seedDatabaseFields(configDir, cfg); err != nil {
		return err
	}
	if cacheURL != "" {
		if err := setInitialConnectionValue(configDir, cfg, "cache", "url", cacheURL); err != nil {
			return err
		}
		if ignored := nonEmptyEnvironmentNames("CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"); len(ignored) > 0 {
			fmt.Fprintf(os.Stderr, "config: CACHE_URL takes precedence; ignoring %s\n", strings.Join(ignored, ", "))
		}
	} else if err := seedCacheFields(configDir, cfg); err != nil {
		return err
	}
	return nil
}

func seedDatabaseFields(configDir string, cfg *ServerConfig) error {
	host := strings.TrimSpace(os.Getenv("DB_HOST"))
	typeValue := strings.TrimSpace(os.Getenv("DB_TYPE"))
	legacyType := strings.TrimSpace(os.Getenv("DATABASE_DRIVER"))
	if typeValue != "" && legacyType != "" && normalizeDatabaseDriver(typeValue) != normalizeDatabaseDriver(legacyType) {
		fmt.Fprintln(os.Stderr, "config: DB_TYPE overrides DATABASE_DRIVER")
	}
	if typeValue == "" {
		typeValue = legacyType
	}
	driver := normalizeDatabaseDriver(typeValue)
	if driver == "" && (strings.HasPrefix(strings.ToLower(host), "file:") || filepath.IsAbs(host)) {
		driver = "sqlite"
	}
	if host != "" && driver == "" {
		fmt.Fprintln(os.Stderr, "config: DB_TYPE is required when DB_HOST is not a SQLite file path")
		return SetServerValues(configDir, map[string]any{"db.url": host})
	}
	values := make(map[string]any)
	if driver != "" {
		values["db.driver"] = driver
	}
	if host != "" {
		if driver == "sqlite" {
			values["db.url"] = host
		} else {
			values["db.host"] = host
		}
	}
	if value := strings.TrimSpace(os.Getenv("DB_NAME")); value != "" {
		values["db.name"] = value
	}
	if value := strings.TrimSpace(os.Getenv("DB_USER")); value != "" {
		values["db.username"] = value
	}
	if raw := strings.TrimSpace(os.Getenv("DB_PORT")); raw != "" {
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			port = databaseDefaultPort(driver)
			fmt.Fprintln(os.Stderr, "config: invalid DB_PORT; using the driver's default")
		}
		if port > 0 {
			values["db.port"] = port
		}
	} else if port := databaseDefaultPort(driver); port > 0 {
		values["db.port"] = port
	}
	if len(values) > 0 {
		if err := SetServerValues(configDir, values); err != nil {
			return err
		}
	}
	if password := os.Getenv("DB_PASSWORD"); password != "" && driver != "libsql" {
		if err := setInitialConnectionValue(configDir, cfg, "db", "password", password); err != nil {
			return err
		}
	}
	if token := os.Getenv("DB_TOKEN"); token != "" && driver == "libsql" {
		if err := setInitialConnectionValue(configDir, cfg, "db", "token", token); err != nil {
			return err
		}
	}
	return nil
}

func seedCacheFields(configDir string, cfg *ServerConfig) error {
	host := strings.TrimSpace(os.Getenv("CACHE_HOST"))
	typeValue := strings.ToLower(strings.TrimSpace(os.Getenv("CACHE_TYPE")))
	if typeValue == "" && host != "" {
		typeValue = "valkey"
	}
	values := make(map[string]any)
	if typeValue != "" {
		values["cache.type"] = typeValue
	}
	if host != "" {
		values["cache.host"] = host
	}
	if raw := strings.TrimSpace(os.Getenv("CACHE_PORT")); raw != "" && !strings.HasPrefix(strings.ToLower(host), "unix://") {
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			port = 6379
			fmt.Fprintln(os.Stderr, "config: invalid CACHE_PORT; using 6379")
		}
		values["cache.port"] = port
	}
	if raw := strings.TrimSpace(os.Getenv("CACHE_DB")); raw != "" {
		database, err := strconv.Atoi(raw)
		if err != nil || database < 0 {
			database = 0
			fmt.Fprintln(os.Stderr, "config: invalid CACHE_DB; using 0")
		}
		values["cache.db"] = database
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_USER")); value != "" {
		values["cache.username"] = value
	}
	if len(values) > 0 {
		if err := SetServerValues(configDir, values); err != nil {
			return err
		}
	}
	if password := os.Getenv("CACHE_PASSWORD"); password != "" {
		return setInitialConnectionValue(configDir, cfg, "cache", "password", password)
	}
	return nil
}

func setInitialConnectionValue(configDir string, cfg *ServerConfig, connection, key, value string) error {
	if key == "password" || key == "token" || hasConnectionCredential(value) {
		encryptionKey, err := crypto.DecodeKey(cfg.Server.Security.EncryptionKey)
		if err != nil {
			return err
		}
		encrypted, err := EncryptSecretValue(encryptionKey, value)
		if err != nil {
			return err
		}
		return SetSecretValue(configDir, connection+"."+key, encrypted)
	}
	path := connection + "." + key
	return SetServerValues(configDir, map[string]any{path: value})
}

func databaseDriverFromURL(raw string) string {
	value := strings.TrimSpace(raw)
	if filepath.IsAbs(value) {
		return "sqlite"
	}
	scheme := strings.ToLower(strings.SplitN(value, ":", 2)[0])
	if driver := normalizeDatabaseDriver(scheme); driver != "" {
		return driver
	}
	if strings.HasPrefix(strings.ToLower(value), "server=") {
		return "mssql"
	}
	first, _, _ := strings.Cut(value, " ")
	if strings.EqualFold(first, "host") || strings.HasPrefix(strings.ToLower(value), "host=") {
		return "postgres"
	}
	return ""
}

func normalizeDatabaseDriver(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "sqlite", "sqlite2", "sqlite3", "file":
		return "sqlite"
	case "postgres", "pgsql", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql", "sqlserver":
		return "mssql"
	case "libsql", "turso":
		return "libsql"
	default:
		return ""
	}
}

func databaseDefaultPort(driver string) int {
	switch normalizeDatabaseDriver(driver) {
	case "postgres":
		return 5432
	case "mysql":
		return 3306
	case "mssql":
		return 1433
	default:
		return 0
	}
}

func nonEmptyEnvironmentNames(names ...string) []string {
	var present []string
	for _, name := range names {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			present = append(present, name)
		}
	}
	return present
}

func hasConnectionCredential(connection string) bool {
	if strings.HasPrefix(strings.ToLower(connection), "server=") || strings.HasPrefix(strings.ToLower(connection), "host=") {
		for _, field := range strings.FieldsFunc(connection, func(r rune) bool { return r == ';' || r == ' ' }) {
			key, _, ok := strings.Cut(field, "=")
			if ok && (strings.EqualFold(key, "password") || strings.EqualFold(key, "pwd")) {
				return true
			}
		}
		return false
	}
	parts := strings.SplitN(connection, "?", 2)
	authority := parts[0]
	if scheme := strings.Index(authority, "://"); scheme >= 0 {
		authority = authority[scheme+3:]
	}
	if strings.Contains(authority, "@") {
		return true
	}
	if len(parts) == 2 {
		for _, field := range strings.Split(parts[1], "&") {
			key, _, _ := strings.Cut(field, "=")
			switch strings.ToLower(key) {
			case "password", "pwd", "token", "authtoken":
				return true
			}
		}
	}
	return false
}

func decryptConnectionSecrets(cfg *ServerConfig) error {
	if cfg.Server.Security.EncryptionKey == "" {
		return nil
	}
	key, err := crypto.DecodeKey(cfg.Server.Security.EncryptionKey)
	if err != nil {
		return fmt.Errorf("decode configuration encryption key: %w", err)
	}
	for _, item := range []struct {
		name  string
		value *string
	}{{"db.url", &cfg.Server.Database.URL}, {"db.password", &cfg.Server.Database.Password}, {"db.token", &cfg.Server.Database.Token}, {"cache.url", &cfg.Server.Cache.URL}, {"cache.password", &cfg.Server.Cache.Password}} {
		if strings.HasPrefix(*item.value, secretValueEncryptionPrefix) {
			decoded, err := DecryptSecretValue(key, *item.value)
			if err != nil {
				return fmt.Errorf("decrypt %s: %w", item.name, err)
			}
			*item.value = decoded
		}
	}
	return nil
}

func warnIgnoredInitEnvironment(cfg *ServerConfig) {
	for _, item := range []struct{ name, env, saved string }{
		{"APPLICATION_NAME", os.Getenv("APPLICATION_NAME"), cfg.Server.Branding.Title},
		{"APPLICATION_TAGLINE", os.Getenv("APPLICATION_TAGLINE"), cfg.Server.Branding.Tagline},
		{"DB_TYPE", normalizeDatabaseDriver(os.Getenv("DB_TYPE")), cfg.Server.Database.Driver},
		{"DATABASE_DRIVER", normalizeDatabaseDriver(os.Getenv("DATABASE_DRIVER")), cfg.Server.Database.Driver},
		{"DB_HOST", os.Getenv("DB_HOST"), connectionFieldValue(cfg.Server.Database.URL, cfg.Server.Database.Host)},
		{"DB_PORT", os.Getenv("DB_PORT"), strconv.Itoa(cfg.Server.Database.Port)},
		{"DB_NAME", os.Getenv("DB_NAME"), cfg.Server.Database.Name},
		{"DB_USER", os.Getenv("DB_USER"), cfg.Server.Database.Username},
		{"DB_PASSWORD", os.Getenv("DB_PASSWORD"), cfg.Server.Database.Password},
		{"DB_TOKEN", os.Getenv("DB_TOKEN"), cfg.Server.Database.Token},
		{"DATABASE_URL", os.Getenv("DATABASE_URL"), cfg.Server.Database.URL},
		{"CACHE_TYPE", strings.ToLower(strings.TrimSpace(os.Getenv("CACHE_TYPE"))), cfg.Server.Cache.Type},
		{"CACHE_HOST", os.Getenv("CACHE_HOST"), connectionFieldValue(cfg.Server.Cache.URL, cfg.Server.Cache.Host)},
		{"CACHE_PORT", os.Getenv("CACHE_PORT"), strconv.Itoa(cfg.Server.Cache.Port)},
		{"CACHE_DB", os.Getenv("CACHE_DB"), strconv.Itoa(cfg.Server.Cache.DB)},
		{"CACHE_USER", os.Getenv("CACHE_USER"), cfg.Server.Cache.Username},
		{"CACHE_PASSWORD", os.Getenv("CACHE_PASSWORD"), cfg.Server.Cache.Password},
		{"CACHE_URL", os.Getenv("CACHE_URL"), cfg.Server.Cache.URL},
	} {
		if item.env != "" && item.env != item.saved {
			fmt.Fprintf(os.Stderr, "config: %s is init-only and differs from saved configuration; ignoring environment value\n", item.name)
		}
	}
}

func connectionFieldValue(urlValue, fieldValue string) string {
	if strings.TrimSpace(urlValue) != "" {
		return urlValue
	}
	return fieldValue
}

// ensureEncryptionKey generates security.encryption_key when absent,
// per AI.md PART 11: "auto-generated on first run", starting
// encryption_key_version at 1.
func ensureEncryptionKey(cfg *ServerConfig) error {
	if cfg.Server.Security.EncryptionKey != "" {
		return nil
	}
	key, err := crypto.GenerateKey()
	if err != nil {
		return fmt.Errorf("failed to generate encryption key: %w", err)
	}
	cfg.Server.Security.EncryptionKey = key
	cfg.Server.Security.EncryptionKeyVersion = 1
	return nil
}

func restoreExistingEncryptionKey(configDir string, cfg *ServerConfig) error {
	key, exists, err := GetSecretValue(configDir, "security.encryption_key")
	if err != nil {
		return err
	}
	if !exists || key == "" {
		return nil
	}
	if _, err := crypto.DecodeKey(key); err != nil {
		return fmt.Errorf("invalid stored key: %w", err)
	}
	cfg.Server.Security.EncryptionKey = key
	cfg.Server.Security.EncryptionKeyVersion = 1
	version, exists, err := GetSecretValue(configDir, "security.encryption_key_version")
	if err != nil {
		return err
	}
	if exists {
		parsed, err := strconv.Atoi(version)
		if err != nil || parsed < 1 {
			return fmt.Errorf("invalid stored key version %q", version)
		}
		cfg.Server.Security.EncryptionKeyVersion = parsed
	}
	return nil
}

// applyEnvOverrides applies only PART 5 runtime environment variables.
func applyEnvOverrides(cfg *ServerConfig) {
	if value := strings.TrimSpace(os.Getenv("MODE")); value != "" {
		cfg.Server.Mode = value
	}
	if value := strings.TrimSpace(os.Getenv("DOMAIN")); value != "" {
		devMode := strings.EqualFold(cfg.Server.Mode, "development") || strings.EqualFold(cfg.Server.Mode, "debug")
		cfg.Server.Domains = normalizeDomainEntries(strings.Split(value, ","), devMode, true)
	}
	if value := strings.TrimSpace(os.Getenv("PORT")); value != "" {
		parts := strings.Split(value, ",")
		if len(parts) <= 2 {
			if n, err := strconv.Atoi(strings.TrimSpace(parts[0])); err == nil && n > 0 {
				cfg.Server.Port = n
				cfg.Server.HTTPSPort = 0
				if len(parts) == 2 {
					if n, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil && n > 0 {
						cfg.Server.HTTPSPort = n
					}
				}
			}
		}
	}
	if value := strings.TrimSpace(os.Getenv("LISTEN")); value != "" {
		cfg.Server.Address = value
	}
	if value, ok := os.LookupEnv("SMTP_HOST"); ok {
		cfg.Server.Notifications.Email.SMTP.Host = strings.TrimSpace(value)
	}
	if value := strings.TrimSpace(os.Getenv("SMTP_PORT")); value != "" {
		if n, err := strconv.Atoi(value); err == nil && n > 0 && n <= 65535 {
			cfg.Server.Notifications.Email.SMTP.Port = n
		}
	}
	if value, ok := os.LookupEnv("SMTP_USERNAME"); ok {
		cfg.Server.Notifications.Email.SMTP.Username = value
	}
	if value, ok := os.LookupEnv("SMTP_PASSWORD"); ok {
		cfg.Server.Notifications.Email.SMTP.Password = value
	}
	if value, ok := os.LookupEnv("SMTP_FROM_NAME"); ok {
		cfg.Server.Notifications.Email.From.Name = value
	}
	if value, ok := os.LookupEnv("SMTP_FROM_EMAIL"); ok {
		cfg.Server.Notifications.Email.From.Email = value
	}
	if value := strings.TrimSpace(os.Getenv("SMTP_TLS")); value != "" {
		cfg.Server.Notifications.Email.SMTP.TLS = strings.ToLower(value)
	}
}

// parseInt parses an unsigned decimal string for env-var overrides. It
// returns 0 on any non-digit character or on empty input — callers must
// treat 0 as "unset/invalid" and fall back to the existing config value
// (every call site already guards with `n > 0` before applying it). There is
// no overflow guard; this is only ever used for small config sizes (worker
// counts, pool sizes, timeouts), never for user-controlled large values.
func parseInt(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// Save saves configuration to server.yml
func Save(configDir string, cfg *ServerConfig) error {
	configPath := filepath.Join(configDir, "server.yml")

	// Ensure directory exists
	if err := os.MkdirAll(configDir, 0755); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}

	if cfg.Server.Security.IPBlocks.HistoryRetentionDays < 1 || cfg.Server.Security.IPBlocks.HistoryRetentionDays > 3650 {
		cfg.Server.Security.IPBlocks.HistoryRetentionDays = 90
	}
	savedConfig := *cfg
	savedConfig.Scheduler = savedConfig.Server.Scheduler
	encryptionKey := savedConfig.Server.Security.EncryptionKey
	encryptionKeyVersion := savedConfig.Server.Security.EncryptionKeyVersion
	savedConfig.Server.Security.EncryptionKey = ""
	savedConfig.Server.Security.EncryptionKeyVersion = 0
	if encryptionKey != "" {
		if err := SetSecretConfigValues(configDir, map[string]any{
			"security.encryption_key":         encryptionKey,
			"security.encryption_key_version": encryptionKeyVersion,
		}); err != nil {
			return fmt.Errorf("failed to save encryption key: %w", err)
		}
	}
	data, err := yaml.Marshal(&savedConfig)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("failed to prepare config areas: %w", err)
	}
	if len(document.Content) > 0 {
		removeYAMLConfigPath(document.Content[0], []string{"server", "scheduler", "geoip_update_cron"})
		removeYAMLConfigPath(document.Content[0], []string{"server", "scheduler", "geoip_update_enabled"})
		removeYAMLConfigPath(document.Content[0], []string{"security", "encryption_key"})
		removeYAMLConfigPath(document.Content[0], []string{"security", "encryption_key_version"})
	}
	data, err = yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("failed to marshal main config: %w", err)
	}
	if _, err := os.Lstat(configPath); errors.Is(err, os.ErrNotExist) {
		data = append([]byte("# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n"), data...)
	} else if err != nil {
		return fmt.Errorf("failed to inspect config: %w", err)
	}
	temp, err := os.CreateTemp(configDir, ".server-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temporary config: %w", err)
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return fmt.Errorf("failed to secure temporary config: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("failed to write temporary config: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("failed to sync temporary config: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("failed to close temporary config: %w", err)
	}
	if err := os.Rename(tempPath, configPath); err != nil {
		return fmt.Errorf("failed to replace config: %w", err)
	}
	directory, err := os.Open(configDir)
	if err != nil {
		return fmt.Errorf("failed to open config directory for sync: %w", err)
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return fmt.Errorf("failed to sync config directory: %w", err)
	}
	if err := directory.Close(); err != nil {
		return fmt.Errorf("failed to close config directory: %w", err)
	}

	return nil
}

// SetServerValues writes several node-local settings to server.yml atomically.
func SetServerValues(configDir string, values map[string]any) error {
	return SetConfigValues(configDir, values)
}

func removeYAMLConfigPath(node *yaml.Node, keys []string) bool {
	if node.Kind != yaml.MappingNode || len(keys) == 0 {
		return node.Kind == yaml.MappingNode && len(node.Content) == 0
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value != keys[0] {
			continue
		}
		removePair := len(keys) == 1 || removeYAMLConfigPath(node.Content[index+1], keys[1:])
		if removePair {
			node.Content = append(node.Content[:index], node.Content[index+2:]...)
		}
		return len(node.Content) == 0
	}
	return len(node.Content) == 0
}

// DefaultConfig returns the default configuration
func DefaultConfig() *ServerConfig {
	hostname, _ := os.Hostname()

	cfg := &ServerConfig{
		Data: DataConfig{
			CVE:   CVEDataConfig{Source: "https://services.nvd.nist.gov/rest/json/cves/2.0", FilterByCPE: false},
			Trivy: TrivyDataConfig{Enabled: false, Source: "ghcr.io/aquasecurity/trivy-db:2"},
		},
		Output:    OutputConfig{Color: "auto"},
		RateLimit: defaultRateLimitConfig(),
		User:      UserConfig{Auth: UserAuthConfig{Require2FA: false, Allow2FA: true, PartialSessionTTL: "5m"}},
		Logs: LogsConfig{
			Rotate: "weekly,50MB", Keep: "none",
			Access:   AccessLogConfig{Type: "apache", Rotate: "monthly"},
			Server:   LogTypeConfig{Type: "text"},
			Error:    ErrorLogConfig{Type: "text"},
			Security: LogTypeConfig{Type: "fail2ban"},
			Syslog: SyslogLogConfig{
				Transport: "udp", AppName: "caslink", Facility: "user", TLSVerifyPeer: true,
			},
			Debug: DebugLogConfig{Format: "text"},
			Audit: AuditLogConfig{
				Enabled: true, Filename: "audit.log", Format: "json", Rotate: "daily", Keep: "none",
				Events:           map[string]bool{"authentication": true, "configuration": true, "security": true, "tokens": true, "users": true, "backup": true, "server": true, "cluster": true, "token_usage": false},
				IncludeUserAgent: true,
			},
		},
		Server: ServerSettings{
			Cluster:      ClusterConfig{PruneAfter: "1h"},
			Port:         0, // 0 = auto-select from 64xxx range
			Address:      "[::]",
			Mode:         "production",
			URLDetection: URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: "5m", LogChanges: true, LiveReload: true},
			FQDN:         hostname,
			BaseURL:      "/",
			APIVersion:   "v1",
			Daemonize:    false,
			PIDFile:      true,
			CSRF:         CSRFConfig{Enabled: true, Secure: "auto"},
			Healthz: HealthzConfig{
				Root: HealthzRootConfig{Enabled: false},
			},
			Maintenance: MaintenanceConfig{
				SelfHealing: MaintenanceSelfHealingConfig{RetryInterval: "30s", MaxAttempts: 0},
				Cleanup:     MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7},
				Notify:      MaintenanceNotifyConfig{OnEnter: true, OnExit: true},
			},
			Branding: BrandingConfig{
				Title:       "Caslink",
				Tagline:     "",
				Description: "",
				LogoURL:     "",
				FaviconURL:  "",
			},
			SEO: SEOConfig{
				Keywords: []string{},
			},
			Admin: AdminConfig{
				Email: fmt.Sprintf("admin@%s", hostname),
				Path:  defaultAdminPath,
			},
			AdminPath: defaultAdminPath,
			Contact: ContactConfig{
				Admin: ContactRecipient{
					Email: fmt.Sprintf("admin@%s", hostname),
				},
				Security: ContactRecipient{
					Email: fmt.Sprintf("security@%s", hostname),
				},
				General: ContactRecipient{
					Email: fmt.Sprintf("admin@%s", hostname),
				},
			},
			Limits: LimitsConfig{
				MaxBodySize:  "10MB",
				ReadTimeout:  30,
				WriteTimeout: 30,
				IdleTimeout:  120,
			},
			Compression: CompressionConfig{
				Enabled: true,
				Level:   6,
				Types: []string{
					"text/html",
					"text/css",
					"text/javascript",
					"application/json",
					"application/javascript",
					"image/svg+xml",
				},
			},
			TrustedProxies: TrustedProxiesConfig{Additional: []string{}, ClientIPHeader: "auto"},
			Session: SessionConfig{
				Admin: SessionCookieConfig{
					CookieName: "admin_session",
					// Admin sessions have a 30-day absolute lifetime.
					MaxAge: 2592000,
					// Sessions expire after 24 hours without activity.
					IdleTimeout: 86400,
				},
				User: SessionCookieConfig{
					CookieName: "user_session",
					// User sessions have a 7-day absolute lifetime.
					MaxAge: 604800,
					// Sessions expire after 24 hours without activity.
					IdleTimeout: 86400,
				},
				ExtendOnActivity: true,
				Secure:           "auto",
				HTTPOnly:         true,
				SameSite:         "strict",
				Timeout:          "24h",
			},
			I18n: I18nConfig{
				DefaultLanguage: "en",
				Supported:       []string{"en"},
			},
			Tracking: TrackingConfig{
				Type: "",
				ID:   "",
				URL:  "",
			},
			I2P: I2PConfig{Enabled: isContainerDefault()},
			Privacy: PrivacyConfig{
				HashReportIPs: true,
				Data: PrivacyDataConfig{Sold: false, StoredOnServer: true, Sharing: []PrivacySharing{
					{Condition: "analytics", When: "Tracking configured (server.tracking.type set) AND user consents", Data: "Anonymized: page views, browser type, country"},
					{Condition: "email", When: "SMTP configured for sending emails", Data: "Email address, message content"},
					{Condition: "user_initiated", When: "User explicitly shares content (social buttons, exports)", Data: "Whatever user chooses to share"},
				}},
				Cookies: PrivacyCookiesConfig{
					Essential:   PrivacyCookieCategory{Enabled: true, Description: "Required for the site to function. Includes session management, security tokens (CSRF), and authentication. These cookies are strictly necessary and cannot be disabled."},
					Preferences: PrivacyCookieCategory{Enabled: true, Description: "Remember your settings such as theme (dark/light), language, and UI preferences. Without it nothing is saved and the defaults apply on each visit."},
					Analytics: AnalyticsCookie{
						Enabled: true, Description: "Help us understand how visitors use our site to improve the experience.",
						DescriptionSuffixNotSold: "Analytics data is anonymized and never sold.",
						DescriptionSuffixSold:    "Analytics data may be shared with third parties.",
					},
				},
				Retention:  PrivacyRetention{Period: "Account data is retained while your account is active. Upon account deletion, all personal data is permanently deleted within 30 days. Anonymized analytics data may be retained for up to 12 months.", ExportAvailable: true, DeletionAvailable: true},
				ThirdParty: PrivacyThirdParty{Services: []PrivacyThirdPartyService{}},
				Consent: ConsentConfig{
					Message:       "We use cookies for essential functionality and, with your consent, for preferences and analytics. We never sell your data.",
					MessageIfSold: "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy.",
					Policy: ConsentPolicy{
						Text:    "Privacy Policy",
						URL:     "/server/privacy",
						Version: "1",
					},
					Buttons: ConsentButtons{
						Accept:  "I Agree",
						Decline: "Decline",
					},
					Position:              "bottom",
					ShowPreferences:       true,
					PreferencesText:       "Manage Preferences",
					ShowUntilAcknowledged: true,
				},
			},
			Pages: PagesConfig{
				Contact: ContactPageConfig{
					Enabled: true, Captcha: "simple", SuccessMessage: "Your report has been received.",
					Antispam: ContactAntispam{Honeypot: true, MinFillSeconds: 3, MaxAgeSeconds: 43200, PerIP: 5, PerEmail: 3, Global: 60, Window: "1h", MaxLinks: 10, RejectMarkup: true, Strikes: 3, BanHours: 24, ReviewMinSeconds: 2, ReviewMaxSeconds: 900, DuplicateWindowHours: 24},
				},
			},
			SSL: SSLConfig{
				Enabled:    false,
				Cert:       "",
				Key:        "",
				MinVersion: "TLS1.2",
				LetsEncrypt: LetsEncryptConfig{
					Enabled:   false,
					Email:     fmt.Sprintf("admin@%s", hostname),
					Challenge: "http-01",
					Staging:   false,
				},
			},
			Database: DatabaseConfig{
				Driver:   "sqlite",
				Host:     "localhost",
				Name:     "caslink",
				Username: "caslink",
				Cache: DatabaseMirrorConfig{
					Path:         "{data_dir}/db/cache.db",
					SyncInterval: "30s",
					MaxAge:       "1h",
				},
				Sync: DatabaseSyncConfig{Enabled: true, Interval: "5s"},
			},
			Cache: CacheConfig{
				Type: "memory", Host: "localhost", Port: 6379, TLSSkipVerify: true,
				PoolSize: 10, MinIdle: 2, Timeout: "5s", Prefix: "caslink:", TTL: "1h",
			},
			Auth: AuthConfig{
				OIDC: OIDCAuthConfig{Enabled: false, Providers: nil},
				LDAP: LDAPAuthConfig{Enabled: false, Providers: nil},
				SAML: SAMLAuthConfig{Enabled: false, Providers: nil},
			},
			Scheduler: SchedulerConfig{
				Enabled:       true,
				Timezone:      "America/New_York",
				CatchUpWindow: "1h",
				Tasks: SchedulerTasksConfig{"geoip_update": {
					Schedule: "0 3 * * 0",
					Enabled:  true,
				}},
				MaxRetries:                    3,
				RetryDelay:                    "5m",
				SessionCleanupCron:            "@every 15m",
				SessionCleanupEnabled:         true,
				TokenCleanupCron:              "@every 15m",
				TokenCleanupEnabled:           true,
				ExpireURLsCron:                "30 2 * * *",
				ExpireURLsEnabled:             true,
				LogRotationCron:               "0 0 * * *",
				LogRotationEnabled:            true,
				BackupCron:                    "0 2 * * *",
				BackupEnabled:                 true,
				BackupHourlyCron:              "@hourly",
				BackupHourlyEnabled:           false,
				SSLRenewalCron:                "0 3 * * *",
				SSLRenewalEnabled:             true,
				GeoIPUpdateCron:               "0 3 * * 0",
				GeoIPUpdateEnabled:            true,
				BlocklistUpdateCron:           "0 4 * * *",
				BlocklistUpdateEnabled:        true,
				CVEUpdateCron:                 "0 5 * * *",
				CVEUpdateEnabled:              true,
				UpdateCheckCron:               "0 6 * * *",
				UpdateCheckEnabled:            true,
				UpdateBranch:                  "stable",
				UpdateAutoInstall:             false,
				UpdateDeferDays:               0,
				HealthcheckCron:               "@every 5m",
				HealthcheckEnabled:            true,
				TorHealthCron:                 "@every 10m",
				TorHealthEnabled:              true,
				I2PHealthCron:                 "@every 10m",
				I2PHealthEnabled:              true,
				ClusterHeartbeatCron:          "@every 30s",
				ClusterHeartbeatEnabled:       true,
				DomainVerificationCron:        "@every 30m",
				DomainVerificationEnabled:     true,
				CustomDomainSSLRenewalCron:    "0 4 * * *",
				CustomDomainSSLRenewalEnabled: true,
			},
			Update: UpdateConfig{Branch: "stable"},
			Users: UsersConfig{
				Enabled: true,
				Roles: UserRolesConfig{
					Available: []string{"admin", "user"},
					Default:   "user",
					Permissions: map[string][]string{
						"admin": {"read", "write", "delete", "moderate"},
						"user":  {"read"},
					},
				},
				Registration: RegistrationConfig{
					Enabled:                  true,
					Mode:                     "open",
					RequireEmailVerification: false,
					RequireApproval:          false,
					AllowDisposableEmails:    false,
					InviteExpiration:         DefaultInviteExpiration,
				},
				Profile: ProfileConfig{
					AllowDisplayName: true,
					AllowAvatar:      true,
					AllowBio:         true,
				},
			},
			Features: FeaturesConfig{
				CustomDomains: CustomDomainsConfig{
					Enabled:           true,
					MaxDomainsPerUser: 5,
					MaxDomainsPerOrg:  20,
					RequireSSL:        true,
					AllowApex:         true,
					AllowSubdomain:    true,
					AllowWildcard:     false,
					VerificationTTL:   24 * time.Hour,
					Reserved: []string{
						"localhost",
						"*.local",
						"*.test",
						"*.example",
						"*.invalid",
					},
					BlockedPatterns: []string{
						".*\\.(gov|mil|edu)$",
					},
				},
				Billing: BillingConfig{
					Enabled:   false,
					StripeKey: "",
					Plans:     []string{},
				},
				Federation: FederationConfig{
					Enabled: false,
				},
				TOTPIssuer:      "Caslink",
				WebAuthnDisplay: "Caslink",
			},
			Security: SecurityConfig{
				MFA: MFAConfig{Enabled: false, Methods: []string{"totp", "passkey"}},
				Blocklists: BlocklistsConfig{
					Enabled:      true,
					AutoUpdate:   true,
					ExtraSources: []BlocklistExtraSource{},
					Action:       "reject",
					LogBlocked:   true,
				},
				Reports:        SecurityReportsConfig{RetentionDays: 365},
				IPBlocks:       IPBlocksConfig{HistoryRetentionDays: 90},
				AccountLockout: AccountLockoutConfig{SoftLockAttempts: 5, SoftLockWindow: "15m", SoftLockDuration: "15m", HardLockAttempts: 10, HardLockWindow: "1h", HardLockDuration: "1h", PermanentLockAttempts: 15, PermanentLockWindow: "24h"},
				Tokens:         TokenPolicyConfig{DefaultExpiry: "0", MaxExpiry: "365d", RotationReminder: "90d"},
				Password: PasswordPolicyConfig{
					MinLength:        8,
					RequireUppercase: false,
					RequireLowercase: false,
					RequireNumber:    false,
					RequireSpecial:   false,
					MaxAgeDays:       0,
					HistoryCount:     0,
				},
			},
			Orgs: OrganizationsConfig{
				Enabled:    true,
				Creation:   OrgCreationConfig{Mode: "open"},
				MaxPerUser: 5,
				Roles:      []string{"owner", "admin", "member"},
				Invites:    OrgInvitesConfig{ExpirationDays: 7},
				Tokens:     OrgTokensConfig{ExpirationDays: 90, MaxExpiryDays: 365},
				Profile:    OrgProfileConfig{DefaultVisibility: "public"},
				Members:    OrgMembersConfig{DefaultRole: "member", AllowInvites: true},
			},
			Metrics: MetricsConfig{
				Enabled:         true,
				Root:            MetricsRootConfig{Enabled: true},
				Auth:            MetricsAuthConfig{AllowUnauthenticated: false},
				IncludeSystem:   true,
				IncludeRuntime:  true,
				DurationBuckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
				SizeBuckets:     []float64{100, 1000, 10000, 100000, 1000000, 10000000},
			},
			Notifications: NotificationsConfig{
				RetentionDays: 30,
				WebUI:         WebUIConfig{Position: "top-right", Duration: 3, WarningDuration: 5},
				Email: EmailConfig{
					Events: defaultNotificationEmailEvents(),
					From: EmailFromConfig{
						Email: "",
						Name:  "",
					},
					SMTP: SMTPConfig{
						Host:     "",
						Port:     587,
						Username: "",
						Password: "",
						TLS:      "auto",
					},
				},
			},
			GeoIP: GeoIPConfig{
				DenyCountries:       []string{},
				AllowCountries:      []string{},
				UnknownBehavior:     "allow",
				TorBehavior:         "allow",
				ContentRestrictions: map[string][]string{},
				Presets:             map[string][]string{},
			},
			Tor: TorConfig{
				Binary:                    "",
				ContactEmail:              "",
				StartupTimeout:            60,
				UseNetwork:                false,
				AllowUserPreference:       true,
				MaxCircuits:               32,
				CircuitTimeout:            60,
				BootstrapTimeout:          180,
				SafeLogging:               true,
				MaxStreamsPerCircuit:      100,
				CloseCircuitOnStreamLimit: true,
				BandwidthRate:             "1 MB",
				BandwidthBurst:            "2 MB",
				MaxMonthlyBandwidth:       "100 GB",
				NumIntroPoints:            3,
				VirtualPort:               80,
			},
			Backup: BackupConfig{
				Encryption: BackupEncryptionConfig{
					Enabled: false,
				},
				Retention: BackupRetentionConfig{
					MaxBackups:   1,
					KeepWeekly:   0,
					KeepMonthly:  0,
					KeepYearly:   0,
					MaxTotalSize: "10%",
				},
			},
			Restore: RestoreConfig{
				MaxArchiveSize:  "20GB",
				MaxExpandedSize: "50GB",
				MaxFiles:        1000000,
				MaxPathLength:   4096,
			},
			Compliance: ComplianceConfig{
				GDPR: false, CCPA: false, HIPAA: false, SOC2: false, PCIDSS: false,
				ISO27001: false, FedRAMP: false, LGPD: false, PIPEDA: false, APPI: false, PDPA: false,
			},
		},
		Web: WebConfig{
			Announcements: AnnouncementsConfig{Enabled: true, Messages: []AnnouncementConfig{}},
			Headers: WebHeadersConfig{
				HonorSecGPC: true, HonorDNT: false,
				ClearSiteDataOnLogout: true, ClearSiteDataOnAccountDelete: true,
				ClearSiteDataOnConsentWithdrawal: true,
			},
			CSP:     WebCSPConfig{Enabled: true, Mode: "enforce", ReportsEnabled: true, ReportsSampleRate: 1},
			HSTS:    WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63072000, IncludeSubdomains: true, Preload: true},
			CSRF:    CSRFConfig{Enabled: true, Secure: "auto"},
			Reports: WebReportsConfig{RateLimitPerMinute: 60, RateLimitPerIPBurst: 10},
			UI: UIConfig{
				Theme:  "dark",
				Accent: "",
			},
			LLMS: LLMSConfig{
				IncludeEndpoints: true,
				IncludeSchemas:   false,
				CustomSections:   []LLMSCustomSection{},
			},
			Security: WebSecurityConfig{
				Keyservers: []string{},
			},
			CORS: "*",
		},
		Caslink: CaslinkConfig{
			URL: URLConfig{
				MinRandomLength:        6,
				MaxCustomLength:        50,
				DefaultExpiration:      "never",
				AllowAnonymousCreation: true,
				AllowCustomCodes:       true,
				PerUserLimit:           0,
				PerOrgLimit:            0,
				ReservedWords: []string{
					"admin", "api", "auth", "user", "org",
					"setup", "healthz", "swagger", "graphql", "graphiql",
				},
			},
			Analytics: AnalyticsConfig{
				Enabled:           true,
				EnableGeolocation: true,
				AnonymizeIPs:      true,
				RetentionDays:     365,
			},
			QR: QRConfig{
				DefaultSize:     256,
				MaxSize:         2048,
				DefaultFormat:   "png",
				ErrorCorrection: "medium",
			},
		},
	}
	cfg.Database = cfg.Server.Database
	cfg.Security = cfg.Server.Security
	cfg.Proxy = ProxyConfigFromTrustedProxies(cfg.Server.TrustedProxies)
	cfg.Web.CSRF = cfg.Server.CSRF
	cfg.Server.Scheduler.Tasks = defaultSchedulerTasks(cfg.Server.Scheduler)
	return cfg
}

func defaultSchedulerTasks(s SchedulerConfig) SchedulerTasksConfig {
	tasks := SchedulerTasksConfig{
		"session_cleanup":                {Schedule: s.SessionCleanupCron, Enabled: s.SessionCleanupEnabled, Timeout: "1h"},
		"token_cleanup":                  {Schedule: s.TokenCleanupCron, Enabled: s.TokenCleanupEnabled, Timeout: "1h"},
		"expire_urls":                    {Schedule: s.ExpireURLsCron, Enabled: s.ExpireURLsEnabled, Timeout: "1h"},
		"log_rotation":                   {Schedule: s.LogRotationCron, Enabled: s.LogRotationEnabled, Timeout: "1h"},
		"backup_daily":                   {Schedule: s.BackupCron, Enabled: s.BackupEnabled, Timeout: "1h"},
		"backup_hourly":                  {Schedule: s.BackupHourlyCron, Enabled: s.BackupHourlyEnabled, Timeout: "1h"},
		"ssl_renewal":                    {Schedule: s.SSLRenewalCron, Enabled: s.SSLRenewalEnabled, Timeout: "1h"},
		"geoip_update":                   {Schedule: s.GeoIPUpdateCron, Enabled: s.GeoIPUpdateEnabled, RetryOnFail: true, RetryDelay: "1h", Timeout: "1h"},
		"blocklist_update":               {Schedule: s.BlocklistUpdateCron, Enabled: s.BlocklistUpdateEnabled, RetryOnFail: true, RetryDelay: "1h", Timeout: "1h"},
		"cve_update":                     {Schedule: s.CVEUpdateCron, Enabled: s.CVEUpdateEnabled, RetryOnFail: true, RetryDelay: "5m", Timeout: "1h"},
		"update_check":                   {Schedule: s.UpdateCheckCron, Enabled: s.UpdateCheckEnabled, Timeout: "1h"},
		"healthcheck_self":               {Schedule: s.HealthcheckCron, Enabled: s.HealthcheckEnabled, Timeout: "1h"},
		"health_probe":                   {Schedule: "@every 30s", Enabled: true, Timeout: "1h"},
		"database_check":                 {Schedule: "@every 1m", Enabled: true, Timeout: "1h"},
		"tor_health":                     {Schedule: s.TorHealthCron, Enabled: s.TorHealthEnabled, Timeout: "1h"},
		"i2p_health":                     {Schedule: s.I2PHealthCron, Enabled: s.I2PHealthEnabled, Timeout: "1h"},
		"cluster_heartbeat":              {Schedule: s.ClusterHeartbeatCron, Enabled: s.ClusterHeartbeatEnabled, Timeout: "1h"},
		"cluster_prune":                  {Schedule: "@every 1m", Enabled: true, Timeout: "1h"},
		"domain_verification":            {Schedule: s.DomainVerificationCron, Enabled: s.DomainVerificationEnabled, Timeout: "1h"},
		"custom_domain_ssl_renewal":      {Schedule: s.CustomDomainSSLRenewalCron, Enabled: s.CustomDomainSSLRenewalEnabled, Timeout: "1h"},
		"security_cleanup":               {Schedule: "30 3 * * *", Enabled: true, Timeout: "1h"},
		"cookie_key_rotation":            {Schedule: "20 3 * * *", Enabled: true, Timeout: "1h"},
		"ip_block_cleanup":               {Schedule: "@every 1m", Enabled: true, Timeout: "1h"},
		"public_ip_refresh":              {Schedule: "@every 12h", Enabled: true, Timeout: "1h"},
		"privacy_request_cleanup":        {Schedule: "45 3 * * *", Enabled: true, Timeout: "1h"},
		"privacy_request_worker":         {Schedule: "@every 1m", Enabled: true, Timeout: "1h"},
		"keyserver_retry":                {Schedule: "@every 15m", Enabled: true, Timeout: "1h"},
		"csrf_secret_rotation":           {Schedule: "@every 24h", Enabled: true, Timeout: "1h"},
		"federation_sync":                {Schedule: "*/5 * * * *", Enabled: true, Timeout: "1h"},
		"billing_provider_health":        {Schedule: "*/5 * * * *", Enabled: true, Timeout: "1h"},
		"billing_webhook_retry":          {Schedule: "*/15 * * * *", Enabled: true, Timeout: "1h"},
		"billing_reconciliation":         {Schedule: "0 2 * * *", Enabled: true, Timeout: "1h"},
		"billing_renewals":               {Schedule: "0 0 * * *", Enabled: true, Timeout: "1h"},
		"billing_manual_renewal_notices": {Schedule: "0 0 * * *", Enabled: true, Timeout: "1h"},
		"billing_subscription_notices":   {Schedule: "0 0 * * *", Enabled: true, Timeout: "1h"},
		"billing_usage_hourly":           {Schedule: "0 * * * *", Enabled: true, Timeout: "1h"},
		"billing_usage_periods":          {Schedule: "0 1 * * *", Enabled: true, Timeout: "1h"},
	}
	for id, task := range tasks {
		if task.RetryDelay == "" {
			task.RetryDelay = "5m"
			tasks[id] = task
		}
	}
	return tasks
}

// Validate validates the configuration, warning on invalid values and replacing
// them with safe defaults per AI.md PART 12: "If config setting is invalid,
// warn and replace with default. Never fail startup."
func Validate(cfg *ServerConfig) error {
	validateSecurityData(&cfg.Data)
	if _, valid := ParseClusterPruneAfter(cfg.Server.Cluster.PruneAfter); !valid {
		fmt.Fprintln(os.Stderr, "config: server.cluster.prune_after is invalid — defaulting to 1h")
		cfg.Server.Cluster.PruneAfter = "1h"
	}
	if cfg.Server.PublicOrigin != "" && !validPublicOrigin(cfg.Server.PublicOrigin) {
		fmt.Fprintln(os.Stderr, "config: server.public_origin is invalid — treating as unset")
		cfg.Server.PublicOrigin = ""
	}
	if cfg.Web.Announcements.Messages == nil {
		cfg.Web.Announcements.Messages = []AnnouncementConfig{}
	}
	seenAnnouncementIDs := map[string]bool{}
	validAnnouncements := make([]AnnouncementConfig, 0, len(cfg.Web.Announcements.Messages))
	for _, announcement := range cfg.Web.Announcements.Messages {
		start, startErr := time.Parse(time.RFC3339, announcement.Start)
		end, endErr := time.Parse(time.RFC3339, announcement.End)
		validID := len(announcement.ID) > 0 && len(announcement.ID) <= 64
		for _, char := range announcement.ID {
			switch {
			case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9', char == '_', char == '-':
			default:
				validID = false
			}
		}
		validType := announcement.Type == "info" || announcement.Type == "warning" || announcement.Type == "error" || announcement.Type == "success"
		if !validID || seenAnnouncementIDs[announcement.ID] || !validType || strings.TrimSpace(announcement.Title) == "" || len(announcement.Title) > 200 || strings.TrimSpace(announcement.Message) == "" || len(announcement.Message) > 10000 || announcement.Start != "" && startErr != nil || announcement.End != "" && endErr != nil || announcement.Start != "" && announcement.End != "" && !end.After(start) {
			fmt.Fprintf(os.Stderr, "config: invalid web.announcements message %q — skipping\n", announcement.ID)
			continue
		}
		seenAnnouncementIDs[announcement.ID] = true
		validAnnouncements = append(validAnnouncements, announcement)
	}
	cfg.Web.Announcements.Messages = validAnnouncements
	if cfg.Output.Color == "" {
		cfg.Output.Color = "auto"
	}
	if cfg.Output.Color != "auto" && cfg.Output.Color != "yes" && cfg.Output.Color != "no" {
		fmt.Fprintln(os.Stderr, "config: output.color is invalid — defaulting to auto")
		cfg.Output.Color = "auto"
	}
	validateTokenPolicy(&cfg.Server.Security.Tokens)
	validateBlocklists(&cfg.Server.Security.Blocklists)
	cfg.Logs.Level = strings.ToLower(strings.TrimSpace(cfg.Logs.Level))
	switch cfg.Logs.Level {
	case "", "debug", "info", "warn", "error":
	default:
		fmt.Fprintf(os.Stderr, "config: invalid log.level %q — following application mode\n", cfg.Logs.Level)
		cfg.Logs.Level = ""
	}
	if cfg.Logs.Rotate == "" {
		cfg.Logs.Rotate = "weekly,50MB"
	}
	if !validLogRotate(cfg.Logs.Rotate) {
		fmt.Fprintln(os.Stderr, "config: log.rotate is invalid — defaulting to weekly,50MB")
		cfg.Logs.Rotate = "weekly,50MB"
	}
	if cfg.Logs.Keep == "" {
		cfg.Logs.Keep = "none"
	}
	if !validLogKeep(cfg.Logs.Keep) {
		fmt.Fprintln(os.Stderr, "config: log.keep is invalid — defaulting to none")
		cfg.Logs.Keep = "none"
	}
	if cfg.Logs.Access.Rotate == "" {
		cfg.Logs.Access.Rotate = "monthly"
	}
	if !validLogRotate(cfg.Logs.Access.Rotate) {
		fmt.Fprintln(os.Stderr, "config: log.access.rotate is invalid — defaulting to monthly")
		cfg.Logs.Access.Rotate = "monthly"
	}
	if cfg.Logs.Access.File != "" && !validLogFileName(cfg.Logs.Access.File) {
		fmt.Fprintf(os.Stderr, "config: log.access.file %q is invalid — defaulting to access.log\n", cfg.Logs.Access.File)
		cfg.Logs.Access.File = ""
	}
	if cfg.Logs.Error.File != "" && !validLogFileName(cfg.Logs.Error.File) {
		fmt.Fprintf(os.Stderr, "config: log.error.file %q is invalid — defaulting to error.log\n", cfg.Logs.Error.File)
		cfg.Logs.Error.File = ""
	}
	if cfg.Server.Security.IPBlocks.HistoryRetentionDays < 1 || cfg.Server.Security.IPBlocks.HistoryRetentionDays > 3650 {
		fmt.Fprintln(os.Stderr, "config: security.ip_block.history_retention_days is invalid — defaulting to 90")
		cfg.Server.Security.IPBlocks.HistoryRetentionDays = 90
	}
	audit := &cfg.Logs.Audit
	if audit.Filename == "" || !ValidAuditLogFilename(audit.Filename) {
		if audit.Filename != "" {
			fmt.Fprintf(os.Stderr, "config: log.audit.file %q is invalid — defaulting to audit.log\n", audit.Filename)
		}
		audit.Filename = "audit.log"
	}
	accessFile := firstLogSetting(cfg.Logs.Access.File, "access.log")
	errorFile := firstLogSetting(cfg.Logs.Error.File, "error.log")
	reservedLogFiles := map[string]bool{"server.log": true, "security.log": true, "debug.log": true, audit.Filename: true}
	if accessFile == errorFile || reservedLogFiles[accessFile] || reservedLogFiles[errorFile] {
		fmt.Fprintln(os.Stderr, "config: log.access.file and log.error.file must be unique — defaulting to access.log and error.log")
		cfg.Logs.Access.File = ""
		cfg.Logs.Error.File = ""
	}
	if audit.Format != "json" {
		fmt.Fprintln(os.Stderr, "config: log.audit.type is invalid — defaulting to json")
		audit.Format = "json"
	}
	if audit.Rotate == "" {
		audit.Rotate = "daily"
	}
	if !validAuditRotate(audit.Rotate) {
		fmt.Fprintln(os.Stderr, "config: log.audit.rotate is invalid — defaulting to daily")
		audit.Rotate = "daily"
	}
	if audit.Keep == "" {
		audit.Keep = "none"
	}
	if !validAuditKeep(audit.Keep) {
		fmt.Fprintln(os.Stderr, "config: log.audit.keep is invalid — defaulting to none")
		audit.Keep = "none"
	}
	auditDefaults := map[string]bool{"authentication": true, "configuration": true, "security": true, "tokens": true, "users": true, "backup": true, "server": true, "cluster": true, "token_usage": false}
	configuredAuditEvents := audit.Events
	audit.Events = make(map[string]bool, len(auditDefaults))
	for event, defaultEnabled := range auditDefaults {
		if configured, ok := configuredAuditEvents[event]; ok {
			audit.Events[event] = configured
		} else {
			audit.Events[event] = defaultEnabled
		}
	}
	inviteExpiration := cfg.Server.Users.Registration.InviteExpiration
	normalizedInviteExpiration := cfg.Server.Users.Registration.NormalizedInviteExpiration()
	if strings.TrimSpace(inviteExpiration) != "" && strings.TrimSpace(inviteExpiration) != normalizedInviteExpiration {
		fmt.Fprintf(os.Stderr, "config: invalid server.users.registration.invite_expiration %q — defaulting to %s\n", inviteExpiration, DefaultInviteExpiration)
	}
	cfg.Server.Users.Registration.InviteExpiration = normalizedInviteExpiration
	if cfg.Server.Orgs.Invites.ExpirationDays != 1 && cfg.Server.Orgs.Invites.ExpirationDays != 7 && cfg.Server.Orgs.Invites.ExpirationDays != 14 && cfg.Server.Orgs.Invites.ExpirationDays != 30 {
		cfg.Server.Orgs.Invites.ExpirationDays = 7
	}
	if cfg.Server.Orgs.Tokens.ExpirationDays < 1 || cfg.Server.Orgs.Tokens.ExpirationDays > 3650 {
		cfg.Server.Orgs.Tokens.ExpirationDays = 90
	}
	if cfg.Server.Orgs.Tokens.MaxExpiryDays < cfg.Server.Orgs.Tokens.ExpirationDays || cfg.Server.Orgs.Tokens.MaxExpiryDays > 3650 {
		cfg.Server.Orgs.Tokens.MaxExpiryDays = max(cfg.Server.Orgs.Tokens.ExpirationDays, 365)
	}
	if cfg.Server.Orgs.Profile.DefaultVisibility != "public" && cfg.Server.Orgs.Profile.DefaultVisibility != "private" {
		cfg.Server.Orgs.Profile.DefaultVisibility = "public"
	}
	if cfg.Server.Orgs.Members.DefaultRole == "" {
		cfg.Server.Orgs.Members.DefaultRole = "member"
	}
	if _, err := parseRestoreSize(cfg.Server.Restore.MaxArchiveSize); err != nil {
		fmt.Fprintf(os.Stderr, "config: invalid server.restore.max_archive_size %q — defaulting to 20GB\n", cfg.Server.Restore.MaxArchiveSize)
		cfg.Server.Restore.MaxArchiveSize = "20GB"
	}
	if _, err := parseRestoreSize(cfg.Server.Restore.MaxExpandedSize); err != nil {
		fmt.Fprintf(os.Stderr, "config: invalid server.restore.max_expanded_size %q — defaulting to 50GB\n", cfg.Server.Restore.MaxExpandedSize)
		cfg.Server.Restore.MaxExpandedSize = "50GB"
	}
	if cfg.Server.Restore.MaxFiles <= 0 {
		fmt.Fprintln(os.Stderr, "config: invalid server.restore.max_files — defaulting to 1000000")
		cfg.Server.Restore.MaxFiles = 1000000
	}
	if cfg.Server.Restore.MaxPathLength <= 0 {
		fmt.Fprintln(os.Stderr, "config: invalid server.restore.max_path_length — defaulting to 4096")
		cfg.Server.Restore.MaxPathLength = 4096
	}
	if cfg.Web.CSP.ReportsSampleRate < 0 || cfg.Web.CSP.ReportsSampleRate > 1 {
		fmt.Fprintln(os.Stderr, "config: web.csp.reports_sample_rate must be between 0 and 1 — defaulting to 1")
		cfg.Web.CSP.ReportsSampleRate = 1
	}
	if cfg.Web.CSP.Mode != "enforce" && cfg.Web.CSP.Mode != "report-only" {
		fmt.Fprintln(os.Stderr, "config: web.csp.mode is invalid — defaulting to enforce")
		cfg.Web.CSP.Mode = "enforce"
	}
	if cfg.Web.HSTS.MaxAgeSeconds < 0 {
		fmt.Fprintln(os.Stderr, "config: web.hsts.max_age_seconds cannot be negative — defaulting to 63072000")
		cfg.Web.HSTS.MaxAgeSeconds = 63072000
	}
	if cfg.Web.HSTS.MaxAgeSeconds == 0 {
		hstsMaxAgeWarning.Do(func() { fmt.Fprintln(os.Stderr, "config: web.hsts.max_age_seconds is zero; HSTS is disabled") })
	}
	if cfg.Web.Reports.RateLimitPerMinute <= 0 {
		cfg.Web.Reports.RateLimitPerMinute = 60
	}
	if cfg.Web.Reports.RateLimitPerIPBurst <= 0 {
		cfg.Web.Reports.RateLimitPerIPBurst = 10
	}
	switch cfg.Web.UI.Theme {
	case "dark", "light", "auto":
	default:
		fmt.Fprintln(os.Stderr, "config: web.ui.theme is invalid — defaulting to dark")
		cfg.Web.UI.Theme = "dark"
	}
	if accent := strings.TrimSpace(cfg.Web.UI.Accent); accent != "" {
		_, err := strconv.ParseUint(strings.TrimPrefix(accent, "#"), 16, 24)
		if !strings.HasPrefix(accent, "#") || len(accent) != 7 || err != nil {
			invalidAccentWarning.Do(func() {
				fmt.Fprintln(os.Stderr, "config: web.ui.accent is invalid — using the built-in accent")
			})
			cfg.Web.UI.Accent = ""
		} else {
			cfg.Web.UI.Accent = "#" + strings.ToLower(accent[1:])
		}
	}
	if len(cfg.Server.Domains) == 0 && unresolvedHostname() {
		unresolvedURLWarning.Do(func() {
			fmt.Fprintln(os.Stderr, "config: public hostname unresolved; generated URLs will remain empty until a valid host is available")
		})
	}
	if err := ValidateTracking(&cfg.Server.Tracking); err != nil {
		fmt.Fprintf(os.Stderr, "config: invalid server.tracking settings (%v) — disabling analytics tracking\n", err)
		cfg.Server.Tracking = TrackingConfig{}
	}
	maintenanceInterval, maintenanceIntervalErr := time.ParseDuration(cfg.Server.Maintenance.SelfHealing.RetryInterval)
	if maintenanceIntervalErr != nil || maintenanceInterval <= 0 {
		fmt.Fprintf(os.Stderr, "config: invalid server.maintenance.self_healing.retry_interval %q — defaulting to 30s\n", cfg.Server.Maintenance.SelfHealing.RetryInterval)
		cfg.Server.Maintenance.SelfHealing.RetryInterval = "30s"
	}
	if cfg.Server.Maintenance.SelfHealing.MaxAttempts < 0 {
		fmt.Fprintf(os.Stderr, "config: invalid server.maintenance.self_healing.max_attempts %d — defaulting to unlimited (0)\n", cfg.Server.Maintenance.SelfHealing.MaxAttempts)
		cfg.Server.Maintenance.SelfHealing.MaxAttempts = 0
	}
	if cfg.Server.Maintenance.Cleanup.DiskThreshold < 1 || cfg.Server.Maintenance.Cleanup.DiskThreshold > 100 {
		fmt.Fprintf(os.Stderr, "config: invalid server.maintenance.cleanup.disk_threshold %d — defaulting to 90\n", cfg.Server.Maintenance.Cleanup.DiskThreshold)
		cfg.Server.Maintenance.Cleanup.DiskThreshold = 90
	}
	if cfg.Server.Maintenance.Cleanup.LogRetentionDays < 1 {
		fmt.Fprintf(os.Stderr, "config: invalid server.maintenance.cleanup.log_retention_days %d — defaulting to 7\n", cfg.Server.Maintenance.Cleanup.LogRetentionDays)
		cfg.Server.Maintenance.Cleanup.LogRetentionDays = 7
	}
	if cfg.Server.URLDetection.MinSamples < 1 {
		cfg.Server.URLDetection.MinSamples = 3
	}
	if window, err := time.ParseDuration(cfg.Server.URLDetection.SampleWindow); err != nil || window <= 0 {
		cfg.Server.URLDetection.SampleWindow = "5m"
	}
	cfg.Server.Domains = normalizeDomainEntries(cfg.Server.Domains, strings.EqualFold(cfg.Server.Mode, "development") || strings.EqualFold(cfg.Server.Mode, "debug"), true)
	if trusted, valid := NormalizeTrustedProxyEntries(cfg.Server.TrustedProxies.Additional); !valid {
		fmt.Fprintln(os.Stderr, "config: invalid proxy.trusted — defaulting to an empty list")
		cfg.Server.TrustedProxies.Additional = []string{}
		cfg.Proxy.Trusted = []string{}
	} else {
		cfg.Server.TrustedProxies.Additional = trusted
		cfg.Proxy.Trusted = append([]string(nil), trusted...)
	}
	if header := NormalizeProxyHeader(cfg.Server.TrustedProxies.ClientIPHeader); header == "" {
		fmt.Printf("config: invalid proxy.ip_header %q — defaulting to auto\n", cfg.Server.TrustedProxies.ClientIPHeader)
		cfg.Server.TrustedProxies.ClientIPHeader = "auto"
	} else {
		cfg.Server.TrustedProxies.ClientIPHeader = header
	}
	if cfg.Server.BaseURL == "" {
		cfg.Server.BaseURL = "/"
	} else if baseURL := cleanBaseURL(cfg.Server.BaseURL); baseURL == "" {
		fmt.Printf("config: invalid server.baseurl %q — defaulting to /\n", cfg.Server.BaseURL)
		cfg.Server.BaseURL = "/"
	} else {
		cfg.Server.BaseURL = baseURL
	}
	branch := strings.ToLower(strings.TrimSpace(cfg.Server.Update.Branch))
	switch branch {
	case "", "stable":
		branch = "stable"
	case "beta":
	case "devel", "daily", "rolling", "dev", "development":
		branch = "devel"
	default:
		fmt.Fprintf(os.Stderr, "config: invalid server.update.branch %q — defaulting to stable\n", cfg.Server.Update.Branch)
		branch = "stable"
	}
	cfg.Server.Update.Branch = branch
	if cfg.Server.Update.DeferDays < 0 || cfg.Server.Update.DeferDays > 365 {
		fmt.Fprintf(os.Stderr, "config: invalid server.update.defer_days %d — defaulting to 0\n", cfg.Server.Update.DeferDays)
		cfg.Server.Update.DeferDays = 0
	}
	cfg.Server.Scheduler.UpdateBranch = cfg.Server.Update.Branch
	cfg.Server.Scheduler.UpdateAutoInstall = cfg.Server.Update.AutoInstall
	cfg.Server.Scheduler.UpdateDeferDays = cfg.Server.Update.DeferDays
	cfg.Server.Scheduler.UpdateBuildEpoch = cfg.BuildEpoch
	// Validate mode — unknown values fall back to production.
	// Mode — unknown values fall back to production (AI.md PART 12).
	if cfg.Server.Mode != "production" && cfg.Server.Mode != "development" && cfg.Server.Mode != "debug" {
		fmt.Printf("config: invalid mode %q — defaulting to production\n", cfg.Server.Mode)
		cfg.Server.Mode = "production"
	}

	// Database driver — unknown values fall back to sqlite.
	if driver := normalizeDatabaseDriver(cfg.Server.Database.Driver); driver != "" {
		cfg.Server.Database.Driver = driver
	} else {
		fmt.Printf("config: invalid database driver %q — defaulting to sqlite\n", cfg.Server.Database.Driver)
		cfg.Server.Database.Driver = "sqlite"
	}
	if cfg.Server.Cache.Type == "" {
		cfg.Server.Cache.Type = "memory"
	}
	switch strings.ToLower(cfg.Server.Cache.Type) {
	case "none", "memory", "valkey", "redis":
		cfg.Server.Cache.Type = strings.ToLower(cfg.Server.Cache.Type)
	default:
		fmt.Printf("config: invalid server.cache.type %q — defaulting to memory\n", cfg.Server.Cache.Type)
		cfg.Server.Cache.Type = "memory"
	}
	if cfg.Server.Cache.Port < 0 || cfg.Server.Cache.Port > 65535 {
		fmt.Printf("config: invalid server.cache.port %d — defaulting to 6379\n", cfg.Server.Cache.Port)
		cfg.Server.Cache.Port = 6379
	}
	if cfg.Server.Cache.Port == 0 {
		cfg.Server.Cache.Port = 6379
	}
	if cfg.Server.Cache.PoolSize <= 0 {
		cfg.Server.Cache.PoolSize = 10
	}
	if cfg.Server.Cache.MinIdle < 0 || cfg.Server.Cache.MinIdle > cfg.Server.Cache.PoolSize {
		cfg.Server.Cache.MinIdle = 2
	}
	if cfg.Server.Cache.Timeout == "" {
		cfg.Server.Cache.Timeout = "5s"
	}
	if cfg.Server.Cache.Prefix == "" {
		cfg.Server.Cache.Prefix = "caslink:"
	}
	if cfg.Server.Cache.TTL == "" {
		cfg.Server.Cache.TTL = "1h"
	}
	if cfg.Server.Cache.URL != "" {
		switch strings.ToLower(strings.SplitN(cfg.Server.Cache.URL, ":", 2)[0]) {
		case "valkey", "valkeys":
			cfg.Server.Cache.Type = "valkey"
		case "redis", "rediss":
			cfg.Server.Cache.Type = "redis"
		case "unix":
			cfg.Server.Cache.Type = "valkey"
		}
	}

	// Port — 0 means auto-select; negative or >65535 is invalid.
	if cfg.Server.Port < 0 || cfg.Server.Port > 65535 {
		fmt.Printf("config: invalid port %d — will auto-select from 64000-64999\n", cfg.Server.Port)
		cfg.Server.Port = 0
	}
	if cfg.Server.HTTPSPort < 0 || cfg.Server.HTTPSPort > 65535 || (cfg.Server.HTTPSPort > 0 && cfg.Server.Port == 0) {
		fmt.Printf("config: invalid HTTPS port %d — disabling dual-port listener\n", cfg.Server.HTTPSPort)
		cfg.Server.HTTPSPort = 0
	}

	validateRateLimitConfig(&cfg.RateLimit)

	// Apply fixed absolute lifetimes and per-account idle-timeout defaults.
	if cfg.Server.Session.Admin.CookieName == "" {
		cfg.Server.Session.Admin.CookieName = "admin_session"
	}
	if cfg.Server.Session.Admin.MaxAge <= 0 {
		cfg.Server.Session.Admin.MaxAge = 30 * 24 * 60 * 60
	}
	if cfg.Server.Session.Admin.IdleTimeout <= 0 {
		cfg.Server.Session.Admin.IdleTimeout = 24 * 60 * 60
	}
	if cfg.Server.Session.User.CookieName == "" {
		cfg.Server.Session.User.CookieName = "user_session"
	}
	if cfg.Server.Session.User.MaxAge <= 0 {
		cfg.Server.Session.User.MaxAge = 7 * 24 * 60 * 60
	}
	if cfg.Server.Session.User.IdleTimeout <= 0 {
		cfg.Server.Session.User.IdleTimeout = 24 * 60 * 60
	}
	if cfg.Server.Session.Timeout == "" {
		cfg.Server.Session.Timeout = "24h"
	}
	if cfg.Server.Contact.Admin.Email == "" {
		cfg.Server.Contact.Admin.Email = cfg.Server.Admin.Email
	}
	cfg.Server.Admin.Email = cfg.Server.Contact.Admin.Email

	// Admin path is one lowercase URL segment and must not collide with a
	// public route. Invalid values fall back to the documented default.
	adminPath := cfg.Server.AdminPath
	if adminPath == "" {
		adminPath = cfg.Server.Admin.Path
	}
	if problem := adminPathProblem(adminPath); problem != "" {
		fmt.Printf("config: admin_path %q %s — defaulting to %q\n", adminPath, problem, defaultAdminPath)
		adminPath = defaultAdminPath
	}
	cfg.Server.AdminPath = adminPath
	cfg.Server.Admin.Path = adminPath

	// SameSite session cookie — unknown values fall back to strict.
	switch cfg.Server.Session.SameSite {
	case "strict", "lax", "none", "":
		// OK
	default:
		fmt.Printf("config: session.same_site %q is not valid — defaulting to strict\n",
			cfg.Server.Session.SameSite)
		cfg.Server.Session.SameSite = "strict"
	}

	// Secure session cookie — unknown values fall back to auto.
	switch cfg.Server.Session.Secure {
	case "true", "false", "auto", "":
		// OK
	default:
		fmt.Printf("config: session.secure %q is not valid — defaulting to auto\n",
			cfg.Server.Session.Secure)
		cfg.Server.Session.Secure = "auto"
	}

	// SSL TLS min version — unknown values fall back to TLS1.2.
	switch cfg.Server.SSL.MinVersion {
	case "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3", "":
		// OK
	default:
		fmt.Printf("config: ssl.min_version %q is not valid — defaulting to TLS1.2\n",
			cfg.Server.SSL.MinVersion)
		cfg.Server.SSL.MinVersion = "TLS1.2"
	}

	// Notification-center retention must stay within the documented 1-3650-day range.
	if cfg.Server.Notifications.RetentionDays < 1 || cfg.Server.Notifications.RetentionDays > 3650 {
		fmt.Printf("config: notifications.retention_days %d is invalid — defaulting to 30\n", cfg.Server.Notifications.RetentionDays)
		cfg.Server.Notifications.RetentionDays = 30
	}
	switch cfg.Server.Notifications.WebUI.Position {
	case "top-right", "top-left", "bottom-right", "bottom-left":
	default:
		fmt.Fprintln(os.Stderr, "config: notifications.webui.position is invalid — defaulting to top-right")
		cfg.Server.Notifications.WebUI.Position = "top-right"
	}
	if cfg.Server.Notifications.WebUI.Duration < 0 {
		fmt.Fprintln(os.Stderr, "config: notifications.webui.duration is invalid — defaulting to 3 seconds")
		cfg.Server.Notifications.WebUI.Duration = 3
	}
	if cfg.Server.Notifications.WebUI.WarningDuration < 0 {
		fmt.Fprintln(os.Stderr, "config: notifications.webui.warning_duration is invalid — defaulting to 5 seconds")
		cfg.Server.Notifications.WebUI.WarningDuration = 5
	}
	eventDefaults := defaultNotificationEmailEvents()
	configuredEvents := cfg.Server.Notifications.Email.Events
	cfg.Server.Notifications.Email.Events = make(map[string]bool, len(eventDefaults))
	for event, defaultEnabled := range eventDefaults {
		if configured, ok := configuredEvents[event]; ok {
			cfg.Server.Notifications.Email.Events[event] = configured
		} else {
			cfg.Server.Notifications.Email.Events[event] = defaultEnabled
		}
	}

	// SMTP port — must be 1-65535 when host is configured.
	if cfg.Server.Notifications.Email.SMTP.Host != "" {
		if cfg.Server.Notifications.Email.SMTP.Port <= 0 || cfg.Server.Notifications.Email.SMTP.Port > 65535 {
			fmt.Printf("config: notifications.email.smtp.port %d is invalid — defaulting to 587\n",
				cfg.Server.Notifications.Email.SMTP.Port)
			cfg.Server.Notifications.Email.SMTP.Port = 587
		}
	}
	if mode := strings.ToLower(strings.TrimSpace(cfg.Server.Notifications.Email.SMTP.TLS)); mode != "auto" && mode != "starttls" && mode != "tls" && mode != "none" {
		fmt.Printf("config: notifications.email.smtp.tls %q is invalid — defaulting to auto\n", cfg.Server.Notifications.Email.SMTP.TLS)
		cfg.Server.Notifications.Email.SMTP.TLS = "auto"
	} else if mode == "" {
		cfg.Server.Notifications.Email.SMTP.TLS = "auto"
	} else {
		cfg.Server.Notifications.Email.SMTP.TLS = mode
	}

	// Caslink URL lengths — sanity check.
	if cfg.Caslink.URL.MinRandomLength < 3 {
		fmt.Printf("config: caslink.url.min_random_length %d is too short (min 3) — defaulting to 6\n",
			cfg.Caslink.URL.MinRandomLength)
		cfg.Caslink.URL.MinRandomLength = 6
	}
	if cfg.Caslink.URL.MaxCustomLength < cfg.Caslink.URL.MinRandomLength {
		fmt.Printf("config: caslink.url.max_custom_length %d < min_random_length — defaulting to 50\n",
			cfg.Caslink.URL.MaxCustomLength)
		cfg.Caslink.URL.MaxCustomLength = 50
	}

	// I2P settings use bounded defaults; invalid config never prevents startup.
	if cfg.Server.Tor.StartupTimeout < 10 || cfg.Server.Tor.StartupTimeout > 300 {
		fmt.Fprintf(os.Stderr, "config: invalid server.tor.startup_timeout %d — defaulting to 60\n", cfg.Server.Tor.StartupTimeout)
		cfg.Server.Tor.StartupTimeout = 60
	}
	// Analytics retention — -1 means unlimited; 0 is invalid.
	if cfg.Caslink.Analytics.RetentionDays == 0 {
		fmt.Printf("config: caslink.analytics.retention_days is 0 — defaulting to 365 (use -1 for unlimited)\n")
		cfg.Caslink.Analytics.RetentionDays = 365
	}

	return nil
}

// ValidAuditLogFilename reports whether name satisfies the PART 8 audit-file name rule.
func ValidAuditLogFilename(name string) bool {
	if len(name) < 1 || len(name) > 64 {
		return false
	}
	isAlphaNumeric := func(char byte) bool {
		return (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9')
	}
	if !isAlphaNumeric(name[0]) {
		return false
	}
	for index := 1; index < len(name); index++ {
		char := name[index]
		if isAlphaNumeric(char) || char == '.' || char == '_' || char == '-' {
			continue
		}
		return false
	}
	return true
}

func validateSecurityData(data *DataConfig) {
	defaultConfig := DefaultConfig().Data
	parsed, err := url.Parse(strings.TrimSpace(data.CVE.Source))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		fmt.Fprintln(os.Stderr, "config: data.cve.source is invalid — defaulting to NVD")
		data.CVE.Source = defaultConfig.CVE.Source
	}
	trivySource := strings.TrimSpace(data.Trivy.Source)
	trimmed := strings.TrimPrefix(strings.TrimPrefix(trivySource, "https://"), "oci://")
	tagColon := strings.LastIndex(trimmed, ":")
	if tagColon <= strings.LastIndex(trimmed, "/") || tagColon == len(trimmed)-1 || strings.ContainsAny(trivySource, " \t\r\n") {
		fmt.Fprintln(os.Stderr, "config: data.trivy.source is invalid — defaulting to the Trivy DB registry")
		data.Trivy.Source = defaultConfig.Trivy.Source
	}
}

func validPublicOrigin(value string) bool {
	u, err := url.Parse(value)
	if err != nil || !u.IsAbs() || u.Hostname() == "" || u.User != nil || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	private := host == "localhost"
	if address, err := netip.ParseAddr(host); err == nil {
		private = address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast()
		if !private {
			return false
		}
	} else if host != "localhost" && !strings.HasSuffix(host, ".onion") && !strings.HasSuffix(host, ".i2p") && !IsValidHost(host, false, "caslink") {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	return u.Scheme == "http" && (private || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p"))
}

// IsValidPublicOrigin validates server.public_origin under AI.md PART 8.
func IsValidPublicOrigin(value string) bool { return validPublicOrigin(value) }

func validateRateLimitConfig(policy *RateLimitConfig) {
	defaults := defaultRateLimitConfig()
	validate := func(name string, value *RateLimitClass, fallback RateLimitClass) {
		if value.Requests <= 0 || value.Requests > MaxRateLimitRequests || value.Window <= 0 || value.Window > MaxRateLimitWindow {
			fmt.Fprintf(os.Stderr, "config: limit.%s must have positive requests and window; using defaults\n", name)
			*value = fallback
		}
	}
	validate("read", &policy.Read, defaults.Read)
	validate("write", &policy.Write, defaults.Write)
	validate("health", &policy.Health, defaults.Health)
	validate("strict", &policy.Strict, defaults.Strict)
	validate("file_upload", &policy.FileUpload, defaults.FileUpload)
	if policy.AuthFailures.Requests <= 0 || policy.AuthFailures.Requests > MaxRateLimitRequests || policy.AuthFailures.Window <= 0 || policy.AuthFailures.Window > MaxRateLimitWindow ||
		policy.AuthFailures.PrefixRequests <= 0 || policy.AuthFailures.PrefixRequests > MaxRateLimitRequests || policy.AuthFailures.GlobalRequests <= 0 || policy.AuthFailures.GlobalRequests > MaxRateLimitRequests {
		fmt.Fprintln(os.Stderr, "config: limit.auth_failures has a non-positive value; using defaults")
		policy.AuthFailures = defaults.AuthFailures
	}
	if policy.GlobalBurst <= 0 || policy.GlobalBurst > MaxRateLimitRequests {
		fmt.Fprintln(os.Stderr, "config: limit.global_burst must be positive; using default")
		policy.GlobalBurst = defaults.GlobalBurst
	}
}

func validateTokenPolicy(policy *TokenPolicyConfig) {
	if strings.TrimSpace(policy.DefaultExpiry) == "" {
		policy.DefaultExpiry = "0"
	}
	if strings.TrimSpace(policy.MaxExpiry) == "" {
		policy.MaxExpiry = "365d"
	}
	if strings.TrimSpace(policy.RotationReminder) == "" {
		policy.RotationReminder = "90d"
	}
	defaultExpiry, defaultErr := ParseTokenPolicyDuration(policy.DefaultExpiry, true)
	maxExpiry, maxErr := ParseTokenPolicyDuration(policy.MaxExpiry, false)
	_, reminderErr := ParseTokenPolicyDuration(policy.RotationReminder, false)
	if defaultErr != nil {
		fmt.Fprintf(os.Stderr, "config: invalid security.tokens.default_expiry %q — defaulting to 0\n", policy.DefaultExpiry)
		policy.DefaultExpiry = "0"
		defaultExpiry = 0
	}
	if maxErr != nil {
		fmt.Fprintf(os.Stderr, "config: invalid security.tokens.max_expiry %q — defaulting to 365d\n", policy.MaxExpiry)
		policy.MaxExpiry = "365d"
		maxExpiry = 365 * 24 * time.Hour
	}
	if reminderErr != nil {
		fmt.Fprintf(os.Stderr, "config: invalid security.tokens.rotation_reminder %q — defaulting to 90d\n", policy.RotationReminder)
		policy.RotationReminder = "90d"
	}
	if defaultExpiry > maxExpiry {
		fmt.Fprintln(os.Stderr, "config: security.tokens.default_expiry exceeds max_expiry — defaulting to 0")
		policy.DefaultExpiry = "0"
	}
}

func validAuditRotate(value string) bool {
	return validLogRotate(value)
}

func validLogRotate(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "never" {
		return true
	}
	if value == "" {
		return false
	}
	parts := strings.Split(value, ",")
	if len(parts) > 2 {
		return false
	}
	periods := 0
	sizes := 0
	for _, part := range parts {
		part = strings.TrimSpace(part)
		switch part {
		case "daily", "weekly", "monthly", "yearly":
			periods++
			continue
		}
		unit := ""
		if strings.HasSuffix(part, "mb") {
			unit, part = "mb", strings.TrimSuffix(part, "mb")
		} else if strings.HasSuffix(part, "gb") {
			unit, part = "gb", strings.TrimSuffix(part, "gb")
		}
		amount, err := strconv.Atoi(part)
		if unit == "" || err != nil || amount < 1 {
			return false
		}
		sizes++
	}
	return len(parts) == 1 && periods+sizes == 1 || len(parts) == 2 && periods == 1 && sizes == 1
}

func validAuditKeep(value string) bool {
	return validLogKeep(value)
}

func validLogKeep(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "none" || value == "forever" {
		return true
	}
	for _, suffix := range []string{"d", "w", "m"} {
		if strings.HasSuffix(value, suffix) {
			value = strings.TrimSuffix(value, suffix)
			break
		}
	}
	amount, err := strconv.Atoi(value)
	return err == nil && amount > 0
}

func validLogFileName(name string) bool {
	if len(name) < 1 || len(name) > 64 || filepath.Base(name) != name {
		return false
	}
	isAlphaNumeric := func(char byte) bool {
		return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9'
	}
	if !isAlphaNumeric(name[0]) {
		return false
	}
	for index := 1; index < len(name); index++ {
		char := name[index]
		if !isAlphaNumeric(char) && char != '.' && char != '_' && char != '-' {
			return false
		}
	}
	return true
}

func parseRestoreSize(value string) (int64, error) {
	value = strings.TrimSpace(strings.ToUpper(value))
	if value == "" {
		return 0, fmt.Errorf("size is empty")
	}
	multiplier := int64(1)
	for suffix, unit := range map[string]int64{"KB": 1 << 10, "MB": 1 << 20, "GB": 1 << 30, "TB": 1 << 40} {
		if strings.HasSuffix(value, suffix) {
			multiplier = unit
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix))
			break
		}
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 || n > int64(^uint64(0)>>1)/multiplier {
		return 0, fmt.Errorf("invalid positive size")
	}
	return n * multiplier, nil
}

// Load parses process arguments and environment variables and resolves runtime paths.
// It intentionally does not read server.yml, server.d, or secrets.yml; app startup
// loads those files after performing the privileged startup steps from PART 8.
func Load(args []string) (ServerConfig, error) {
	commandLine := flag.NewFlagSet("caslink", flag.ContinueOnError)
	commandLine.SetOutput(io.Discard)
	var cli ServerCLI
	var configDir, dataDir, cacheDir, backupDir, logDir, pidFile string
	commandLine.BoolVar(&cli.ShowHelp, "h", false, "Show help")
	commandLine.BoolVar(&cli.ShowVersion, "v", false, "Show version")
	commandLine.BoolVar(&cli.ShowHelp, "help", false, "Show help")
	commandLine.BoolVar(&cli.ShowVersion, "version", false, "Show version")
	commandLine.StringVar(&cli.AppMode, "mode", "", "Application mode (production|development|debug)")
	commandLine.StringVar(&configDir, "config", "", "Configuration directory")
	commandLine.StringVar(&dataDir, "data", "", "Data directory")
	commandLine.StringVar(&cacheDir, "cache", "", "Cache directory")
	commandLine.StringVar(&backupDir, "backup", "", "Backup directory")
	commandLine.StringVar(&logDir, "log", "", "Log directory")
	commandLine.StringVar(&pidFile, "pid", "", "PID file path")
	commandLine.StringVar(&cli.ListenAddress, "address", "", "Listen address")
	commandLine.StringVar(&cli.ListenPort, "port", "", "Listen port or HTTP,HTTPS ports")
	commandLine.StringVar(&cli.BaseURL, "baseurl", "", "URL path prefix")
	commandLine.StringVar(&cli.ColorMode, "color", "auto", "Color output: auto|yes|no")
	commandLine.StringVar(&cli.Language, "lang", "en", "Language/locale code")
	commandLine.StringVar(&cli.ShellCommand, "shell", "", "Shell integration command")
	commandLine.BoolVar(&cli.ShowStatus, "status", false, "Show server status and health")
	commandLine.StringVar(&cli.ServiceCommand, "service", "", "Service command")
	commandLine.BoolVar(&cli.Daemonize, "daemon", false, "Daemonize the server")
	commandLine.BoolVar(&cli.Debug, "debug", false, "Enable debug mode")
	commandLine.BoolVar(&cli.I2PEnabled, "i2p", false, "Enable the optional I2P eepsite")
	commandLine.StringVar(&cli.MaintenanceCommand, "maintenance", "", "Maintenance command")
	commandLine.StringVar(&cli.UpdateCommand, "update", "", "Update command")
	if err := commandLine.Parse(args); err != nil {
		return ServerConfig{}, err
	}
	debugFlagSet := false
	commandLine.Visit(func(parsed *flag.Flag) {
		if parsed.Name == "i2p" {
			cli.I2PSet = true
		}
		if parsed.Name == "debug" {
			debugFlagSet = true
			cli.DebugSet = true
		}
		if parsed.Name == "color" {
			cli.ColorFlagSet = true
		}
	})
	cli.BinaryName = filepath.Base(os.Args[0])
	cli.Args = commandLine.Args()
	if cli.AppMode == "" {
		for _, name := range []string{"MODE"} {
			if value := strings.TrimSpace(os.Getenv(name)); value != "" {
				cli.AppMode = value
				break
			}
		}
	}
	if cli.ListenAddress == "" {
		cli.ListenAddress = strings.TrimSpace(os.Getenv("LISTEN"))
	}
	if cli.ListenPort == "" {
		cli.ListenPort = strings.TrimSpace(os.Getenv("PORT"))
	}
	if !debugFlagSet && strings.TrimSpace(os.Getenv("DEBUG")) != "" {
		cli.DebugSet = true
		cli.Debug = IsTruthy(os.Getenv("DEBUG"))
	}
	if !cli.DebugSet && strings.EqualFold(strings.TrimSpace(cli.AppMode), "debug") {
		cli.Debug = true
	}
	if !cli.ColorFlagSet {
		if value := strings.TrimSpace(os.Getenv("CASLINK_OUTPUT_COLOR")); value != "" {
			cli.ColorMode = value
		} else if os.Getenv("NO_COLOR") != "" {
			cli.ColorMode = "no"
		}
	}
	if cli.ColorMode != "auto" && cli.ColorMode != "yes" && cli.ColorMode != "no" {
		return ServerConfig{}, fmt.Errorf("invalid --color value %q; expected auto, yes, or no", cli.ColorMode)
	}
	defaults := paths.GetDefaultPaths("webappsgo", "caslink")
	configDir, configSource := resolveDirectory(configDir, os.Getenv("CONFIG_DIR"), "", defaults.Config)
	directoryValues := make(map[string]string)
	if !cli.ShowHelp && !cli.ShowVersion {
		if err := ensurePrivateConfigSources(configDir); err != nil {
			return ServerConfig{}, err
		}
		directoryValues = configuredDirectoryValues(configDir)
	}
	dataDir, dataSource := resolveDirectory(dataDir, os.Getenv("DATA_DIR"), directoryValues["data.dir"], defaults.Data)
	cacheDir, cacheSource := resolveDirectory(cacheDir, os.Getenv("CACHE_DIR"), directoryValues["cache.dir"], defaults.Cache)
	logDir, logSource := resolveDirectory(logDir, os.Getenv("LOG_DIR"), directoryValues["log.dir"], defaults.Log)
	backupDefault := paths.GetDefaultBackupDir(paths.ExpandPath(dataDir))
	backupDir, backupSource := resolveDirectory(backupDir, os.Getenv("BACKUP_DIR"), directoryValues["backup.dir"], backupDefault)
	pidFile, _ = resolveDirectory(pidFile, os.Getenv("PID_FILE"), "", defaults.PID)
	databaseSource := "data"
	if strings.TrimSpace(os.Getenv("DATABASE_DIR")) != "" {
		databaseSource = "env"
	}
	resolvedPaths := ServerPaths{
		Config:         paths.ExpandPath(configDir),
		Data:           paths.ExpandPath(dataDir),
		Cache:          paths.ExpandPath(cacheDir),
		Backup:         paths.ExpandPath(backupDir),
		Log:            paths.ExpandPath(logDir),
		PID:            paths.ExpandPath(pidFile),
		Database:       paths.GetDatabaseDir(paths.ExpandPath(dataDir)),
		ConfigSource:   configSource,
		DataSource:     dataSource,
		CacheSource:    cacheSource,
		BackupSource:   backupSource,
		LogSource:      logSource,
		DatabaseSource: databaseSource,
	}
	serverConfig := *DefaultConfig()
	serverConfig.CLI = cli
	serverConfig.Paths = resolvedPaths
	return serverConfig, nil
}

func resolveDirectory(flagValue, environmentValue, configValue, defaultValue string) (string, string) {
	if value := strings.TrimSpace(flagValue); value != "" {
		return value, "flag"
	}
	if value := strings.TrimSpace(environmentValue); value != "" {
		return value, "env"
	}
	if value := strings.TrimSpace(configValue); value != "" {
		return value, "config"
	}
	return defaultValue, "default"
}

func configuredDirectoryValues(configDir string) map[string]string {
	values := make(map[string]string)
	files := append([]string{filepath.Join(configDir, "server.yml")}, loadDropInFiles(configDir)...)
	for _, file := range files {
		layer, _, _, ok := loadConfigLayer(file, true)
		if !ok {
			continue
		}
		for _, key := range []string{"data.dir", "cache.dir", "log.dir", "backup.dir"} {
			value, found := configPathValue(layer, key)
			if !found {
				continue
			}
			path, ok := value.(string)
			if ok && strings.TrimSpace(path) != "" {
				values[key] = strings.TrimSpace(path)
			}
		}
	}
	return values
}

func ensurePrivateConfigSources(configDir string) error {
	if configDir == "" {
		return nil
	}
	if err := ensurePrivateConfigPath(filepath.Join(configDir, "server.yml"), false); err != nil {
		return err
	}
	if err := ensurePrivateConfigPath(filepath.Join(configDir, "secrets.yml"), false); err != nil {
		return err
	}
	dropInDir := filepath.Join(configDir, "server.d")
	dropInInfo, err := os.Stat(dropInDir)
	if errors.Is(err, os.ErrNotExist) {
		dropInDir = filepath.Join(configDir, "yaml.d")
		dropInInfo, err = os.Stat(dropInDir)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	if err != nil {
		return fmt.Errorf("inspect private configuration directory %s: %w", dropInDir, err)
	}
	if !dropInInfo.IsDir() {
		return fmt.Errorf("private configuration path %s is not a directory", dropInDir)
	}
	if err := ensurePrivateConfigPath(dropInDir, false); err != nil {
		return err
	}
	entries, err := os.ReadDir(dropInDir)
	if err != nil {
		return fmt.Errorf("read private configuration directory %s: %w", dropInDir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		path := filepath.Join(dropInDir, name)
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) || err == nil && !info.Mode().IsRegular() {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect private drop-in %s: %w", path, err)
		}
		if err := ensurePrivateConfigPath(path, entry.Type()&os.ModeSymlink != 0); err != nil {
			return err
		}
	}
	return nil
}

func ensurePrivateConfigPath(path string, readOnlySymlink bool) error {
	linkInfo, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect private configuration path %s: %w", path, err)
	}
	info := linkInfo
	if linkInfo.Mode()&os.ModeSymlink != 0 {
		info, err = os.Stat(path)
		if err != nil {
			return fmt.Errorf("resolve private configuration path %s: %w", path, err)
		}
	}
	if info.IsDir() {
		if readOnlySymlink {
			return fmt.Errorf("drop-in %s is a symlink to a directory", path)
		}
		if info.Mode().Perm() == 0700 {
			return nil
		}
		if err := os.Chmod(path, 0700); err != nil {
			if info.Mode().Perm()&0077 != 0 {
				return fmt.Errorf("private configuration directory %s has mode %04o and cannot be protected: %w", path, info.Mode().Perm(), err)
			}
			warnPrivateConfigPath(path)
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("private configuration file %s is not regular (mode %s)", path, info.Mode())
	}
	if readOnlySymlink {
		if info.Mode().Perm()&0077 != 0 {
			return fmt.Errorf("symlinked drop-in %s has non-private target mode %04o", path, info.Mode().Perm())
		}
		warnPrivateConfigPath(path)
		return nil
	}
	if info.Mode().Perm() == 0600 {
		return nil
	}
	if err := os.Chmod(path, 0600); err != nil {
		if info.Mode().Perm()&0077 != 0 {
			return fmt.Errorf("private configuration file %s has mode %04o and cannot be protected: %w", path, info.Mode().Perm(), err)
		}
		warnPrivateConfigPath(path)
	}
	return nil
}

func warnPrivateConfigPath(path string) {
	if _, warned := privateConfigWarnings.LoadOrStore(path, struct{}{}); !warned {
		fmt.Fprintf(os.Stderr, "config: using private read-only configuration path %s\n", path)
	}
}

// ResolveServerPathsForReload re-resolves file-controlled paths while keeping
// startup flag and environment overrides fixed for the lifetime of the process.
func ResolveServerPathsForReload(configDir string, current ServerPaths) ServerPaths {
	defaults := paths.GetDefaultPaths("webappsgo", "caslink")
	configured := configuredDirectoryValues(configDir)
	updated := current
	if current.DataSource != "flag" && current.DataSource != "env" {
		data, source := resolveDirectory("", "", configured["data.dir"], defaults.Data)
		updated.Data, updated.DataSource = paths.ExpandPath(data), source
	}
	if current.CacheSource != "flag" && current.CacheSource != "env" {
		cache, source := resolveDirectory("", "", configured["cache.dir"], defaults.Cache)
		updated.Cache, updated.CacheSource = paths.ExpandPath(cache), source
	}
	if current.LogSource != "flag" && current.LogSource != "env" {
		logDir, source := resolveDirectory("", "", configured["log.dir"], defaults.Log)
		updated.Log, updated.LogSource = paths.ExpandPath(logDir), source
	}
	if current.BackupSource != "flag" && current.BackupSource != "env" {
		backupDefault := paths.GetDefaultBackupDir(updated.Data)
		backupDir, source := resolveDirectory("", "", configured["backup.dir"], backupDefault)
		updated.Backup, updated.BackupSource = paths.ExpandPath(backupDir), source
	}
	if current.DatabaseSource != "env" {
		updated.Database = paths.GetDatabaseDir(updated.Data)
		updated.DatabaseSource = "data"
	}
	return updated
}
