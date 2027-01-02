package config

import (
	"encoding/json"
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
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/common/langreg"
	"github.com/webappsgo/caslink/src/paths"
)

var loadedConfigFiles sync.Map
var unresolvedURLWarning sync.Once
var invalidAccentWarning sync.Once
var libSQLCAWarning sync.Once
var symlinkDropInWarnings sync.Map
var privateConfigWarnings sync.Map
var hstsMaxAgeWarning sync.Once
var unresolvedContactFQDNInfo sync.Once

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
	Data          DataConfig              `yaml:"data"`
	CacheDir      *CacheDirectoryConfig   `yaml:"cache,omitempty"`
	Healthz       HealthzConfig           `yaml:"healthz"`
	Notify        OperationalNotifyConfig `yaml:"notify"`
	Database      DatabaseConfig          `yaml:"db" json:"-"`
	Cache         CacheConfig             `yaml:"-" json:"-"`
	Scheduler     SchedulerConfig         `yaml:"scheduler" json:"-"`
	Logs          LogsConfig              `yaml:"logging"`
	SSL           SSLConfig               `yaml:"ssl,omitempty" json:"-"`
	Server        ServerSettings          `yaml:"server"`
	Web           WebConfig               `yaml:"web"`
	Branding      BrandingConfig          `yaml:"branding"`
	Announcements AnnouncementsConfig     `yaml:"announcements"`
	Session       SessionConfig           `yaml:"session"`
	Contact       ContactConfig           `yaml:"contact"`
	Auth          AuthConfig              `yaml:"auth"`
	Org           OrganizationsConfig     `yaml:"org"`
	Restore       RestoreConfig           `yaml:"restore"`
	Compression   CompressionConfig       `yaml:"compression"`
	Metric        MetricsConfig           `yaml:"metric"`
	MFA           MFAConfig               `yaml:"mfa"`
	RateLimit     RateLimitConfig         `yaml:"limit"`
	Security      SecurityConfig          `yaml:"security" json:"-"`
	Proxy         ProxyConfig             `yaml:"proxy"`
	User          UserConfig              `yaml:"user"`
	Backup        BackupConfig            `yaml:"backup"`
	Update        UpdateConfig            `yaml:"update"`
	GeoIP         GeoIPConfig             `yaml:"geoip"`
	Privacy       PrivacyConfig           `yaml:"privacy"`
	Compliance    ComplianceConfig        `yaml:"compliance"`
	Analytics     TrackingConfig          `yaml:"analytics"`
	Maps          MapsConfig              `yaml:"maps"`
	SEO           SEOConfig               `yaml:"seo"`
	Page          PagesConfig             `yaml:"page"`
	I18n          I18nConfig              `yaml:"i18n"`
	Domains       DomainsConfig           `yaml:"domains"`
	Cluster       ClusterConfig           `yaml:"cluster"`
	Builds        BuildsConfig            `yaml:"builds"`
	Caslink       CaslinkConfig           `yaml:"caslink"`
	Output        OutputConfig            `yaml:"terminal"`
	Client        ClientConfig            `yaml:"cli"`
	Tor           TorConfig               `yaml:"tor"`
	I2P           I2PConfig               `yaml:"i2p"`
	CLI           ServerCLI               `yaml:"-" json:"-"`
	Paths         ServerPaths             `yaml:"-" json:"-"`
	Version       string                  `yaml:"-" json:"-"`
	CommitID      string                  `yaml:"-" json:"-"`
	BuildEpoch    string                  `yaml:"-" json:"-"`
	OfficialSite  string                  `yaml:"-" json:"-"`
}

type OperationalNotifyConfig struct {
	DiskLow       DiskLowNotifyConfig       `yaml:"disk_low"`
	DatabaseError DatabaseErrorNotifyConfig `yaml:"database_error"`
	WebUI         WebUIConfig               `yaml:"webui"`
	Email         EmailConfig               `yaml:"email"`
}

type DatabaseErrorNotifyConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Failures int    `yaml:"failures"`
	Repeat   string `yaml:"repeat"`
}

type DiskLowNotifyConfig struct {
	Threshold        int    `yaml:"threshold"`
	Enabled          bool   `yaml:"-"`
	ThresholdPercent int    `yaml:"-"`
	Repeat           string `yaml:"-"`
}

func (cfg *DiskLowNotifyConfig) UnmarshalYAML(node *yaml.Node) error {
	var value struct {
		Threshold int `yaml:"threshold"`
	}
	if err := node.Decode(&value); err != nil {
		return err
	}
	cfg.Threshold = value.Threshold
	cfg.Enabled = value.Threshold > 0
	cfg.ThresholdPercent = value.Threshold
	if cfg.Repeat == "" {
		cfg.Repeat = "24h"
	}
	return nil
}

func (cfg DiskLowNotifyConfig) MarshalYAML() (any, error) {
	threshold := cfg.Threshold
	if cfg.Enabled {
		threshold = cfg.ThresholdPercent
	}
	if threshold < 0 || threshold > 100 {
		threshold = 0
	}
	return struct {
		Threshold int `yaml:"threshold"`
	}{Threshold: threshold}, nil
}

func (cfg *ServerConfig) UnmarshalYAML(node *yaml.Node) error {
	type plainServerConfig ServerConfig
	decoded := plainServerConfig(*cfg)
	decoded.Scheduler = decoded.Server.Scheduler
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	decoded.Server.Notifications.Email = decoded.Notify.Email
	decoded.Server.Notifications.WebUI = decoded.Notify.WebUI
	decoded.Server.Tor = decoded.Tor
	decoded.Server.I2P = decoded.I2P
	decoded.Server.Branding = decoded.Branding
	decoded.Server.Contact = decoded.Contact
	decoded.Server.Session = decoded.Session
	decoded.Server.Auth = decoded.Auth
	decoded.Server.Orgs = decoded.Org
	decoded.Server.Restore = decoded.Restore
	decoded.Server.Compression = decoded.Compression
	decoded.Server.Metrics = decoded.Metric
	decoded.MFA.Enabled = decoded.MFA.AdminRequired || decoded.MFA.UserRequired
	decoded.Server.Security.MFA = decoded.MFA
	decoded.Security.MFA = decoded.MFA
	decoded.Server.Backup = decoded.Backup
	decoded.Server.Update = decoded.Update
	decoded.Server.GeoIP = decoded.GeoIP
	decoded.Server.Privacy = decoded.Privacy
	decoded.Server.Compliance = decoded.Compliance
	decoded.Server.Tracking = decoded.Analytics
	decoded.Server.SEO = decoded.SEO
	decoded.Server.Pages = decoded.Page
	decoded.Server.I18n = decoded.I18n
	decoded.Server.Cluster = decoded.Cluster
	decoded.Server.Database = decoded.Database
	decoded.Server.Cache = decoded.Database.Cache
	decoded.Server.SSL = decoded.SSL
	decoded.Server.Security = decoded.Security
	decoded.Server.CSRF = decoded.Web.CSRF
	decoded.Server.TrustedProxies = decoded.Proxy.trustedProxiesConfig()
	*cfg = ServerConfig(decoded)
	cfg.Server.Scheduler = cfg.Scheduler
	cfg.Server.Users = UsersConfig{
		Registration:  cfg.User.Registration,
		ReservedNames: append([]string(nil), cfg.User.ReservedNames...),
		Roles:         cfg.User.Roles,
		Profile:       cfg.User.Profile,
	}
	return nil
}

func (cfg ServerConfig) MarshalYAML() (any, error) {
	type plainServerConfig ServerConfig
	encoded := plainServerConfig(cfg)
	encoded.Notify.Email = cfg.Server.Notifications.Email
	encoded.Notify.WebUI = cfg.Server.Notifications.WebUI
	encoded.Tor = cfg.Server.Tor
	encoded.I2P = cfg.Server.I2P
	encoded.Branding = cfg.Server.Branding
	encoded.Contact = cfg.Server.Contact
	encoded.Session = cfg.Server.Session
	encoded.Auth = cfg.Server.Auth
	encoded.Org = cfg.Server.Orgs
	encoded.Restore = cfg.Server.Restore
	encoded.Compression = cfg.Server.Compression
	encoded.Metric = cfg.Server.Metrics
	encoded.MFA = cfg.Server.Security.MFA
	encoded.Backup = cfg.Server.Backup
	encoded.Backup.Encryption.Password = ""
	encoded.Update = cfg.Server.Update
	encoded.GeoIP = cfg.Server.GeoIP
	encoded.Privacy = cfg.Server.Privacy
	encoded.Compliance = cfg.Server.Compliance
	encoded.Analytics = cfg.Server.Tracking
	encoded.SEO = cfg.Server.SEO
	encoded.Page = cfg.Server.Pages
	encoded.Page.Contact.CaptchaSettings.SecretKey = ""
	encoded.Page.Contact.CaptchaSecretKey = ""
	encoded.I18n = cfg.Server.I18n
	encoded.Cluster = cfg.Server.Cluster
	encoded.Announcements = cfg.Announcements
	encoded.Database = cfg.Server.Database
	encoded.Database.Cache = cfg.Server.Cache
	encoded.Cache = CacheConfig{}
	encoded.Scheduler = cfg.Server.Scheduler
	encoded.SSL = cfg.Server.SSL
	encoded.SSL.LetsEncrypt.DNS.Credentials = nil
	encoded.Server.SSL = SSLConfig{}
	encoded.Server.Cache = CacheConfig{}
	encoded.Security = cfg.Server.Security
	encoded.Security.MFA = MFAConfig{}
	encoded.Security.EncryptionKey = ""
	encoded.Security.EncryptionKeyVersion = 0
	encoded.Security.EncryptionKeyRotatedAt = ""
	encoded.Proxy = ProxyConfigFromTrustedProxies(cfg.Server.TrustedProxies)
	encoded.Server.Security = SecurityConfig{}
	encoded.Server.Branding = BrandingConfig{}
	encoded.Server.Contact = ContactConfig{}
	encoded.Server.Session = SessionConfig{}
	encoded.Server.Auth = AuthConfig{}
	encoded.Server.Orgs = OrganizationsConfig{}
	encoded.Server.Restore = RestoreConfig{}
	encoded.Server.Compression = CompressionConfig{}
	encoded.Server.Metrics = MetricsConfig{}
	encoded.Server.Backup = BackupConfig{}
	encoded.Server.Update = UpdateConfig{}
	encoded.Server.GeoIP = GeoIPConfig{}
	encoded.Server.Privacy = PrivacyConfig{}
	encoded.Server.Compliance = ComplianceConfig{}
	encoded.Server.Tracking = TrackingConfig{}
	encoded.Server.SEO = SEOConfig{}
	encoded.Server.Pages = PagesConfig{}
	encoded.Server.I18n = I18nConfig{}
	encoded.Server.Cluster = ClusterConfig{}
	encoded.Web.CSRF = cfg.Server.CSRF
	encoded.Server.CSRF = CSRFConfig{}
	return encoded, nil
}

// DataConfig controls external data sets stored beneath {data_dir}/security.
type DataConfig struct {
	Dir   string          `yaml:"dir"`
	CVE   CVEDataConfig   `yaml:"nvd"`
	Trivy TrivyDataConfig `yaml:"trivy"`
}

type CacheDirectoryConfig struct {
	Dir string `yaml:"dir"`
}

// CVEDataConfig configures the NVD JSON 2.0 data feeds.
type CVEDataConfig struct {
	Source string `yaml:"url"`
}

// TrivyDataConfig configures the optional Trivy OCI database.
type TrivyDataConfig struct {
	Enabled bool   `yaml:"enabled"`
	Source  string `yaml:"url"`
}

// OutputConfig contains explicit terminal display preferences for the server.
type OutputConfig struct {
	Color string `yaml:"color"`
	Emoji *bool  `yaml:"emoji,omitempty"`
}

type BuildsConfig struct {
	EgressProxy      string `yaml:"egress_proxy"`
	EgressProxyToken string `yaml:"egress_proxy_token"`
}

type DomainsConfig struct {
	MaxPerUser      int      `yaml:"max_per_user"`
	MaxPerOrg       int      `yaml:"max_per_org"`
	AllowApex       bool     `yaml:"allow_apex"`
	AllowWildcard   bool     `yaml:"allow_wildcard"`
	Reserved        []string `yaml:"reserved"`
	BlockedPatterns []string `yaml:"blocked_patterns"`
}

type MapsConfig struct {
	Provider    string `yaml:"provider"`
	TileURL     string `yaml:"tile_url"`
	Attribution string `yaml:"attribution"`
	Proxy       bool   `yaml:"proxy"`
	GeocoderURL string `yaml:"geocoder_url"`
}

// ServerSettings holds the settings stored under the server YAML section.
type ServerSettings struct {
	SpecVersion    string               `yaml:"spec_version,omitempty"`
	Port           int                  `yaml:"port"`
	HTTPSPort      int                  `yaml:"-" json:"-"`
	ListenPort     int                  `yaml:"-" json:"-"`
	TLSListenPort  int                  `yaml:"-" json:"-"`
	Address        string               `yaml:"address"`
	Mode           string               `yaml:"mode"`
	FQDN           string               `yaml:"-" json:"-"`
	Domains        []string             `yaml:"-" json:"-"`
	BaseURL        string               `yaml:"base_path"`
	URLDetection   URLDetectionConfig   `yaml:"-" json:"-"`
	PublicOrigin   string               `yaml:"public_origin"`
	APIVersion     string               `yaml:"api_version"`
	AdminPath      string               `yaml:"admin_path"`
	Daemonize      bool                 `yaml:"daemonize"`
	PIDFile        bool                 `yaml:"pid_file"`
	Maintenance    MaintenanceConfig    `yaml:"-" json:"-"`
	Branding       BrandingConfig       `yaml:"-" json:"-"`
	SEO            SEOConfig            `yaml:"-" json:"-"`
	Contact        ContactConfig        `yaml:"-" json:"-"`
	SSL            SSLConfig            `yaml:"-"`
	Database       DatabaseConfig       `yaml:"-"`
	Cache          CacheConfig          `yaml:"-"`
	Limits         LimitsConfig         `yaml:"-" json:"-"`
	Compression    CompressionConfig    `yaml:"-" json:"-"`
	TrustedProxies TrustedProxiesConfig `yaml:"-"`
	Session        SessionConfig        `yaml:"-" json:"-"`
	CSRF           CSRFConfig           `yaml:"-" json:"-"`
	I18n           I18nConfig           `yaml:"-" json:"-"`
	Tracking       TrackingConfig       `yaml:"-" json:"-"`
	Scheduler      SchedulerConfig      `yaml:"-" json:"-"`
	Update         UpdateConfig         `yaml:"-" json:"-"`
	Security       SecurityConfig       `yaml:"-" json:"-"`
	Auth           AuthConfig           `yaml:"-" json:"-"`
	Features       FeaturesConfig       `yaml:"features,omitempty" json:"-"`
	Orgs           OrganizationsConfig  `yaml:"-" json:"-"`
	Users          UsersConfig          `yaml:"-"`
	Notifications  NotificationsConfig  `yaml:"-" json:"-"`
	Metrics        MetricsConfig        `yaml:"-" json:"-"`
	GeoIP          GeoIPConfig          `yaml:"-" json:"-"`
	Tor            TorConfig            `yaml:"-"`
	I2P            I2PConfig            `yaml:"-"`
	Backup         BackupConfig         `yaml:"-" json:"-"`
	Restore        RestoreConfig        `yaml:"-" json:"-"`
	Compliance     ComplianceConfig     `yaml:"-" json:"-"`
	Privacy        PrivacyConfig        `yaml:"-" json:"-"`
	Pages          PagesConfig          `yaml:"-" json:"-"`
	Cluster        ClusterConfig        `yaml:"-" json:"-"`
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
	Dir      string            `yaml:"dir" json:"dir"`
	Level    string            `yaml:"level" json:"level"`
	Custom   string            `yaml:"-" json:"-"`
	Rotate   string            `yaml:"rotate" json:"rotate"`
	Keep     string            `yaml:"retention" json:"retention"`
	Compress bool              `yaml:"compress" json:"compress"`
	Access   AccessLogConfig   `yaml:"access_log" json:"access_log"`
	Server   LogTypeConfig     `yaml:"server_log" json:"server_log"`
	Error    ErrorLogConfig    `yaml:"error_log" json:"error_log"`
	Security SecurityLogConfig `yaml:"security_log" json:"security_log"`
	Syslog   SyslogLogConfig   `yaml:"syslog" json:"syslog"`
	Debug    DebugLogConfig    `yaml:"debug_log" json:"debug_log"`
	Audit    AuditLogConfig    `yaml:"audit_log" json:"audit_log"`
}

// AccessLogConfig controls the request log output format.
type AccessLogConfig struct {
	Type   string `yaml:"format" json:"format"`
	Custom string `yaml:"pattern" json:"pattern"`
	File   string `yaml:"file" json:"file"`
	Rotate string `yaml:"rotate" json:"rotate"`
}

// LogTypeConfig selects a format for a non-access log stream.
type LogTypeConfig struct {
	Type string `yaml:"-" json:"-"`
	File string `yaml:"file" json:"file"`
}

type SecurityLogConfig struct {
	Type string `yaml:"format" json:"format"`
	File string `yaml:"file" json:"file"`
}

// ErrorLogConfig selects the error format and optional log file name.
type ErrorLogConfig struct {
	Type string `yaml:"-" json:"-"`
	File string `yaml:"file" json:"file"`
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
	keep := firstLogSetting(c.Keep, "0")
	filename := func(value, fallback string) string {
		value = strings.TrimSpace(value)
		if value == "" || !ValidLogFileName(value) {
			return fallback
		}
		return value
	}
	return []LogRotationPolicy{
		{Kind: "access", File: filename(c.Access.File, "access.log"), Rotate: firstLogSetting(c.Access.Rotate, rotate), Keep: keep, Compress: c.Compress},
		{Kind: "server", File: filename(c.Server.File, "server.log"), Rotate: rotate, Keep: keep, Compress: c.Compress},
		{Kind: "error", File: filename(c.Error.File, "error.log"), Rotate: rotate, Keep: keep, Compress: c.Compress},
		{Kind: "audit", File: filename(c.Audit.Filename, "audit.log"), Rotate: firstLogSetting(c.Audit.Rotate, rotate), Keep: firstLogSetting(c.Audit.Keep, keep), Compress: c.Audit.AuditCompression(c.Compress)},
		{Kind: "security", File: filename(c.Security.File, "security.log"), Rotate: rotate, Keep: keep, Compress: c.Compress},
		{Kind: "debug", File: filename(c.Debug.File, "debug.log"), Rotate: rotate, Keep: keep, Compress: c.Compress},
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
	Enabled           bool            `yaml:"-" json:"-"`
	ForwardDebug      bool            `yaml:"debug" json:"debug"`
	Address           string          `yaml:"address" json:"address"`
	Transport         string          `yaml:"transport" json:"transport"`
	AppName           string          `yaml:"-" json:"-"`
	Facility          string          `yaml:"facility" json:"facility"`
	TLSVerifyPeer     bool            `yaml:"-" json:"-"`
	TLSCAFile         string          `yaml:"-" json:"-"`
	TLSClientCertFile string          `yaml:"-" json:"-"`
	TLSClientKeyFile  string          `yaml:"-" json:"-"`
	TLS               SyslogTLSConfig `yaml:"tls" json:"tls"`
}

type SyslogTLSConfig struct {
	Verify bool   `yaml:"verify" json:"verify"`
	CA     string `yaml:"ca" json:"ca"`
	Cert   string `yaml:"cert" json:"cert"`
	Key    string `yaml:"key" json:"key"`
}

// LogFormatTypes returns the formats allowed for one log kind.
func LogFormatTypes(kind string) []string {
	switch kind {
	case "access":
		return []string{"apache", "apache_common", "nginx", "json", "custom"}
	case "server", "error", "debug":
		return []string{"text", "json"}
	case "audit":
		return []string{"ocsf", "cef"}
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
	Enabled bool   `yaml:"-" json:"-"`
	Format  string `yaml:"-" json:"-"`
	File    string `yaml:"file" json:"file"`
}

// AuditLogConfig controls audit event recording and sensitive-field display.
type AuditLogConfig struct {
	Enabled          bool            `yaml:"-" json:"-"`
	Filename         string          `yaml:"file" json:"file"`
	Format           string          `yaml:"format" json:"format"`
	Rotate           string          `yaml:"rotate" json:"rotate"`
	Keep             string          `yaml:"retention" json:"retention"`
	Compress         *bool           `yaml:"-" json:"-"`
	Group            string          `yaml:"group" json:"group"`
	Events           map[string]bool `yaml:"-" json:"-"`
	MaskUsernames    bool            `yaml:"mask_usernames" json:"mask_usernames"`
	IncludeUserAgent bool            `yaml:"include_user_agent" json:"include_user_agent"`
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
	Branch          string                 `yaml:"branch"`
	AutoInstall     bool                   `yaml:"auto_install"`
	DeferDays       int                    `yaml:"defer"`
	MinVersion      UpdateMinVersionConfig `yaml:"min_version"`
	CLIMinVersion   string                 `yaml:"-"`
	AgentMinVersion string                 `yaml:"-"`
}

type UpdateMinVersionConfig struct {
	CLI   string `yaml:"cli"`
	Agent string `yaml:"agent"`
}

func (cfg *UpdateConfig) UnmarshalYAML(node *yaml.Node) error {
	type plainUpdateConfig UpdateConfig
	var value plainUpdateConfig
	if err := node.Decode(&value); err != nil {
		return err
	}
	*cfg = UpdateConfig(value)
	cfg.CLIMinVersion = cfg.MinVersion.CLI
	cfg.AgentMinVersion = cfg.MinVersion.Agent
	return nil
}

func (cfg UpdateConfig) MarshalYAML() (any, error) {
	if cfg.MinVersion.CLI == "" {
		cfg.MinVersion.CLI = cfg.CLIMinVersion
	}
	if cfg.MinVersion.Agent == "" {
		cfg.MinVersion.Agent = cfg.AgentMinVersion
	}
	type plainUpdateConfig UpdateConfig
	return plainUpdateConfig(cfg), nil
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
	ConfigInput    string
	Data           string
	DataInput      string
	Cache          string
	CacheInput     string
	CacheTemp      string
	Backup         string
	BackupInput    string
	Log            string
	LogInput       string
	PID            string
	Database       string
	DatabaseInput  string
	ConfigSource   string
	DataSource     string
	CacheSource    string
	BackupSource   string
	LogSource      string
	DatabaseSource string
}

// TemporaryDirectory returns the resolved application temporary directory.
func (p ServerPaths) TemporaryDirectory() string {
	if p.CacheTemp != "" {
		return p.CacheTemp
	}
	return filepath.Join(p.Cache, "tmp")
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
	InputArgs          []string
	EarlyLoad          bool
	StartupReady       bool
}

// UnmarshalYAML decodes the documented single-port and dual-port forms.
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
	separator := strings.IndexAny(value, ",:")
	if separator < 0 {
		port, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("invalid server.port: %w", err)
		}
		s.Port = port
		s.HTTPSPort = 0
		return nil
	}
	if strings.ContainsAny(value[separator+1:], ",:") {
		return fmt.Errorf("server.port must contain one or two ports")
	}
	firstText := strings.TrimSpace(value[:separator])
	first := 0
	if firstText != "" {
		var err error
		first, err = strconv.Atoi(firstText)
		if err != nil {
			return fmt.Errorf("invalid HTTP port: %w", err)
		}
	}
	secondText := strings.TrimSpace(value[separator+1:])
	second, err := strconv.Atoi(secondText)
	if secondText == "" || err != nil {
		return fmt.Errorf("invalid HTTPS port")
	}
	s.Port = first
	s.HTTPSPort = second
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
	Enabled          bool                 `yaml:"enabled"`
	CaptchaSettings  ContactCaptchaConfig `yaml:"captcha"`
	Captcha          string               `yaml:"-"`
	CaptchaSiteKey   string               `yaml:"-"`
	CaptchaSecretKey string               `yaml:"-"`
	SuccessMessage   string               `yaml:"success_message"`
	Antispam         ContactAntispam      `yaml:"-"`
}

type ContactCaptchaConfig struct {
	Provider  string `yaml:"provider"`
	SiteKey   string `yaml:"site_key"`
	SecretKey string `yaml:"secret_key,omitempty" json:"-"`
}

func (cfg *ContactPageConfig) UnmarshalYAML(node *yaml.Node) error {
	type plainContactPageConfig ContactPageConfig
	value := plainContactPageConfig(*cfg)
	if value.CaptchaSettings.Provider == "" {
		value.CaptchaSettings.Provider = cfg.Captcha
	}
	if value.CaptchaSettings.SiteKey == "" {
		value.CaptchaSettings.SiteKey = cfg.CaptchaSiteKey
	}
	if value.CaptchaSettings.SecretKey == "" {
		value.CaptchaSettings.SecretKey = cfg.CaptchaSecretKey
	}
	if err := node.Decode(&value); err != nil {
		return err
	}
	*cfg = ContactPageConfig(value)
	cfg.Captcha = cfg.CaptchaSettings.Provider
	cfg.CaptchaSiteKey = cfg.CaptchaSettings.SiteKey
	cfg.CaptchaSecretKey = cfg.CaptchaSettings.SecretKey
	return nil
}

func (cfg ContactPageConfig) MarshalYAML() (any, error) {
	cfg.CaptchaSettings.Provider = cfg.Captcha
	cfg.CaptchaSettings.SiteKey = cfg.CaptchaSiteKey
	cfg.CaptchaSettings.SecretKey = cfg.CaptchaSecretKey
	return struct {
		Enabled        bool                 `yaml:"enabled"`
		Captcha        ContactCaptchaConfig `yaml:"captcha"`
		SuccessMessage string               `yaml:"success_message"`
	}{Enabled: cfg.Enabled, Captcha: cfg.CaptchaSettings, SuccessMessage: cfg.SuccessMessage}, nil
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

// HealthzConfig controls the optional root health alias per AI.md PART 13.
type HealthzConfig struct {
	RootAlias bool `yaml:"root_alias"`
}

// BackupConfig holds backup encryption/retention configuration per AI.md
// PART 22. The encryption password itself is NEVER stored here — only
// whether one has been set (Encryption.Enabled).
type BackupConfig struct {
	Dir        string                 `yaml:"dir"`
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
	Password string `yaml:"password" json:"-"`
	Enabled  bool   `yaml:"-"`
}

// BackupRetentionConfig controls how many backups are kept per AI.md
// PART 22 "Backup Retention". MaxTotalSize accepts a percentage ("10%"),
// an absolute size ("50G"), or a falsey value ("0", "false", "off", ...)
// to disable the cap.
type BackupRetentionConfig struct {
	MaxBackups   int    `yaml:"daily"`
	KeepWeekly   int    `yaml:"weekly"`
	KeepMonthly  int    `yaml:"monthly"`
	KeepYearly   int    `yaml:"yearly"`
	MaxTotalSize string `yaml:"max_size"`
}

// ComplianceConfig selects individual standards; compliance mode is derived
// from whether any standard is enabled, per AI.md PART 22.
type ComplianceConfig struct {
	Standards []string `yaml:"standards"`
	GDPR      bool     `yaml:"-"`
	CCPA      bool     `yaml:"-"`
	HIPAA     bool     `yaml:"-"`
	SOC2      bool     `yaml:"-"`
	PCIDSS    bool     `yaml:"-"`
	ISO27001  bool     `yaml:"-"`
	FedRAMP   bool     `yaml:"-"`
	LGPD      bool     `yaml:"-"`
	PIPEDA    bool     `yaml:"-"`
	APPI      bool     `yaml:"-"`
	PDPA      bool     `yaml:"-"`
}

func (c *ComplianceConfig) UnmarshalYAML(node *yaml.Node) error {
	var value struct {
		Standards []string `yaml:"standards"`
	}
	if err := node.Decode(&value); err != nil {
		return err
	}
	c.Standards = append([]string(nil), value.Standards...)
	for _, standard := range c.Standards {
		switch strings.ToLower(strings.TrimSpace(standard)) {
		case "gdpr":
			c.GDPR = true
		case "ccpa":
			c.CCPA = true
		case "hipaa":
			c.HIPAA = true
		case "soc2":
			c.SOC2 = true
		case "pci_dss":
			c.PCIDSS = true
		case "iso27001":
			c.ISO27001 = true
		case "fedramp":
			c.FedRAMP = true
		case "lgpd":
			c.LGPD = true
		case "pipeda":
			c.PIPEDA = true
		case "appi":
			c.APPI = true
		case "pdpa_th", "pdpa_sg":
			c.PDPA = true
		}
	}
	return nil
}

func (c ComplianceConfig) MarshalYAML() (any, error) {
	standards := append([]string(nil), c.Standards...)
	if len(standards) == 0 {
		for _, item := range []struct {
			name    string
			enabled bool
		}{{"gdpr", c.GDPR}, {"ccpa", c.CCPA}, {"hipaa", c.HIPAA}, {"soc2", c.SOC2}, {"pci_dss", c.PCIDSS}, {"iso27001", c.ISO27001}, {"fedramp", c.FedRAMP}, {"lgpd", c.LGPD}, {"pipeda", c.PIPEDA}, {"appi", c.APPI}, {"pdpa_th", c.PDPA}} {
			if item.enabled {
				standards = append(standards, item.name)
			}
		}
	}
	return struct {
		Standards []string `yaml:"standards"`
	}{Standards: standards}, nil
}

// IsEnabled reports whether any configured compliance standard is enabled.
func (c ComplianceConfig) IsEnabled() bool {
	return len(c.Standards) > 0 || c.GDPR || c.CCPA || c.HIPAA || c.SOC2 || c.PCIDSS || c.ISO27001 || c.FedRAMP || c.LGPD || c.PIPEDA || c.APPI || c.PDPA
}

// GeoIPConfig holds GeoIP database configuration per AI.md PART 20.
// Databases are sourced from sapics/ip-location-db (no API key required).
type GeoIPConfig struct {
	DenyCountries       []string            `yaml:"deny_countries" json:"deny_countries"`
	AllowCountries      []string            `yaml:"allow_countries" json:"allow_countries"`
	UnknownBehavior     string              `yaml:"unknown" json:"unknown"`
	TorBehavior         string              `yaml:"tor" json:"tor"`
	ContentRestrictions map[string][]string `yaml:"content_restrictions" json:"content_restrictions"`
	Presets             map[string][]string `yaml:"presets" json:"presets"`
}

// TorConfig holds Tor hidden service + outbound network configuration per
// TorConfig holds the service and outbound-network settings from AI.md PART 32.
// The hidden service defaults enabled but starts only when a Tor provider is found.
type TorConfig struct {
	Enabled                   bool   `yaml:"enabled"`
	EnabledSet                bool   `yaml:"-"`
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

// UnmarshalYAML decodes the documented integer-seconds timeout fields.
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
		if err := circuitTimeout.Decode(&decoded.CircuitTimeout); err != nil {
			return fmt.Errorf("tor.circuit_timeout: %w", err)
		}
	}
	if bootstrapTimeout != nil {
		if err := bootstrapTimeout.Decode(&decoded.BootstrapTimeout); err != nil {
			return fmt.Errorf("tor.bootstrap_timeout: %w", err)
		}
	}
	*cfg = TorConfig(decoded)
	return nil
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
	Password       PasswordPolicyConfig   `yaml:"password"`
	MFA            MFAConfig              `yaml:"-" json:"-"`
	AccountLockout AccountLockoutConfig   `yaml:"account_lockout"`
	Tokens         TokenPolicyConfig      `yaml:"tokens"`
	Allowlist      []AllowlistConfigEntry `yaml:"allowlist"`
	Blocklists     BlocklistsConfig       `yaml:"blocklists"`
	Blocklist      BlocklistConfig        `yaml:"-"`
	IPBlocks       IPBlocksConfig         `yaml:"ip_block"`
	Reports        SecurityReportsConfig  `yaml:"reports"`

	// EncryptionKey is the canonical at-rest AES-256-GCM key per AI.md
	// PART 11 ("Cryptographic Keys"): base64-encoded 32 random bytes,
	// auto-generated on first run and persisted to secrets.yml. Used for
	// 2FA secrets and any other data the spec calls out as "encrypted at
	// rest" (security report bodies fall back to this key when no PGP
	// keypair exists).
	EncryptionKey string `yaml:"encryption_key,omitempty"`
	// EncryptionKeyVersion is incremented on every "Rotate Encryption Key"
	// admin action; starts at 1.
	EncryptionKeyVersion   int    `yaml:"encryption_key_version,omitempty"`
	EncryptionKeyRotatedAt string `yaml:"encryption_key_rotated_at,omitempty"`
	runtimeKey             *runtimeEncryptionKey
}

// AllowlistConfigEntry is a read-only IP or CIDR seed from server.yml.
type AllowlistConfigEntry struct {
	CIDR        string `yaml:"cidr" json:"cidr"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
}

func (entry *AllowlistConfigEntry) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		entry.CIDR = node.Value
		return nil
	}
	type plain AllowlistConfigEntry
	return node.Decode((*plain)(entry))
}

type UserConfig struct {
	Auth          UserAuthConfig     `yaml:"-"`
	Registration  RegistrationConfig `yaml:"registration"`
	ReservedNames []string           `yaml:"reserved_names"`
	Roles         UserRolesConfig    `yaml:"roles"`
	Profile       ProfileConfig      `yaml:"-"`
}

type UserAuthConfig struct {
	Require2FA        bool   `yaml:"require_2fa"`
	Allow2FA          bool   `yaml:"allow_2fa"`
	PartialSessionTTL string `yaml:"partial_session_ttl"`
}

type MFAConfig struct {
	Enabled       bool     `yaml:"-"`
	AdminRequired bool     `yaml:"admin_required"`
	UserRequired  bool     `yaml:"user_required"`
	Methods       []string `yaml:"methods"`
}

// TokenPolicyConfig sets API token lifetime and rotation reminder defaults.
type TokenPolicyConfig struct {
	DefaultExpiry    string `yaml:"default_expiry"`
	MaxExpiry        string `yaml:"max_expiry"`
	RotationReminder string `yaml:"-"`
}

type AccountLockoutConfig struct {
	Soft                  AccountLockoutTierConfig      `yaml:"soft"`
	Hard                  AccountLockoutTierConfig      `yaml:"hard"`
	Permanent             AccountLockoutPermanentConfig `yaml:"permanent"`
	SoftLockAttempts      int                           `yaml:"-"`
	SoftLockWindow        string                        `yaml:"-"`
	SoftLockDuration      string                        `yaml:"-"`
	HardLockAttempts      int                           `yaml:"-"`
	HardLockWindow        string                        `yaml:"-"`
	HardLockDuration      string                        `yaml:"-"`
	PermanentLockAttempts int                           `yaml:"-"`
	PermanentLockWindow   string                        `yaml:"-"`
}

type AccountLockoutTierConfig struct {
	Attempts int    `yaml:"attempts"`
	Duration string `yaml:"duration"`
}

type AccountLockoutPermanentConfig struct {
	Attempts int `yaml:"attempts"`
}

func (cfg *AccountLockoutConfig) UnmarshalYAML(node *yaml.Node) error {
	var value struct {
		Soft      AccountLockoutTierConfig      `yaml:"soft"`
		Hard      AccountLockoutTierConfig      `yaml:"hard"`
		Permanent AccountLockoutPermanentConfig `yaml:"permanent"`
	}
	value.Soft = cfg.Soft
	value.Hard = cfg.Hard
	value.Permanent = cfg.Permanent
	if value.Soft.Attempts == 0 {
		value.Soft.Attempts = cfg.SoftLockAttempts
	}
	if value.Soft.Duration == "" {
		value.Soft.Duration = cfg.SoftLockDuration
	}
	if value.Hard.Attempts == 0 {
		value.Hard.Attempts = cfg.HardLockAttempts
	}
	if value.Hard.Duration == "" {
		value.Hard.Duration = cfg.HardLockDuration
	}
	if value.Permanent.Attempts == 0 {
		value.Permanent.Attempts = cfg.PermanentLockAttempts
	}
	if err := node.Decode(&value); err != nil {
		return err
	}
	cfg.Soft, cfg.Hard, cfg.Permanent = value.Soft, value.Hard, value.Permanent
	cfg.SoftLockAttempts, cfg.SoftLockDuration = value.Soft.Attempts, value.Soft.Duration
	cfg.HardLockAttempts, cfg.HardLockDuration = value.Hard.Attempts, value.Hard.Duration
	cfg.PermanentLockAttempts = value.Permanent.Attempts
	return nil
}

func (cfg AccountLockoutConfig) MarshalYAML() (any, error) {
	if cfg.Soft.Attempts == 0 {
		cfg.Soft.Attempts = cfg.SoftLockAttempts
	}
	if cfg.Soft.Duration == "" {
		cfg.Soft.Duration = cfg.SoftLockDuration
	}
	if cfg.Hard.Attempts == 0 {
		cfg.Hard.Attempts = cfg.HardLockAttempts
	}
	if cfg.Hard.Duration == "" {
		cfg.Hard.Duration = cfg.HardLockDuration
	}
	if cfg.Permanent.Attempts == 0 {
		cfg.Permanent.Attempts = cfg.PermanentLockAttempts
	}
	return struct {
		Soft      AccountLockoutTierConfig      `yaml:"soft"`
		Hard      AccountLockoutTierConfig      `yaml:"hard"`
		Permanent AccountLockoutPermanentConfig `yaml:"permanent"`
	}{Soft: cfg.Soft, Hard: cfg.Hard, Permanent: cfg.Permanent}, nil
}

// SecurityReportsConfig controls retention for closed coordinated-disclosure reports.
type SecurityReportsConfig struct {
	Retention     string `yaml:"retention"`
	RetentionDays int    `yaml:"-"`
}

func (cfg *SecurityReportsConfig) UnmarshalYAML(node *yaml.Node) error {
	var value struct {
		Retention string `yaml:"retention"`
	}
	value.Retention = cfg.Retention
	if err := node.Decode(&value); err != nil {
		return err
	}
	cfg.Retention = value.Retention
	if strings.HasSuffix(value.Retention, "d") {
		if days, err := strconv.Atoi(strings.TrimSuffix(value.Retention, "d")); err == nil {
			cfg.RetentionDays = days
		}
	}
	return nil
}

func (cfg SecurityReportsConfig) MarshalYAML() (any, error) {
	if cfg.Retention == "" && cfg.RetentionDays > 0 {
		cfg.Retention = strconv.Itoa(cfg.RetentionDays) + "d"
	}
	return struct {
		Retention string `yaml:"retention"`
	}{Retention: cfg.Retention}, nil
}

type IPBlocksConfig struct {
	Enabled              bool   `yaml:"enabled"`
	FirstDuration        string `yaml:"first_duration"`
	MaxDuration          string `yaml:"max_duration"`
	HistoryRetentionDays int    `yaml:"-"`
}

// BlocklistsConfig controls IP and domain list enforcement.
type BlocklistsConfig struct {
	Enabled       bool                   `yaml:"enabled"`
	Sources       []string               `yaml:"sources"`
	Message       string                 `yaml:"message"`
	AutoUpdate    bool                   `yaml:"-"`
	ExtraSources  []BlocklistExtraSource `yaml:"-"`
	Action        string                 `yaml:"-"`
	RejectMessage string                 `yaml:"-"`
	LogBlocked    bool                   `yaml:"-"`
}

func (cfg *BlocklistsConfig) UnmarshalYAML(node *yaml.Node) error {
	type plainBlocklistsConfig BlocklistsConfig
	value := plainBlocklistsConfig(*cfg)
	if err := node.Decode(&value); err != nil {
		return err
	}
	*cfg = BlocklistsConfig(value)
	cfg.RejectMessage = cfg.Message
	return nil
}

func (cfg BlocklistsConfig) MarshalYAML() (any, error) {
	if cfg.Message == "" {
		cfg.Message = cfg.RejectMessage
	}
	return struct {
		Enabled bool     `yaml:"enabled"`
		Sources []string `yaml:"sources"`
		Message string   `yaml:"message"`
	}{Enabled: cfg.Enabled, Sources: cfg.Sources, Message: cfg.Message}, nil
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
	MinLength        int  `yaml:"min_length"`
	RequireUppercase bool `yaml:"require_uppercase"`
	RequireLowercase bool `yaml:"require_lowercase"`
	RequireNumber    bool `yaml:"require_number"`
	RequireSpecial   bool `yaml:"require_special"`
	MaxAgeDays       int  `yaml:"max_age"`
	HistoryCount     int  `yaml:"history"`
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
	ExtendOnActivity bool                `yaml:"-"`
	Secure           string              `yaml:"-"`
	HTTPOnly         bool                `yaml:"-"`
	SameSite         string              `yaml:"-"`
	Timeout          string              `yaml:"-"`
}

// SessionCookieConfig holds per-role session cookie settings.
type SessionCookieConfig struct {
	Expiry      string `yaml:"expiry"`
	CookieName  string `yaml:"-"`
	MaxAge      int    `yaml:"-"`
	IdleTimeout int    `yaml:"idle_timeout"`
}

func (cfg *SessionCookieConfig) UnmarshalYAML(node *yaml.Node) error {
	var value struct {
		Expiry      string `yaml:"expiry"`
		IdleTimeout string `yaml:"idle_timeout"`
	}
	if err := node.Decode(&value); err != nil {
		return err
	}
	cfg.Expiry = value.Expiry
	if value.IdleTimeout != "" {
		duration, err := ParseSessionTimeoutDuration(value.IdleTimeout)
		if err != nil {
			return fmt.Errorf("invalid session idle_timeout")
		}
		cfg.IdleTimeout = int(duration / time.Second)
	}
	return nil
}

func (cfg SessionCookieConfig) MarshalYAML() (any, error) {
	idleTimeout := ""
	if cfg.IdleTimeout > 0 {
		idleTimeout = (time.Duration(cfg.IdleTimeout) * time.Second).String()
	}
	return struct {
		Expiry      string `yaml:"expiry,omitempty"`
		IdleTimeout string `yaml:"idle_timeout"`
	}{Expiry: cfg.Expiry, IdleTimeout: idleTimeout}, nil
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
	DefaultLanguage    string   `yaml:"default_language"`
	AvailableLanguages []string `yaml:"available_languages"`
}

// TrackingConfig holds analytics platform configuration per AI.md PART 12.
// Only active when the user explicitly sets Type — telemetry is opt-in.
type TrackingConfig struct {
	Type string `yaml:"provider"`
	ID   string `yaml:"id"`  // tracking / measurement ID
	URL  string `yaml:"url"` // self-hosted instance URL (required for some types)
}

// PrivacyConfig holds server-wide privacy settings, including the always-on
// cookie-consent banner (GDPR/CCPA) per AI.md PART 12. The banner is never
// disabled — sessions and preferences use cookies — but its text adapts to
// whether user data is sold (Data.Sold).
type PrivacyConfig struct {
	HashReportIPs bool                 `yaml:"-"`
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
	PreferencesEnabled bool                  `yaml:"preferences_enabled"`
	AnalyticsEnabled   bool                  `yaml:"analytics_enabled"`
	Essential          PrivacyCookieCategory `yaml:"-" json:"-"`
	Preferences        PrivacyCookieCategory `yaml:"-" json:"-"`
	Analytics          AnalyticsCookie       `yaml:"-" json:"-"`
}

func (cfg *PrivacyCookiesConfig) UnmarshalYAML(node *yaml.Node) error {
	var value struct {
		PreferencesEnabled bool `yaml:"preferences_enabled"`
		AnalyticsEnabled   bool `yaml:"analytics_enabled"`
	}
	value.PreferencesEnabled = cfg.PreferencesEnabled || cfg.Preferences.Enabled
	value.AnalyticsEnabled = cfg.AnalyticsEnabled || cfg.Analytics.Enabled
	if err := node.Decode(&value); err != nil {
		return err
	}
	cfg.PreferencesEnabled = value.PreferencesEnabled
	cfg.AnalyticsEnabled = value.AnalyticsEnabled
	cfg.Preferences.Enabled = value.PreferencesEnabled
	cfg.Analytics.Enabled = value.AnalyticsEnabled
	cfg.Essential.Enabled = true
	return nil
}

func (cfg PrivacyCookiesConfig) MarshalYAML() (any, error) {
	if !cfg.PreferencesEnabled {
		cfg.PreferencesEnabled = cfg.Preferences.Enabled
	}
	if !cfg.AnalyticsEnabled {
		cfg.AnalyticsEnabled = cfg.Analytics.Enabled
	}
	return struct {
		PreferencesEnabled bool `yaml:"preferences_enabled"`
		AnalyticsEnabled   bool `yaml:"analytics_enabled"`
	}{PreferencesEnabled: cfg.PreferencesEnabled, AnalyticsEnabled: cfg.AnalyticsEnabled}, nil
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
	ExportAvailable   bool   `yaml:"-" json:"-"`
	DeletionAvailable bool   `yaml:"-" json:"-"`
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
	MessageIfSold         string         `yaml:"message_sold" json:"message_sold"`
	PolicyURL             string         `yaml:"policy_url" json:"policy_url"`
	PolicyVersion         string         `yaml:"policy_version" json:"policy_version"`
	Policy                ConsentPolicy  `yaml:"-" json:"-"`
	Buttons               ConsentButtons `yaml:"-" json:"-"`
	Position              string         `yaml:"-" json:"-"`
	ShowPreferences       bool           `yaml:"-" json:"-"`
	PreferencesText       string         `yaml:"-" json:"-"`
	ShowUntilAcknowledged bool           `yaml:"-" json:"-"`
}

func (cfg *ConsentConfig) UnmarshalYAML(node *yaml.Node) error {
	type plainConsentConfig ConsentConfig
	value := plainConsentConfig(*cfg)
	if err := node.Decode(&value); err != nil {
		return err
	}
	*cfg = ConsentConfig(value)
	if cfg.PolicyURL == "" {
		cfg.PolicyURL = cfg.Policy.URL
	}
	if cfg.PolicyVersion == "" {
		cfg.PolicyVersion = cfg.Policy.Version
	}
	cfg.Policy.URL = cfg.PolicyURL
	cfg.Policy.Version = cfg.PolicyVersion
	return nil
}

func (cfg ConsentConfig) MarshalYAML() (any, error) {
	if cfg.PolicyURL == "" {
		cfg.PolicyURL = cfg.Policy.URL
	}
	if cfg.PolicyVersion == "" {
		cfg.PolicyVersion = cfg.Policy.Version
	}
	return struct {
		Message       string `yaml:"message"`
		MessageIfSold string `yaml:"message_sold"`
		PolicyURL     string `yaml:"policy_url"`
		PolicyVersion string `yaml:"policy_version"`
	}{Message: cfg.Message, MessageIfSold: cfg.MessageIfSold, PolicyURL: cfg.PolicyURL, PolicyVersion: cfg.PolicyVersion}, nil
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
	Admin      ContactRecipient  `yaml:"admin"`
	Security   ContactRecipient  `yaml:"security"`
	Abuse      ContactRecipient  `yaml:"abuse"`
	Postmaster ContactPostmaster `yaml:"postmaster"`
	General    ContactRecipient  `yaml:"general"`
	DPO        DPOContact        `yaml:"dpo"`
}

// ContactPostmaster receives mail-system reports and has no webhook transports.
type ContactPostmaster struct {
	Email string `yaml:"email"`
}

// DPOContact identifies the optional data protection officer contact.
type DPOContact struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

// ContactRecipient holds a single notification role's target address and webhook transports.
type ContactRecipient struct {
	Email            string            `yaml:"email"`
	Webhooks         map[string]string `yaml:"webhooks"`
	WebhooksTelegram string            `yaml:"-"`
	WebhooksDiscord  string            `yaml:"-"`
	WebhooksSlack    string            `yaml:"-"`
	WebhooksGeneric  string            `yaml:"-"`
}

func (r *ContactRecipient) UnmarshalYAML(node *yaml.Node) error {
	var value struct {
		Email    string            `yaml:"email"`
		Webhooks map[string]string `yaml:"webhooks"`
	}
	if err := node.Decode(&value); err != nil {
		return err
	}
	r.Email = value.Email
	r.Webhooks = value.Webhooks
	r.WebhooksTelegram = value.Webhooks["telegram"]
	r.WebhooksDiscord = value.Webhooks["discord"]
	r.WebhooksSlack = value.Webhooks["slack"]
	r.WebhooksGeneric = value.Webhooks["generic"]
	return nil
}

func (r ContactRecipient) MarshalYAML() (any, error) {
	return struct {
		Email    string            `yaml:"email"`
		Webhooks map[string]string `yaml:"webhooks,omitempty"`
	}{r.Email, nil}, nil
}

// WebhookURLs returns the configured transport endpoints using their canonical names.
func (r ContactRecipient) WebhookURLs() map[string]string {
	values := cloneStringMap(r.Webhooks)
	if values == nil {
		values = make(map[string]string)
	}
	values["telegram"] = r.WebhooksTelegram
	values["discord"] = r.WebhooksDiscord
	values["slack"] = r.WebhooksSlack
	values["generic"] = r.WebhooksGeneric
	return map[string]string{
		"telegram": values["telegram"],
		"discord":  values["discord"],
		"slack":    values["slack"],
		"generic":  values["generic"],
	}
}

func cloneStringMap(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	cloned := make(map[string]string, len(values))
	for key, value := range values {
		cloned[key] = value
	}
	return cloned
}

// MetricsConfig holds Prometheus metrics configuration per AI.md PART 21.
type MetricsConfig struct {
	Enabled              bool               `yaml:"enabled"`
	RootAlias            bool               `yaml:"root_alias"`
	AllowUnauthenticated bool               `yaml:"allow_unauthenticated"`
	Prometheus           MetricsTokenConfig `yaml:"prometheus"`
	Grafana              MetricsTokenConfig `yaml:"grafana"`
	Loki                 MetricsLokiConfig  `yaml:"loki"`
	Root                 MetricsRootConfig  `yaml:"-"`
	Auth                 MetricsAuthConfig  `yaml:"-"`
	IncludeSystem        bool               `yaml:"-"`
	IncludeRuntime       bool               `yaml:"-"`
	DurationBuckets      []float64          `yaml:"-"`
	SizeBuckets          []float64          `yaml:"-"`
}

type MetricsTokenConfig struct {
	Token string `yaml:"token"`
}

func (cfg *MetricsConfig) UnmarshalYAML(node *yaml.Node) error {
	type plainMetricsConfig MetricsConfig
	var value plainMetricsConfig
	if err := node.Decode(&value); err != nil {
		return err
	}
	*cfg = MetricsConfig(value)
	cfg.Root.Enabled = cfg.RootAlias
	cfg.Auth.AllowUnauthenticated = cfg.AllowUnauthenticated
	cfg.Auth.Tokens.Prometheus = cfg.Prometheus.Token
	cfg.Auth.Tokens.Grafana = cfg.Grafana.Token
	cfg.Auth.Tokens.Loki = cfg.Loki.StatusToken
	cfg.Loki.Enabled = strings.TrimSpace(cfg.Loki.URL) != ""
	return nil
}

func (cfg MetricsConfig) MarshalYAML() (any, error) {
	if !cfg.RootAlias {
		cfg.RootAlias = cfg.Root.Enabled
	}
	if !cfg.AllowUnauthenticated {
		cfg.AllowUnauthenticated = cfg.Auth.AllowUnauthenticated
	}
	if cfg.Prometheus.Token == "" {
		cfg.Prometheus.Token = cfg.Auth.Tokens.Prometheus
	}
	if cfg.Grafana.Token == "" {
		cfg.Grafana.Token = cfg.Auth.Tokens.Grafana
	}
	if cfg.Loki.StatusToken == "" {
		cfg.Loki.StatusToken = cfg.Auth.Tokens.Loki
	}
	type plainMetricsConfig MetricsConfig
	return plainMetricsConfig(cfg), nil
}

type MetricsRootConfig struct {
	Enabled bool `yaml:"-"`
}

type MetricsAuthConfig struct {
	AllowUnauthenticated bool                 `yaml:"-"`
	Tokens               MetricsServiceTokens `yaml:"-" json:"-"`
}

type MetricsServiceTokens struct {
	Prometheus string `yaml:"-" json:"-"`
	Grafana    string `yaml:"-" json:"-"`
	Loki       string `yaml:"-" json:"-"`
}

type MetricsLokiConfig struct {
	Enabled     bool   `yaml:"-"`
	URL         string `yaml:"url"`
	User        string `yaml:"user"`
	Password    string `yaml:"password"`
	PushToken   string `yaml:"push_token"`
	StatusToken string `yaml:"status_token"`
	Tenant      string `yaml:"tenant"`
	Environment string `yaml:"environment"`
	Debug       bool   `yaml:"debug"`
}

// NotificationsConfig is the in-memory notification view of the canonical
// root-level notify settings.
type NotificationsConfig struct {
	WebUI WebUIConfig `yaml:"webui"`
	Email EmailConfig `yaml:"email"`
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
	Email string `yaml:"address"`
}

func defaultNotificationEmailEvents() map[string]bool {
	return map[string]bool{
		"startup": false, "shutdown": false, "backup_complete": false, "backup_failed": true,
		"ssl_expiring": true, "ssl_renewed": false, "ssl_renewal_failed": true,
		"security_alert": true, "scheduler_error": true, "token_regenerated": true,
		"update_available": false, "update_installed": true, "update_failed": true, "update_staged": true,
		"welcome": true, "maintenance_entered": true, "maintenance_recovered": true,
	}
}

// SMTPConfig holds SMTP connection details using the canonical YAML keys.
type SMTPConfig struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"-"`
	Password string `yaml:"-" json:"-"`
	TLS      string `yaml:"-"`
}

func (cfg *SMTPConfig) UnmarshalYAML(node *yaml.Node) error {
	var value struct {
		Host string `yaml:"host"`
		Port int    `yaml:"port"`
		User string `yaml:"user"`
		TLS  struct {
			Mode string `yaml:"mode"`
		} `yaml:"tls"`
	}
	if err := node.Decode(&value); err != nil {
		return err
	}
	cfg.Host = value.Host
	cfg.Port = value.Port
	cfg.Username = value.User
	cfg.TLS = value.TLS.Mode
	return nil
}

func (cfg SMTPConfig) MarshalYAML() (any, error) {
	return struct {
		Host string `yaml:"host"`
		Port int    `yaml:"port"`
		User string `yaml:"user"`
		TLS  struct {
			Mode string `yaml:"mode"`
		} `yaml:"tls"`
	}{Host: cfg.Host, Port: cfg.Port, User: cfg.Username, TLS: struct {
		Mode string `yaml:"mode"`
	}{Mode: cfg.TLS}}, nil
}

// BrandingConfig holds branding settings
type BrandingConfig struct {
	Title        string                `yaml:"title"`
	Tagline      string                `yaml:"tagline"`
	Description  string                `yaml:"description"`
	LogoURL      string                `yaml:"logo"`
	FaviconURL   string                `yaml:"favicon"`
	DefaultTheme string                `yaml:"theme"`
	PrimaryColor string                `yaml:"accent"`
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
	Keywords       []string              `yaml:"keywords"`
	Author         string                `yaml:"author"`
	TitleSeparator string                `yaml:"title_separator"`
	MetaTags       map[string]string     `yaml:"meta_tags"`
	CanonicalURL   string                `yaml:"canonical_url"`
	NoIndex        bool                  `yaml:"noindex"`
	OpenGraph      SEOOpenGraphConfig    `yaml:"opengraph"`
	Twitter        SEOTwitterConfig      `yaml:"twitter"`
	Verification   SEOVerificationConfig `yaml:"verification"`
	Feed           SEOFeedConfig         `yaml:"feed"`
}

type SEOOpenGraphConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Image    string `yaml:"image"`
	SiteName string `yaml:"site_name"`
}

type SEOTwitterConfig struct {
	Enabled bool   `yaml:"enabled"`
	Card    string `yaml:"card"`
	Site    string `yaml:"site"`
	Creator string `yaml:"creator"`
}

type SEOVerificationConfig struct {
	Google    string              `yaml:"google"`
	Bing      string              `yaml:"bing"`
	Yandex    string              `yaml:"yandex"`
	Baidu     string              `yaml:"baidu"`
	Pinterest string              `yaml:"pinterest"`
	Facebook  string              `yaml:"facebook"`
	Custom    []map[string]string `yaml:"custom"`
}

type SEOFeedConfig struct {
	Title string `yaml:"title"`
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
	EnabledMode    string            `yaml:"enabled"`
	Enabled        bool              `yaml:"-"`
	InvalidEnabled bool              `yaml:"-"`
	Cert           string            `yaml:"cert"`
	Key            string            `yaml:"key"`
	MinVersion     string            `yaml:"min_version"`
	LetsEncrypt    LetsEncryptConfig `yaml:"letsencrypt"`
}

func (c *SSLConfig) UnmarshalYAML(node *yaml.Node) error {
	c.InvalidEnabled = false
	var value struct {
		Enabled     yaml.Node         `yaml:"enabled"`
		Cert        string            `yaml:"cert"`
		Key         string            `yaml:"key"`
		MinVersion  string            `yaml:"min_version"`
		LetsEncrypt LetsEncryptConfig `yaml:"letsencrypt"`
	}
	if err := node.Decode(&value); err != nil {
		return err
	}
	mode := "auto"
	if value.Enabled.Kind != 0 {
		mode = strings.ToLower(strings.TrimSpace(value.Enabled.Value))
		if value.Enabled.Tag == "!!bool" {
			mode = strings.ToLower(value.Enabled.Value)
		}
	}
	if mode != "auto" && mode != "true" && mode != "false" {
		c.InvalidEnabled = true
		mode = "auto"
	}
	c.EnabledMode = mode
	c.Enabled = mode == "true"
	c.Cert = value.Cert
	c.Key = value.Key
	c.MinVersion = value.MinVersion
	c.LetsEncrypt = value.LetsEncrypt
	return nil
}

func (c SSLConfig) MarshalYAML() (any, error) {
	mode := strings.ToLower(strings.TrimSpace(c.EnabledMode))
	if mode == "" {
		mode = strconv.FormatBool(c.Enabled)
	}
	return struct {
		Enabled     string            `yaml:"enabled"`
		Cert        string            `yaml:"cert"`
		Key         string            `yaml:"key"`
		MinVersion  string            `yaml:"min_version"`
		LetsEncrypt LetsEncryptConfig `yaml:"letsencrypt"`
	}{mode, c.Cert, c.Key, c.MinVersion, c.LetsEncrypt}, nil
}

func (c SSLConfig) IsZero() bool {
	return c.EnabledMode == "" && !c.Enabled && !c.InvalidEnabled && c.Cert == "" && c.Key == "" && c.MinVersion == "" && c.LetsEncrypt.IsZero()
}

// LetsEncryptConfig holds Let's Encrypt settings
type LetsEncryptConfig struct {
	Enabled     bool                 `yaml:"enabled"`
	Email       string               `yaml:"email"`
	Challenge   string               `yaml:"challenge"`
	Staging     bool                 `yaml:"staging"`
	DNS         LetsEncryptDNSConfig `yaml:"dns"`
	DNSProvider string               `yaml:"-"`
	Domains     []string             `yaml:"domains"`
}

// LetsEncryptDNSConfig holds the lego provider and its per-provider values.
type LetsEncryptDNSConfig struct {
	Provider    string            `yaml:"provider"`
	Credentials map[string]string `yaml:"credentials"`
}

func (c *LetsEncryptConfig) UnmarshalYAML(node *yaml.Node) error {
	type plain LetsEncryptConfig
	var value plain
	if err := node.Decode(&value); err != nil {
		return err
	}
	*c = LetsEncryptConfig(value)
	c.DNSProvider = c.DNS.Provider
	return nil
}

func (c LetsEncryptConfig) MarshalYAML() (any, error) {
	if c.DNS.Provider == "" {
		c.DNS.Provider = c.DNSProvider
	}
	c.DNS.Credentials = nil
	return struct {
		Enabled   bool                 `yaml:"enabled"`
		Email     string               `yaml:"email"`
		Challenge string               `yaml:"challenge"`
		Staging   bool                 `yaml:"staging"`
		DNS       LetsEncryptDNSConfig `yaml:"dns"`
		Domains   []string             `yaml:"domains"`
	}{c.Enabled, c.Email, c.Challenge, c.Staging, c.DNS, c.Domains}, nil
}

func (c LetsEncryptConfig) IsZero() bool {
	return !c.Enabled && c.Email == "" && c.Challenge == "" && !c.Staging && c.DNSProvider == "" && c.DNS.Provider == "" && len(c.DNS.Credentials) == 0 && len(c.Domains) == 0
}

// DatabaseConfig holds database settings
type DatabaseConfig struct {
	Driver   string                  `yaml:"driver"`
	URL      string                  `yaml:"url"`
	Host     string                  `yaml:"host"`
	Port     int                     `yaml:"port,omitempty"`
	Name     string                  `yaml:"name"`
	Username string                  `yaml:"user"`
	Password string                  `yaml:"password"`
	Token    string                  `yaml:"token"`
	TLS      *DatabaseTLSConfig      `yaml:"tls,omitempty"`
	SSLMode  string                  `yaml:"-"`
	SSLCA    string                  `yaml:"-"`
	SSLCert  string                  `yaml:"-"`
	SSLKey   string                  `yaml:"-"`
	Pool     DatabasePoolConfig      `yaml:"pool"`
	Cache    CacheConfig             `yaml:"cache"`
	Cluster  DatabaseClusterConfig   `yaml:"cluster,omitempty"`
	Replicas []DatabaseReplicaConfig `yaml:"-"`
	Sync     DatabaseSyncConfig      `yaml:"-"`
}

type DatabasePoolConfig struct {
	MaxOpen     int    `yaml:"max_open"`
	MaxIdle     int    `yaml:"max_idle"`
	MaxLifetime string `yaml:"max_lifetime"`
	MaxIdleTime string `yaml:"max_idle_time"`
}

type DatabaseTLSConfig struct {
	Mode string `yaml:"mode,omitempty"`
	CA   string `yaml:"ca,omitempty"`
	Cert string `yaml:"cert,omitempty"`
	Key  string `yaml:"key,omitempty"`
}

func (cfg *DatabaseConfig) UnmarshalYAML(node *yaml.Node) error {
	type plainDatabaseConfig DatabaseConfig
	var value plainDatabaseConfig
	if err := node.Decode(&value); err != nil {
		return err
	}
	*cfg = DatabaseConfig(value)
	if cfg.TLS != nil {
		cfg.SSLMode = cfg.TLS.Mode
		cfg.SSLCA = cfg.TLS.CA
		cfg.SSLCert = cfg.TLS.Cert
		cfg.SSLKey = cfg.TLS.Key
		if cfg.SSLMode == "" {
			switch {
			case cfg.SSLCA != "":
				cfg.SSLMode = "verify-full"
			case cfg.SSLCert != "" && cfg.SSLKey != "":
				cfg.SSLMode = "require"
			}
		}
	}
	return nil
}

// DatabaseClusterMember is a database member in the failover cluster.
type DatabaseClusterMember struct {
	Number   int                      `yaml:"-"`
	Type     string                   `yaml:"-"`
	Driver   string                   `yaml:"-"`
	URL      string                   `yaml:"url,omitempty"`
	Host     string                   `yaml:"host,omitempty"`
	Port     int                      `yaml:"port,omitempty"`
	Name     string                   `yaml:"name,omitempty"`
	Username string                   `yaml:"user,omitempty"`
	Password string                   `yaml:"password,omitempty"`
	Token    string                   `yaml:"token,omitempty"`
	TLS      DatabaseClusterTLSConfig `yaml:"tls,omitempty"`
	Sync     *bool                    `yaml:"sync,omitempty"`
}

type DatabaseClusterTLSConfig struct {
	Mode string `yaml:"mode,omitempty"`
	CA   string `yaml:"ca,omitempty"`
	Cert string `yaml:"cert,omitempty"`
	Key  string `yaml:"key,omitempty"`
}

// DatabaseClusterConfig preserves explicit unnumbered member order.
type DatabaseClusterConfig []DatabaseClusterMember

func (members *DatabaseClusterConfig) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("db.cluster must be a mapping")
	}
	var numbered []DatabaseClusterMember
	var unnumbered []DatabaseClusterMember
	seenNumbers := map[int]struct{}{}
	unnumberedTypes := map[string]struct{}{}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index].Value, node.Content[index+1]
		if number, err := strconv.Atoi(key); err == nil {
			if number < 1 {
				return fmt.Errorf("db.cluster member number %q must be a positive integer", key)
			}
			if _, exists := seenNumbers[number]; exists {
				return fmt.Errorf("db.cluster member number %d is duplicated", number)
			}
			seenNumbers[number] = struct{}{}
			if value.Kind != yaml.MappingNode || len(value.Content) != 2 {
				return fmt.Errorf("db.cluster.%s must contain one database type mapping", key)
			}
			typeKey, settings := value.Content[0].Value, value.Content[1]
			member, err := decodeDatabaseClusterMember(typeKey, settings)
			if err != nil {
				return fmt.Errorf("db.cluster.%s.%s: %w", key, typeKey, err)
			}
			member.Number = number
			numbered = append(numbered, member)
			continue
		}
		member, err := decodeDatabaseClusterMember(key, value)
		if err != nil {
			return fmt.Errorf("db.cluster.%s: %w", key, err)
		}
		if _, exists := unnumberedTypes[member.Type]; exists {
			return fmt.Errorf("db.cluster has duplicate unnumbered %s members; add a number to each", member.Type)
		}
		unnumberedTypes[member.Type] = struct{}{}
		unnumbered = append(unnumbered, member)
	}
	for _, member := range numbered {
		if _, exists := unnumberedTypes[member.Type]; exists {
			return fmt.Errorf("db.cluster has numbered and unnumbered %s members; add a number to each", member.Type)
		}
	}
	sort.Slice(numbered, func(i, j int) bool { return numbered[i].Number < numbered[j].Number })
	*members = append(numbered, unnumbered...)
	return nil
}

func (members DatabaseClusterConfig) MarshalYAML() (any, error) {
	root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, member := range members {
		data, err := yaml.Marshal(member)
		if err != nil {
			return nil, err
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) != 1 {
			return nil, fmt.Errorf("encode database cluster member")
		}
		settings := document.Content[0]
		if member.Number > 0 {
			typeNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: member.Type}
			memberMap := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{typeNode, settings}}
			root.Content = append(root.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: strconv.Itoa(member.Number)}, memberMap)
			continue
		}
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: member.Type}, settings)
	}
	return root, nil
}

func decodeDatabaseClusterMember(driver string, node *yaml.Node) (DatabaseClusterMember, error) {
	if node.Kind != yaml.MappingNode {
		return DatabaseClusterMember{}, fmt.Errorf("member settings must be a mapping")
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == "driver" {
			return DatabaseClusterMember{}, fmt.Errorf("driver is selected by the mapping key")
		}
	}
	var member DatabaseClusterMember
	if err := node.Decode(&member); err != nil {
		return DatabaseClusterMember{}, err
	}
	member.Type = normalizeDatabaseDriver(driver)
	if member.Type == "" {
		return DatabaseClusterMember{}, fmt.Errorf("unsupported database type %q", driver)
	}
	return member, nil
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

// CacheTLSConfig defines the cache transport security settings.
type CacheTLSConfig struct {
	Mode string `yaml:"mode,omitempty"`
	CA   string `yaml:"ca,omitempty"`
	Cert string `yaml:"cert,omitempty"`
	Key  string `yaml:"key,omitempty"`
}

// CacheConfig defines the Valkey or Redis connection at db.cache.*.
type CacheConfig struct {
	Type         string          `yaml:"type"`
	URL          string          `yaml:"url"`
	Host         string          `yaml:"host"`
	Port         int             `yaml:"port"`
	Username     string          `yaml:"user"`
	Password     string          `yaml:"password"`
	DB           int             `yaml:"db"`
	TLSSettings  *CacheTLSConfig `yaml:"tls,omitempty"`
	PoolSize     int             `yaml:"pool_size"`
	Timeout      string          `yaml:"timeout"`
	KeyPrefix    string          `yaml:"key_prefix"`
	ClusterNodes []string        `yaml:"cluster_nodes"`

	TLSMode       string `yaml:"-"`
	TLS           bool   `yaml:"-"`
	TLSSkipVerify bool   `yaml:"-"`
	TLSCA         string `yaml:"-"`
	TLSCert       string `yaml:"-"`
	TLSKey        string `yaml:"-"`
	MinIdle       int    `yaml:"-"`
	Prefix        string `yaml:"-"`
	Cluster       bool   `yaml:"-"`
	Path          string `yaml:"-"`
	SyncInterval  string `yaml:"-"`
	MaxAge        string `yaml:"-"`
	TTL           string `yaml:"-"`
}

func (cfg *CacheConfig) UnmarshalYAML(node *yaml.Node) error {
	type plainCacheConfig CacheConfig
	var value plainCacheConfig
	if err := node.Decode(&value); err != nil {
		return err
	}
	*cfg = CacheConfig(value)
	if cfg.TLSSettings != nil {
		cfg.TLSMode = strings.ToLower(strings.TrimSpace(cfg.TLSSettings.Mode))
		cfg.TLSCA = cfg.TLSSettings.CA
		cfg.TLSCert = cfg.TLSSettings.Cert
		cfg.TLSKey = cfg.TLSSettings.Key
		if cfg.TLSMode == "" {
			switch {
			case cfg.TLSCA != "":
				cfg.TLSMode = "verify-full"
			case cfg.TLSCert != "" && cfg.TLSKey != "":
				cfg.TLSMode = "require"
			}
		}
		cfg.TLSSettings.Mode = cfg.TLSMode
		cfg.TLS = cfg.TLSMode != "" && cfg.TLSMode != "off"
		cfg.TLSSkipVerify = cfg.TLSMode == "require"
	}
	cfg.MinIdle = 2
	cfg.Prefix = cfg.KeyPrefix
	cfg.Cluster = len(cfg.ClusterNodes) > 0
	return nil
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
	Read              RateLimitClass             `yaml:"read"`
	Write             RateLimitClass             `yaml:"write"`
	Health            RateLimitClass             `yaml:"health"`
	Strict            RateLimitClass             `yaml:"strict"`
	AuthFailures      RateLimitAuthFailureConfig `yaml:"auth_failures"`
	FileUpload        RateLimitClass             `yaml:"file_upload"`
	GlobalBurst       int                        `yaml:"global_burst"`
	MaxActiveRequests int                        `yaml:"max_active_requests"`
}

const (
	MaxRateLimitRequests = 1_000_000
	MaxRateLimitWindow   = 86_400
	MaxActiveRequests    = 65_536
)

func defaultMaxActiveRequests() int {
	requests := runtime.NumCPU() * 64
	if requests < 32 {
		return 32
	}
	if requests > 4096 {
		return 4096
	}
	return requests
}

func defaultRateLimitConfig() RateLimitConfig {
	return RateLimitConfig{
		Read:              RateLimitClass{Requests: 120, Window: 60},
		Write:             RateLimitClass{Requests: 10, Window: 60},
		Health:            RateLimitClass{Requests: 120, Window: 60},
		Strict:            RateLimitClass{Requests: 10, Window: 900},
		AuthFailures:      RateLimitAuthFailureConfig{Requests: 5, Window: 900, PrefixRequests: 20, GlobalRequests: 1000},
		FileUpload:        RateLimitClass{Requests: 10, Window: 3600},
		GlobalBurst:       240,
		MaxActiveRequests: defaultMaxActiveRequests(),
	}
}

// SchedulerConfig holds the canonical scheduler settings and runtime update data.
type SchedulerConfig struct {
	// Timezone used to evaluate cron expressions (PART 19 "Core Requirements").
	// Empty or invalid falls back to UTC.
	Timezone      string `yaml:"timezone"`
	CatchUpWindow string `yaml:"-"`
	Enabled       bool   `yaml:"-"`
	MaxRetries    int    `yaml:"-"`
	RetryDelay    string `yaml:"-"`

	Tasks SchedulerTasksConfig `yaml:"tasks"`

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

	// These runtime values are copied from the root update settings before the
	// scheduler starts; persisted update settings live under update.*.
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
	RetryOnFail bool   `yaml:"-"`
	RetryDelay  string `yaml:"-"`
}

// WebConfig holds web frontend settings
type WebConfig struct {
	CORS     string            `yaml:"cors"`
	Security WebSecurityConfig `yaml:"security"`
	Headers  WebHeadersConfig  `yaml:"headers"`
	CSP      WebCSPConfig      `yaml:"csp"`
	HSTS     WebHSTSConfig     `yaml:"hsts"`
	CSRF     CSRFConfig        `yaml:"csrf"`
	Reports  WebReportsConfig  `yaml:"reports"`
	LLMS     LLMSConfig        `yaml:"llms"`
}

// AnnouncementsConfig contains site-wide service notices shown to visitors.
type AnnouncementsConfig struct {
	Messages []AnnouncementConfig `yaml:"messages" json:"messages"`
}

// AnnouncementConfig is one scheduled site-wide service notice.
type AnnouncementConfig struct {
	ID          string `yaml:"id" json:"id"`
	Type        string `yaml:"type" json:"type"`
	Title       string `yaml:"title" json:"title"`
	Message     string `yaml:"message" json:"message"`
	Start       string `yaml:"start" json:"start"`
	End         string `yaml:"end" json:"end"`
	Dismissible bool   `yaml:"dismissible" json:"dismissible"`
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
	COOP                string `yaml:"coop" json:"coop"`
	COEP                string `yaml:"coep" json:"coep"`
	CORP                string `yaml:"corp" json:"corp"`
	OriginAgentCluster  bool   `yaml:"origin_agent_cluster" json:"origin_agent_cluster"`
	CrossDomainPolicies string `yaml:"cross_domain_policies" json:"cross_domain_policies"`
	DNSPrefetchControl  string `yaml:"dns_prefetch_control" json:"dns_prefetch_control"`
	HonorGPC            bool   `yaml:"honor_gpc" json:"honor_gpc"`
	HonorDNT            bool   `yaml:"honor_dnt" json:"honor_dnt"`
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
	Registration  RegistrationConfig `yaml:"registration"`
	ReservedNames []string           `yaml:"reserved_names"`
	Roles         UserRolesConfig    `yaml:"roles"`
	Profile       ProfileConfig      `yaml:"profile"`
}

// UserRolesConfig describes YAML-seeded roles for regular-user accounts.
type UserRolesConfig struct {
	Available   []string            `yaml:"available"`
	Default     string              `yaml:"default"`
	Permissions map[string][]string `yaml:"permissions"`
}

// RegistrationConfig holds registration settings
type RegistrationConfig struct {
	Mode                     string   `yaml:"mode"`
	RequireEmailVerification bool     `yaml:"require_email_verification"`
	AllowedEmailDomains      []string `yaml:"allowed_email_domains"`
	BlockedEmailDomains      []string `yaml:"blocked_email_domains"`
	InviteExpiration         string   `yaml:"-"`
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

// NormalizedMode returns the supported registration mode, defaulting invalid
// values to open (PART 34).
func (r RegistrationConfig) NormalizedMode() string {
	switch m := strings.ToLower(strings.TrimSpace(r.Mode)); m {
	case "open", "private":
		return m
	default:
		return "open"
	}
}

// PublicSelfRegistrationAllowed reports whether an unauthenticated visitor may
// create their own account. Only the "open" mode permits public self-service
// registration (PART 34); private mode forbids it.
func (r RegistrationConfig) PublicSelfRegistrationAllowed() bool {
	return r.NormalizedMode() == "open"
}

// InviteAcceptanceAllowed reports whether a valid user-registration invite or
// activation link may still be consumed under the current mode. Invites are
// honored in both supported modes (PART 34).
func (r RegistrationConfig) InviteAcceptanceAllowed() bool {
	return true
}

// ProfileConfig holds user profile settings
type ProfileConfig struct {
	AllowDisplayName bool `yaml:"allow_display_name"`
	AllowAvatar      bool `yaml:"allow_avatar"`
	AllowBio         bool `yaml:"allow_bio"`
}

// OrganizationsConfig holds organization settings
type OrganizationsConfig struct {
	Enabled    bool              `yaml:"-"`
	Creation   OrgCreationConfig `yaml:"creation"`
	MaxPerUser int               `yaml:"-"`
	Roles      []string          `yaml:"-"`
	Invites    OrgInvitesConfig  `yaml:"-"`
	Tokens     OrgTokensConfig   `yaml:"tokens"`
	Profile    OrgProfileConfig  `yaml:"-"`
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
	MaxExpiry      string `yaml:"max_expiry"`
	ExpirationDays int    `yaml:"-"`
	MaxExpiryDays  int    `yaml:"-"`
}

// OrgProfileConfig controls default organization profile behavior.
type OrgProfileConfig struct {
	DefaultVisibility string `yaml:"default_visibility"`
}

// OrgMembersConfig controls organization membership defaults.
type OrgMembersConfig struct {
	DefaultRole  string `yaml:"-"`
	Require2FA   bool   `yaml:"require_mfa"`
	AllowInvites bool   `yaml:"-"`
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
	if path == "auth.ldap.providers" || path == "auth.oidc.providers" || path == "auth.saml.providers" {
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
	if path != "auth.saml.providers" {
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

func readRegularConfigFile(name string) ([]byte, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect opened configuration file %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("configuration path %s must be a regular file, found %s", name, info.Mode())
	}
	return io.ReadAll(file)
}

func loadConfigLayer(name string, allowRemembered bool) (map[string]any, []configInvalidKey, []byte, bool) {
	data, err := readRegularConfigFile(name)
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
	dir := filepath.Join(configDir, "server.d")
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

func warnSymlinkDropIn(path, message string) {
	if _, warned := symlinkDropInWarnings.LoadOrStore(path, struct{}{}); !warned {
		fmt.Fprintf(os.Stderr, "config: warning: symlinked drop-in %s: %s\n", path, message)
	}
}

func mergeConfigFile(merged, defaults map[string]any, name string, allowRemembered bool) map[string]any {
	layer, invalid, data, ok := loadConfigLayer(name, allowRemembered)
	if !ok {
		return merged
	}
	invalid = normalizeMaxActiveRequestsLayer(layer, invalid, name, data)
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
	var rememberedData []byte
	if filepath.Base(name) != "secrets.yml" {
		var removed []string
		layer, removed = removeUnknownConfigKeys(name, data, defaults)
		if len(removed) > 0 {
			rememberedData, _ = yaml.Marshal(layer)
			filtered := invalid[:0]
			for _, item := range invalid {
				unknown := false
				for _, path := range removed {
					if item.path == path || strings.HasPrefix(item.path, path+".") {
						unknown = true
						break
					}
				}
				if !unknown {
					filtered = append(filtered, item)
				}
			}
			invalid = filtered
		}
	}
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
	if raw, exists := configPathValue(layer, "privacy"); exists {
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
					if _, explicitlySet := configPathValue(layer, "privacy."+layerPath); !explicitlySet {
						continue
					}
					fullPath := "privacy." + path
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
	if rememberedData == nil {
		rememberedData = data
	}
	loadedConfigFiles.Store(name, append([]byte(nil), rememberedData...))
	fmt.Fprintf(os.Stderr, "config: loaded %s\n", name)
	return candidate
}

func normalizeMaxActiveRequestsLayer(layer map[string]any, invalid []configInvalidKey, name string, data []byte) []configInvalidKey {
	const keyPath = "limit.max_active_requests"
	cleanInvalid := make([]configInvalidKey, 0, len(invalid))
	var recordedInvalid *configInvalidKey
	for _, item := range invalid {
		if item.path == keyPath {
			if recordedInvalid == nil {
				copy := item
				recordedInvalid = &copy
			}
			continue
		}
		cleanInvalid = append(cleanInvalid, item)
	}

	rawValue, exists := configPathValue(layer, keyPath)
	if exists && rawValue == nil {
		removeConfigMapPath(layer, []string{"limit", "max_active_requests"})
		return cleanInvalid
	}
	if recordedInvalid != nil {
		removeConfigMapPath(layer, []string{"limit", "max_active_requests"})
		fmt.Fprintf(os.Stderr, "config: warning: invalid %s line %d key %s: %s; using lower-layer value\n", name, recordedInvalid.line, keyPath, recordedInvalid.why)
		return cleanInvalid
	}
	if !exists {
		return cleanInvalid
	}
	value, isInteger := rawValue.(int)
	if isInteger && value >= 1 && value <= MaxActiveRequests {
		return cleanInvalid
	}
	removeConfigMapPath(layer, []string{"limit", "max_active_requests"})
	fmt.Fprintf(os.Stderr, "config: warning: invalid %s line %d key %s: expected an integer from 1 through %d; using lower-layer value\n", name, configLineForPath(data, keyPath), keyPath, MaxActiveRequests)
	return cleanInvalid
}

func removeConfigMapPath(root map[string]any, path []string) {
	if root == nil || len(path) == 0 {
		return
	}
	if len(path) == 1 {
		delete(root, path[0])
		return
	}
	child, ok := root[path[0]].(map[string]any)
	if ok {
		removeConfigMapPath(child, path[1:])
	}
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
	add("consent.message_sold", !length(p.Consent.MessageIfSold, 2000))
	add("retention.period", !length(p.Retention.Period, 2000))
	version := p.Consent.PolicyVersion
	validVersion := utf8.ValidString(version) && len(version) >= 1 && len(version) <= 32
	for _, r := range version {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', strings.ContainsRune("._-", r):
		default:
			validVersion = false
		}
	}
	add("consent.policy_version", !validVersion)
	policyURL := p.Consent.PolicyURL
	parsed, err := url.Parse(policyURL)
	validURL := err == nil && ((strings.HasPrefix(policyURL, "/") && !strings.HasPrefix(policyURL, "//") && parsed.Scheme == "" && parsed.Host == "") || (parsed.Scheme == "https" && parsed.Host != ""))
	add("consent.policy_url", !validURL)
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

// Load loads configuration from server.yml, ordered server.d drop-ins, and secrets.yml.
func LoadServerConfigFromDir(configDir string) (*ServerConfig, error) {
	resolvedConfigDir, err := paths.ResolveDirectory(configDir)
	if err != nil {
		return nil, fmt.Errorf("resolve configuration directory: %w", err)
	}
	configDir = resolvedConfigDir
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
	if err := moveOperatorSetSecrets(configDir); err != nil {
		return nil, fmt.Errorf("move operator-set credentials: %w", err)
	}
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
	merged := mergeConfigFile(defaults, defaults, configPath, true)
	dropIns := loadDropInFiles(configDir)
	for _, path := range dropIns {
		merged = mergeConfigFile(merged, defaults, path, true)
	}
	if secretsReadable {
		if _, err := os.Stat(secretsPath); err == nil {
			if err := os.Chmod(secretsPath, 0600); err != nil {
				fmt.Fprintf(os.Stderr, "config: warning: cannot set secrets.yml mode 0600: %v\n", err)
			}
			merged = mergeConfigFile(merged, defaults, secretsPath, true)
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
	if !firstRun {
		version, _, _, versionErr := InspectConfigSpecVersion(configDir)
		if versionErr != nil {
			return nil, fmt.Errorf("inspect saved specification version: %w", versionErr)
		}
		cfg.Server.SpecVersion = version
	}
	cfg.Server.Scheduler = cfg.Scheduler
	if cfg.Server.Scheduler.Tasks == nil {
		cfg.Server.Scheduler.Tasks = make(SchedulerTasksConfig)
	}
	geoIPTask := cfg.Server.Scheduler.Tasks["geoip_update"]
	cfg.Server.Scheduler.GeoIPUpdateCron = geoIPTask.Schedule
	cfg.Server.Scheduler.GeoIPUpdateEnabled = geoIPTask.Enabled
	cfg.Server.Scheduler.Tasks["geoip_update"] = geoIPTask

	var i2pPresence struct {
		Tor struct {
			Enabled *bool `yaml:"enabled"`
		} `yaml:"tor"`
		I2P struct {
			Enabled *bool `yaml:"enabled"`
		} `yaml:"i2p"`
	}
	if err := yaml.Unmarshal(data, &i2pPresence); err != nil {
		return nil, fmt.Errorf("failed to parse I2P config presence: %w", err)
	}
	cfg.Server.Tor.EnabledSet = i2pPresence.Tor.Enabled != nil
	configuredI2P := i2pPresence.I2P.Enabled != nil
	cfg.Server.I2P.EnabledSet = configuredI2P
	cfg.Server.I2P.PersistEnabled = cfg.Server.I2P.EnabledSet
	if !cfg.Server.I2P.EnabledSet {
		cfg.Server.I2P.Enabled = isContainerDefault()
	}
	// Ensure the generated encryption key remains available when the secret
	// file has no operator-supplied value.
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
		smtpPassword, found, err := GetSecretValue(configDir, "notify.email.smtp.password")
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
	cfg.Server.Backup.Encryption.Enabled = cfg.Server.Backup.Encryption.Password != ""
	cfg.Backup = cfg.Server.Backup
	if err := decryptDNSCredentialValues(&cfg); err != nil {
		return nil, err
	}
	if normalizeDatabaseDriver(cfg.Server.Database.Driver) == "libsql" && cfg.Server.Database.SSLCA != "" {
		libSQLCAWarning.Do(func() {
			fmt.Fprintln(os.Stderr, "config: db.tls.ca is ignored for libSQL; add the CA to the system trust store")
		})
	}
	if err := Validate(&cfg); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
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
	return &cfg, nil
}

// LoadServerConfigForReload loads a candidate from an isolated copy so a
// rejected edit never rewrites an operator's source files.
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

// ValidateReloadSources checks every current configuration source before reload.
func ValidateReloadSources(configDir string) error {
	if err := ensurePrivateConfigSources(configDir); err != nil {
		return err
	}
	paths := []string{filepath.Join(configDir, "server.yml"), filepath.Join(configDir, "secrets.yml")}
	dropInDir := filepath.Join(configDir, "server.d")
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

func seedFirstRunEnvironment(configDir string, cfg *ServerConfig) error {
	if value, present := os.LookupEnv("I2P_ENABLED"); present {
		if enabled, err := ParseBool(value, cfg.Server.I2P.Enabled); err == nil {
			if err := SetServerValues(configDir, map[string]any{"i2p.enabled": enabled}); err != nil {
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
			branding["branding.title"] = name
		}
		if tagline != "" {
			branding["branding.tagline"] = tagline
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
		if ignored := nonEmptyEnvironmentNames("DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"); len(ignored) > 0 {
			fmt.Fprintf(os.Stderr, "config: DATABASE_URL takes precedence; ignoring %s\n", strings.Join(ignored, ", "))
		}
	} else if err := seedDatabaseFields(configDir, cfg); err != nil {
		return err
	}
	if cacheURL != "" {
		if err := setInitialConnectionValue(configDir, cfg, "db.cache", "url", cacheURL); err != nil {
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
		values["db.user"] = value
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
		values["db.cache.type"] = typeValue
	}
	if host != "" {
		values["db.cache.host"] = host
	}
	if raw := strings.TrimSpace(os.Getenv("CACHE_PORT")); raw != "" && !strings.HasPrefix(strings.ToLower(host), "unix://") {
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			port = 6379
			fmt.Fprintln(os.Stderr, "config: invalid CACHE_PORT; using 6379")
		}
		values["db.cache.port"] = port
	}
	if raw := strings.TrimSpace(os.Getenv("CACHE_DB")); raw != "" {
		database, err := strconv.Atoi(raw)
		if err != nil || database < 0 {
			database = 0
			fmt.Fprintln(os.Stderr, "config: invalid CACHE_DB; using 0")
		}
		values["db.cache.db"] = database
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_USER")); value != "" {
		values["db.cache.user"] = value
	}
	if len(values) > 0 {
		if err := SetServerValues(configDir, values); err != nil {
			return err
		}
	}
	if password := os.Getenv("CACHE_PASSWORD"); password != "" {
		return setInitialConnectionValue(configDir, cfg, "db.cache", "password", password)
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
	}{{"db.url", &cfg.Server.Database.URL}, {"db.password", &cfg.Server.Database.Password}, {"db.token", &cfg.Server.Database.Token}, {"db.cache.url", &cfg.Server.Cache.URL}, {"db.cache.password", &cfg.Server.Cache.Password}, {"backup.encryption.password", &cfg.Server.Backup.Encryption.Password}} {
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

func decryptDNSCredentialValues(cfg *ServerConfig) error {
	credentials := cfg.Server.SSL.LetsEncrypt.DNS.Credentials
	if len(credentials) == 0 {
		return nil
	}
	containsEncrypted := false
	for _, value := range credentials {
		containsEncrypted = containsEncrypted || strings.HasPrefix(value, secretValueEncryptionPrefix)
	}
	if !containsEncrypted {
		return nil
	}
	if cfg.Server.Security.EncryptionKey == "" {
		return errors.New("decrypt ssl.letsencrypt.dns.credentials: encryption key is unavailable")
	}
	key, err := crypto.DecodeKey(cfg.Server.Security.EncryptionKey)
	if err != nil {
		return fmt.Errorf("decode configuration encryption key: %w", err)
	}
	for name, value := range credentials {
		if !strings.HasPrefix(value, secretValueEncryptionPrefix) {
			continue
		}
		decoded, err := DecryptSecretValue(key, value)
		if err != nil {
			return fmt.Errorf("decrypt ssl.letsencrypt.dns.credentials.%s: %w", name, err)
		}
		credentials[name] = decoded
	}
	return nil
}

func warnIgnoredInitEnvironment(cfg *ServerConfig) {
	for _, item := range []struct{ name, env, saved string }{
		{"APPLICATION_NAME", os.Getenv("APPLICATION_NAME"), cfg.Server.Branding.Title},
		{"APPLICATION_TAGLINE", os.Getenv("APPLICATION_TAGLINE"), cfg.Server.Branding.Tagline},
		{"DB_TYPE", normalizeDatabaseDriver(os.Getenv("DB_TYPE")), cfg.Server.Database.Driver},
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
	resolvedConfigDir, err := paths.ResolveDirectory(configDir)
	if err != nil {
		return fmt.Errorf("resolve config directory: %w", err)
	}
	configDir = resolvedConfigDir
	configPath, err := paths.ResolveRegularFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		return fmt.Errorf("resolve config file: %w", err)
	}

	// Ensure directory exists
	if _, err := paths.EnsureDirectory(configDir); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}
	configTargetDir := filepath.Dir(configPath)
	if _, err := paths.EnsureDirectory(configTargetDir); err != nil {
		return fmt.Errorf("failed to create config target directory: %w", err)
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
	temp, err := os.CreateTemp(configTargetDir, ".server-*.tmp")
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
	directory, err := os.Open(configTargetDir)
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
	contactFQDN := defaultContactMailboxFQDN()
	adminContactEmail := contactMailboxEmail("webmaster", contactFQDN)

	cfg := &ServerConfig{
		Notify: OperationalNotifyConfig{
			DiskLow:       DiskLowNotifyConfig{Threshold: 85, Enabled: true, ThresholdPercent: 85, Repeat: "24h"},
			DatabaseError: DatabaseErrorNotifyConfig{Enabled: true, Failures: 3, Repeat: "24h"},
		},
		Data: DataConfig{
			CVE:   CVEDataConfig{Source: "https://nvd.nist.gov/feeds/json/cve/2.0"},
			Trivy: TrivyDataConfig{Enabled: false, Source: "ghcr.io/aquasecurity/trivy-db:2"},
		},
		Output:    OutputConfig{Color: "auto"},
		RateLimit: defaultRateLimitConfig(),
		User: UserConfig{
			Auth: UserAuthConfig{Require2FA: false, Allow2FA: true, PartialSessionTTL: "5m"},
			Registration: RegistrationConfig{
				Mode:                     "open",
				RequireEmailVerification: true,
				AllowedEmailDomains:      []string{},
				BlockedEmailDomains:      []string{},
				InviteExpiration:         DefaultInviteExpiration,
			},
			Roles: UserRolesConfig{
				Available: []string{"admin", "moderator", "user"},
				Default:   "user",
				Permissions: map[string][]string{
					"admin":     {"read", "write", "delete", "moderate"},
					"moderator": {"read", "write", "moderate"},
					"user":      {"read"},
				},
			},
			Profile: ProfileConfig{AllowDisplayName: true, AllowAvatar: true, AllowBio: true},
		},
		Logs: LogsConfig{
			Rotate: "weekly,50MB", Keep: "0", Compress: true,
			Access:   AccessLogConfig{Type: "apache", File: "access.log", Rotate: "monthly"},
			Server:   LogTypeConfig{Type: "text", File: "server.log"},
			Error:    ErrorLogConfig{Type: "text", File: "error.log"},
			Security: SecurityLogConfig{Type: "fail2ban", File: "security.log"},
			Syslog: SyslogLogConfig{
				Transport: "udp", AppName: "caslink", Facility: "user", TLSVerifyPeer: true,
				TLS: SyslogTLSConfig{Verify: true},
			},
			Debug: DebugLogConfig{Format: "text", File: "debug.log"},
			Audit: AuditLogConfig{
				Enabled: true, Filename: "audit.log", Format: "ocsf", Rotate: "daily", Keep: "0",
				Events:           map[string]bool{"authentication": true, "configuration": true, "security": true, "tokens": true, "users": true, "backup": true, "server": true, "cluster": true, "token_usage": false},
				IncludeUserAgent: true,
			},
		},
		Healthz: HealthzConfig{RootAlias: false},
		Server: ServerSettings{
			SpecVersion:  RecordedSpecVersion(),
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
			Maintenance: MaintenanceConfig{
				SelfHealing: MaintenanceSelfHealingConfig{RetryInterval: "30s", MaxAttempts: 0},
				Cleanup:     MaintenanceCleanupConfig{DiskThreshold: 90, LogRetentionDays: 7},
				Notify:      MaintenanceNotifyConfig{OnEnter: true, OnExit: true},
			},
			Branding: BrandingConfig{
				Title:        "Caslink",
				Tagline:      "",
				Description:  "",
				LogoURL:      "",
				FaviconURL:   "",
				DefaultTheme: "dark",
			},
			SEO: SEOConfig{
				Keywords: []string{},
			},
			AdminPath: defaultAdminPath,
			Contact: ContactConfig{
				Admin: ContactRecipient{
					Email: adminContactEmail,
				},
				Security: ContactRecipient{
					Email: contactMailboxEmail("security", contactFQDN),
				},
				Abuse: ContactRecipient{
					Email: contactMailboxEmail("abuse", contactFQDN),
				},
				Postmaster: ContactPostmaster{
					Email: contactMailboxEmail("postmaster", contactFQDN),
				},
				General: ContactRecipient{
					Email: "",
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
					Expiry:     "30d",
					CookieName: "admin_session",
					// Admin sessions have a 30-day absolute lifetime.
					MaxAge: 2592000,
					// Sessions expire after 24 hours without activity.
					IdleTimeout: 86400,
				},
				User: SessionCookieConfig{
					Expiry:     "7d",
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
				DefaultLanguage:    "en",
				AvailableLanguages: langreg.Codes(),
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
				EnabledMode: "auto",
				Enabled:     false,
				Cert:        "",
				Key:         "",
				MinVersion:  "TLS1.2",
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
				Pool:     DatabasePoolConfig{MaxOpen: 25, MaxIdle: 5, MaxLifetime: "5m", MaxIdleTime: "1m"},
				Cache: CacheConfig{
					Type: "memory", Host: "localhost", Port: 6379,
					PoolSize: 10, MinIdle: 2, Timeout: "5s", KeyPrefix: "caslink:", Prefix: "caslink:",
					Path: "{data_dir}/db/cache.db", SyncInterval: "30s", MaxAge: "1h",
				},
				Sync: DatabaseSyncConfig{Enabled: true, Interval: "5s"},
			},
			Auth: AuthConfig{
				OIDC: OIDCAuthConfig{Enabled: false, Providers: nil},
				LDAP: LDAPAuthConfig{Enabled: false, Providers: nil},
				SAML: SAMLAuthConfig{Enabled: false, Providers: nil},
			},
			Scheduler: SchedulerConfig{
				Timezone:                      "America/New_York",
				Tasks:                         SchedulerTasksConfig{},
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
				GeoIPUpdateCron:               randomizedSchedulerSchedule("geoip_update"),
				GeoIPUpdateEnabled:            true,
				BlocklistUpdateCron:           randomizedSchedulerSchedule("blocklist_update"),
				BlocklistUpdateEnabled:        true,
				CVEUpdateCron:                 randomizedSchedulerSchedule("cve_update"),
				CVEUpdateEnabled:              true,
				UpdateCheckCron:               randomizedSchedulerSchedule("update_check"),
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
				MFA:       MFAConfig{Enabled: false, Methods: []string{"totp", "passkey"}},
				Allowlist: []AllowlistConfigEntry{},
				Blocklists: BlocklistsConfig{
					Enabled:      true,
					Sources:      []string{},
					AutoUpdate:   true,
					ExtraSources: []BlocklistExtraSource{},
					Action:       "reject",
					LogBlocked:   true,
				},
				Reports:        SecurityReportsConfig{Retention: "365d", RetentionDays: 365},
				IPBlocks:       IPBlocksConfig{Enabled: true, FirstDuration: "1h", MaxDuration: "7d", HistoryRetentionDays: 90},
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
				Tokens:     OrgTokensConfig{MaxExpiry: "365d", ExpirationDays: 90, MaxExpiryDays: 365},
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
				WebUI: WebUIConfig{Position: "top-right", Duration: 3, WarningDuration: 5},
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
				Enabled:                   true,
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
		Announcements: AnnouncementsConfig{Messages: []AnnouncementConfig{}},
		Web: WebConfig{
			Headers: WebHeadersConfig{
				COOP: "unsafe-none", COEP: "unsafe-none", CORP: "cross-origin",
				OriginAgentCluster: true, CrossDomainPolicies: "none",
				HonorGPC: true, HonorDNT: false,
			},
			CSP:     WebCSPConfig{Enabled: true, Mode: "enforce", ReportsEnabled: true, ReportsSampleRate: 1},
			HSTS:    WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63072000, IncludeSubdomains: true, Preload: true},
			CSRF:    CSRFConfig{Enabled: true, Secure: "auto"},
			Reports: WebReportsConfig{RateLimitPerMinute: 60, RateLimitPerIPBurst: 10},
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
	cfg.Cache = cfg.Server.Database.Cache
	cfg.Server.Cache = cfg.Server.Database.Cache
	cfg.Security = cfg.Server.Security
	cfg.Branding = cfg.Server.Branding
	cfg.Contact = cfg.Server.Contact
	cfg.Session = cfg.Server.Session
	cfg.Auth = cfg.Server.Auth
	cfg.Org = cfg.Server.Orgs
	cfg.Restore = cfg.Server.Restore
	cfg.Compression = cfg.Server.Compression
	cfg.Metric = cfg.Server.Metrics
	cfg.MFA = cfg.Server.Security.MFA
	cfg.Backup = cfg.Server.Backup
	cfg.Update = cfg.Server.Update
	cfg.GeoIP = cfg.Server.GeoIP
	cfg.Privacy = cfg.Server.Privacy
	cfg.Compliance = cfg.Server.Compliance
	cfg.Analytics = cfg.Server.Tracking
	cfg.SEO = cfg.Server.SEO
	cfg.Page = cfg.Server.Pages
	cfg.I18n = cfg.Server.I18n
	cfg.Cluster = cfg.Server.Cluster
	cfg.Tor = cfg.Server.Tor
	cfg.I2P = cfg.Server.I2P
	cfg.Proxy = ProxyConfigFromTrustedProxies(cfg.Server.TrustedProxies)
	cfg.Web.CSRF = cfg.Server.CSRF
	cfg.Server.Users = UsersConfig{
		Registration:  cfg.User.Registration,
		ReservedNames: append([]string(nil), cfg.User.ReservedNames...),
		Roles:         cfg.User.Roles,
		Profile:       cfg.User.Profile,
	}
	cfg.Server.Scheduler.Tasks = defaultSchedulerTasks()
	return cfg
}

func defaultContactMailboxFQDN() string {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("MODE")))
	switch mode {
	case "dev", "devel":
		mode = "development"
	case "", "prod":
		mode = "production"
	}
	devMode := mode == "development" || mode == "debug"
	contactFQDN := StartupFQDN(splitDomainsMode(os.Getenv("DOMAIN"), devMode), mode)
	contactFQDN = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(contactFQDN)), ".")
	if IsValidHost(contactFQDN, devMode, "caslink") && net.ParseIP(contactFQDN) == nil && !isLocalhost(contactFQDN) {
		return contactFQDN
	}
	unresolvedContactFQDNInfo.Do(func() {
		fmt.Fprintln(os.Stderr, "config: INFO contact role mailbox defaults are empty because the FQDN is unresolved")
	})
	return ""
}

func contactMailboxFQDN(candidate string) string {
	candidate = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candidate)), ".")
	if IsValidHost(candidate, false, "caslink") {
		return candidate
	}
	unresolvedContactFQDNInfo.Do(func() {
		fmt.Fprintln(os.Stderr, "config: INFO contact role mailbox defaults are empty because the FQDN is unresolved")
	})
	return ""
}

func contactMailboxEmail(role, fqdn string) string {
	if fqdn == "" {
		return ""
	}
	return role + "@" + fqdn
}

func defaultSchedulerTasks() SchedulerTasksConfig {
	tasks := SchedulerTasksConfig{
		"geoip_update":      {Schedule: randomizedSchedulerSchedule("geoip_update"), Enabled: true, RetryOnFail: true, RetryDelay: "1h"},
		"blocklist_update":  {Schedule: randomizedSchedulerSchedule("blocklist_update"), Enabled: true, RetryOnFail: true, RetryDelay: "1h"},
		"cve_update":        {Schedule: randomizedSchedulerSchedule("cve_update"), Enabled: true, RetryOnFail: true, RetryDelay: "5m"},
		"update_check":      {Schedule: randomizedSchedulerSchedule("update_check"), Enabled: true},
		"public_ip_refresh": {Enabled: true},
		"backup_daily":      {Schedule: "0 2 * * *", Enabled: true},
		"backup_hourly":     {Schedule: "@hourly", Enabled: false},
	}
	return tasks
}

// Validate validates the configuration, warning on invalid values and replacing
// them with safe defaults per AI.md PART 12: "If config setting is invalid,
// warn and replace with default. Never fail startup."
func Validate(cfg *ServerConfig) error {
	if cfg.Server.SSL.InvalidEnabled {
		fmt.Fprintln(os.Stderr, "config: ssl.enabled is invalid — defaulting to auto")
		cfg.Server.SSL.InvalidEnabled = false
	}
	validateContactWebhookConfig(&cfg.Server.Contact)
	cfg.Contact = cfg.Server.Contact
	validateDNSCredentialNames(&cfg.Server.SSL.LetsEncrypt.DNS.Credentials)
	cfg.Server.SSL.LetsEncrypt.DNSProvider = cfg.Server.SSL.LetsEncrypt.DNS.Provider
	cfg.SSL = cfg.Server.SSL
	validateI18nConfig(&cfg.Server.I18n)
	if cfg.Notify.DatabaseError.Failures < 1 {
		fmt.Fprintln(os.Stderr, "config: notify.database_error.failures is invalid — defaulting to 3")
		cfg.Notify.DatabaseError.Failures = 3
	}
	if repeat, err := time.ParseDuration(cfg.Notify.DatabaseError.Repeat); err != nil || repeat <= 0 {
		fmt.Fprintln(os.Stderr, "config: notify.database_error.repeat is invalid — defaulting to 24h")
		cfg.Notify.DatabaseError.Repeat = "24h"
	}
	if cfg.Notify.DiskLow.Threshold < 0 || cfg.Notify.DiskLow.Threshold > 100 {
		fmt.Fprintln(os.Stderr, "config: notify.disk_low.threshold is invalid — defaulting to 85")
		cfg.Notify.DiskLow.Threshold = 85
	}
	cfg.Notify.DiskLow.Enabled = cfg.Notify.DiskLow.Threshold > 0
	cfg.Notify.DiskLow.ThresholdPercent = cfg.Notify.DiskLow.Threshold
	if repeat, err := time.ParseDuration(cfg.Notify.DiskLow.Repeat); err != nil || repeat <= 0 {
		fmt.Fprintln(os.Stderr, "config: notify.disk_low.repeat is invalid — defaulting to 24h")
		cfg.Notify.DiskLow.Repeat = "24h"
	}
	validateSecurityData(&cfg.Data)
	if _, valid := ParseClusterPruneAfter(cfg.Server.Cluster.PruneAfter); !valid {
		fmt.Fprintln(os.Stderr, "config: cluster.prune_after is invalid — defaulting to 1h")
		cfg.Server.Cluster.PruneAfter = "1h"
		cfg.Cluster.PruneAfter = "1h"
	}
	if cfg.Server.PublicOrigin != "" && !validPublicOrigin(cfg.Server.PublicOrigin) {
		fmt.Fprintln(os.Stderr, "config: server.public_origin is invalid — treating as unset")
		cfg.Server.PublicOrigin = ""
	}
	if cfg.Announcements.Messages == nil {
		cfg.Announcements.Messages = []AnnouncementConfig{}
	}
	seenAnnouncementIDs := map[string]bool{}
	validAnnouncements := make([]AnnouncementConfig, 0, len(cfg.Announcements.Messages))
	for _, announcement := range cfg.Announcements.Messages {
		start, startErr := time.Parse(time.RFC3339, announcement.Start)
		end, endErr := time.Parse(time.RFC3339, announcement.End)
		validID := len(announcement.ID) > 0 && len(announcement.ID) <= 64
		for _, char := range announcement.ID {
			switch {
			case char >= 'a' && char <= 'z', char >= '0' && char <= '9', char == '-':
			default:
				validID = false
			}
		}
		validType := announcement.Type == "info" || announcement.Type == "warning" || announcement.Type == "error" || announcement.Type == "success"
		if !validID || seenAnnouncementIDs[announcement.ID] || !validType || strings.TrimSpace(announcement.Title) == "" || len(announcement.Title) > 200 || strings.TrimSpace(announcement.Message) == "" || len(announcement.Message) > 10000 || announcement.Start != "" && startErr != nil || announcement.End != "" && endErr != nil || announcement.Start != "" && announcement.End != "" && !end.After(start) {
			fmt.Fprintf(os.Stderr, "config: invalid announcements.messages entry %q — skipping\n", announcement.ID)
			continue
		}
		seenAnnouncementIDs[announcement.ID] = true
		validAnnouncements = append(validAnnouncements, announcement)
	}
	cfg.Announcements.Messages = validAnnouncements
	if cfg.Output.Color == "" {
		cfg.Output.Color = "auto"
	}
	if cfg.Output.Color != "auto" && cfg.Output.Color != "yes" && cfg.Output.Color != "no" {
		fmt.Fprintln(os.Stderr, "config: output.color is invalid — defaulting to auto")
		cfg.Output.Color = "auto"
	}
	validateTokenPolicy(&cfg.Server.Security.Tokens)
	validateBlocklists(&cfg.Server.Security.Blocklists)
	if cfg.Logs.Access.Type == "" {
		cfg.Logs.Access.Type = "apache"
	}
	if err := ValidateLogFormat("access", cfg.Logs.Access.Type); err != nil {
		fmt.Fprintln(os.Stderr, "config: logging.access_log.format is invalid — defaulting to apache")
		cfg.Logs.Access.Type = "apache"
	}
	if cfg.Logs.Access.Type == "custom" && strings.TrimSpace(cfg.Logs.Access.Custom) == "" {
		fmt.Fprintln(os.Stderr, "config: logging.access_log.pattern is empty — defaulting to apache")
		cfg.Logs.Access.Type = "apache"
	}
	if cfg.Logs.Security.Type == "" {
		cfg.Logs.Security.Type = "fail2ban"
	}
	if err := ValidateLogFormat("security", cfg.Logs.Security.Type); err != nil {
		fmt.Fprintln(os.Stderr, "config: logging.security_log.format is invalid — defaulting to fail2ban")
		cfg.Logs.Security.Type = "fail2ban"
	}
	cfg.Logs.Server.Type = "text"
	cfg.Logs.Error.Type = "text"
	cfg.Logs.Debug.Format = "text"
	cfg.Logs.Audit.Enabled = true
	if cfg.Logs.Access.File == "" {
		cfg.Logs.Access.File = "access.log"
	}
	if cfg.Logs.Server.File == "" {
		cfg.Logs.Server.File = "server.log"
	}
	if cfg.Logs.Error.File == "" {
		cfg.Logs.Error.File = "error.log"
	}
	if cfg.Logs.Security.File == "" {
		cfg.Logs.Security.File = "security.log"
	}
	if cfg.Logs.Debug.File == "" {
		cfg.Logs.Debug.File = "debug.log"
	}
	cfg.Logs.Level = strings.ToLower(strings.TrimSpace(cfg.Logs.Level))
	switch cfg.Logs.Level {
	case "", "debug", "info", "warn", "error":
	default:
		fmt.Fprintf(os.Stderr, "config: invalid logging.level %q — following application mode\n", cfg.Logs.Level)
		cfg.Logs.Level = ""
	}
	if cfg.Logs.Rotate == "" {
		cfg.Logs.Rotate = "weekly,50MB"
	}
	if !validLogRotate(cfg.Logs.Rotate) {
		fmt.Fprintln(os.Stderr, "config: logging.rotate is invalid — defaulting to weekly,50MB")
		cfg.Logs.Rotate = "weekly,50MB"
	}
	if cfg.Logs.Keep == "" {
		cfg.Logs.Keep = "0"
	}
	if !validLogKeep(cfg.Logs.Keep) {
		fmt.Fprintln(os.Stderr, "config: logging.retention is invalid — defaulting to 0")
		cfg.Logs.Keep = "0"
	}
	if cfg.Logs.Access.Rotate == "" {
		cfg.Logs.Access.Rotate = "monthly"
	}
	if !validLogRotate(cfg.Logs.Access.Rotate) {
		fmt.Fprintln(os.Stderr, "config: logging.access_log.rotate is invalid — defaulting to monthly")
		cfg.Logs.Access.Rotate = "monthly"
	}
	if cfg.Logs.Access.File != "" && !validLogFileName(cfg.Logs.Access.File) {
		fmt.Fprintf(os.Stderr, "config: logging.access_log.file %q is invalid — defaulting to access.log\n", cfg.Logs.Access.File)
		cfg.Logs.Access.File = ""
	}
	if cfg.Logs.Server.File != "" && !validLogFileName(cfg.Logs.Server.File) {
		fmt.Fprintf(os.Stderr, "config: logging.server_log.file %q is invalid — defaulting to server.log\n", cfg.Logs.Server.File)
		cfg.Logs.Server.File = ""
	}
	if cfg.Logs.Error.File != "" && !validLogFileName(cfg.Logs.Error.File) {
		fmt.Fprintf(os.Stderr, "config: logging.error_log.file %q is invalid — defaulting to error.log\n", cfg.Logs.Error.File)
		cfg.Logs.Error.File = ""
	}
	if cfg.Logs.Debug.File != "" && !validLogFileName(cfg.Logs.Debug.File) {
		fmt.Fprintf(os.Stderr, "config: logging.debug_log.file %q is invalid — defaulting to debug.log\n", cfg.Logs.Debug.File)
		cfg.Logs.Debug.File = ""
	}
	if cfg.Logs.Security.File != "" && !validLogFileName(cfg.Logs.Security.File) {
		fmt.Fprintf(os.Stderr, "config: logging.security_log.file %q is invalid — defaulting to security.log\n", cfg.Logs.Security.File)
		cfg.Logs.Security.File = ""
	}
	if cfg.Server.Security.IPBlocks.HistoryRetentionDays < 1 || cfg.Server.Security.IPBlocks.HistoryRetentionDays > 3650 {
		fmt.Fprintln(os.Stderr, "config: security.ip_block.history_retention_days is invalid — defaulting to 90")
		cfg.Server.Security.IPBlocks.HistoryRetentionDays = 90
	}
	audit := &cfg.Logs.Audit
	if audit.Filename == "" || !ValidAuditLogFilename(audit.Filename) {
		if audit.Filename != "" {
			fmt.Fprintf(os.Stderr, "config: logging.audit_log.file %q is invalid — defaulting to audit.log\n", audit.Filename)
		}
		audit.Filename = "audit.log"
	}
	accessFile := firstLogSetting(cfg.Logs.Access.File, "access.log")
	errorFile := firstLogSetting(cfg.Logs.Error.File, "error.log")
	reservedLogFiles := map[string]bool{
		firstLogSetting(cfg.Logs.Server.File, "server.log"):     true,
		firstLogSetting(cfg.Logs.Security.File, "security.log"): true,
		firstLogSetting(cfg.Logs.Debug.File, "debug.log"):       true,
		audit.Filename: true,
	}
	if accessFile == errorFile || reservedLogFiles[accessFile] || reservedLogFiles[errorFile] {
		fmt.Fprintln(os.Stderr, "config: logging.access_log.file and logging.error_log.file must be unique — defaulting to access.log and error.log")
		cfg.Logs.Access.File = ""
		cfg.Logs.Error.File = ""
	}
	if !slices.Contains(LogFormatTypes("audit"), audit.Format) {
		fmt.Fprintln(os.Stderr, "config: logging.audit_log.format is invalid — defaulting to ocsf")
		audit.Format = "ocsf"
	}
	if audit.Rotate == "" {
		audit.Rotate = "daily"
	}
	if !validAuditRotate(audit.Rotate) {
		fmt.Fprintln(os.Stderr, "config: logging.audit_log.rotate is invalid — defaulting to daily")
		audit.Rotate = "daily"
	}
	if audit.Keep == "" {
		audit.Keep = "0"
	}
	if !validAuditKeep(audit.Keep) {
		fmt.Fprintln(os.Stderr, "config: logging.audit_log.retention is invalid — defaulting to 0")
		audit.Keep = "0"
	}
	cfg.Logs.Syslog.Enabled = strings.TrimSpace(cfg.Logs.Syslog.Address) != ""
	cfg.Logs.Syslog.TLSVerifyPeer = cfg.Logs.Syslog.TLS.Verify
	cfg.Logs.Syslog.TLSCAFile = cfg.Logs.Syslog.TLS.CA
	cfg.Logs.Syslog.TLSClientCertFile = cfg.Logs.Syslog.TLS.Cert
	cfg.Logs.Syslog.TLSClientKeyFile = cfg.Logs.Syslog.TLS.Key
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
	inviteExpiration := cfg.User.Registration.InviteExpiration
	normalizedInviteExpiration := cfg.User.Registration.NormalizedInviteExpiration()
	if strings.TrimSpace(inviteExpiration) != "" && strings.TrimSpace(inviteExpiration) != normalizedInviteExpiration {
		fmt.Fprintf(os.Stderr, "config: invalid user.registration invite lifetime — defaulting to %s\n", DefaultInviteExpiration)
	}
	cfg.User.Registration.InviteExpiration = normalizedInviteExpiration
	cfg.User.Registration.Mode = cfg.User.Registration.NormalizedMode()
	cfg.Server.Users = UsersConfig{
		Registration:  cfg.User.Registration,
		ReservedNames: append([]string(nil), cfg.User.ReservedNames...),
		Roles:         cfg.User.Roles,
		Profile:       cfg.User.Profile,
	}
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
	if cfg.Web.Headers.COOP != "unsafe-none" && cfg.Web.Headers.COOP != "same-origin" && cfg.Web.Headers.COOP != "same-origin-allow-popups" {
		fmt.Fprintln(os.Stderr, "config: web.headers.coop is invalid; defaulting to unsafe-none")
		cfg.Web.Headers.COOP = "unsafe-none"
	}
	if cfg.Web.Headers.COEP != "unsafe-none" && cfg.Web.Headers.COEP != "require-corp" {
		fmt.Fprintln(os.Stderr, "config: web.headers.coep is invalid; defaulting to unsafe-none")
		cfg.Web.Headers.COEP = "unsafe-none"
	}
	if cfg.Web.Headers.CORP != "cross-origin" && cfg.Web.Headers.CORP != "same-site" && cfg.Web.Headers.CORP != "same-origin" {
		fmt.Fprintln(os.Stderr, "config: web.headers.corp is invalid; defaulting to cross-origin")
		cfg.Web.Headers.CORP = "cross-origin"
	}
	if cfg.Web.Headers.CrossDomainPolicies != "none" {
		fmt.Fprintln(os.Stderr, "config: web.headers.cross_domain_policies must be none; defaulting to none")
		cfg.Web.Headers.CrossDomainPolicies = "none"
	}
	if cfg.Web.Headers.DNSPrefetchControl != "" && cfg.Web.Headers.DNSPrefetchControl != "off" && cfg.Web.Headers.DNSPrefetchControl != "on" {
		fmt.Fprintln(os.Stderr, "config: web.headers.dns_prefetch_control is invalid; omitting the header")
		cfg.Web.Headers.DNSPrefetchControl = ""
	}
	if cfg.Web.Reports.RateLimitPerMinute <= 0 {
		cfg.Web.Reports.RateLimitPerMinute = 60
	}
	if cfg.Web.Reports.RateLimitPerIPBurst <= 0 {
		cfg.Web.Reports.RateLimitPerIPBurst = 10
	}
	switch cfg.Branding.DefaultTheme {
	case "dark", "light", "auto":
	default:
		fmt.Fprintln(os.Stderr, "config: branding.theme is invalid — defaulting to dark")
		cfg.Branding.DefaultTheme = "dark"
	}
	if accent := strings.TrimSpace(cfg.Branding.PrimaryColor); accent != "" {
		_, err := strconv.ParseUint(strings.TrimPrefix(accent, "#"), 16, 24)
		if !strings.HasPrefix(accent, "#") || len(accent) != 7 || err != nil {
			invalidAccentWarning.Do(func() {
				fmt.Fprintln(os.Stderr, "config: branding.accent is invalid — using the built-in accent")
			})
			cfg.Branding.PrimaryColor = ""
		} else {
			cfg.Branding.PrimaryColor = "#" + strings.ToLower(accent[1:])
		}
	}
	cfg.Server.Branding = cfg.Branding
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
		fmt.Printf("config: invalid server.base_path %q — defaulting to /\n", cfg.Server.BaseURL)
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
		fmt.Fprintf(os.Stderr, "config: invalid update.branch %q — defaulting to stable\n", cfg.Server.Update.Branch)
		branch = "stable"
	}
	cfg.Server.Update.Branch = branch
	if cfg.Server.Update.DeferDays < 0 || cfg.Server.Update.DeferDays > 365 {
		fmt.Fprintf(os.Stderr, "config: invalid update.defer %d — defaulting to 0\n", cfg.Server.Update.DeferDays)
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
		fmt.Printf("config: invalid db.cache.type %q — defaulting to memory\n", cfg.Server.Cache.Type)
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
	if cfg.Server.Cache.KeyPrefix == "" {
		cfg.Server.Cache.KeyPrefix = cfg.Server.Cache.Prefix
	}
	if cfg.Server.Cache.KeyPrefix == "" {
		cfg.Server.Cache.KeyPrefix = "caslink:"
	}
	cfg.Server.Cache.Prefix = cfg.Server.Cache.KeyPrefix
	cfg.Server.Cache.Cluster = len(cfg.Server.Cache.ClusterNodes) > 0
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
	// Admin path is one lowercase URL segment and must not collide with a
	// public route. Invalid values fall back to the documented default.
	adminPath := cfg.Server.AdminPath
	if problem := adminPathProblem(adminPath); problem != "" {
		fmt.Printf("config: admin_path %q %s — defaulting to %q\n", adminPath, problem, defaultAdminPath)
		adminPath = defaultAdminPath
	}
	cfg.Server.AdminPath = adminPath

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
		fmt.Fprintf(os.Stderr, "config: invalid tor.startup_timeout %d — defaulting to 60\n", cfg.Server.Tor.StartupTimeout)
		cfg.Server.Tor.StartupTimeout = 60
	}
	// Analytics retention — -1 means unlimited; 0 is invalid.
	if cfg.Caslink.Analytics.RetentionDays == 0 {
		fmt.Printf("config: caslink.analytics.retention_days is 0 — defaulting to 365 (use -1 for unlimited)\n")
		cfg.Caslink.Analytics.RetentionDays = 365
	}

	return nil
}

func validateContactWebhookConfig(contact *ContactConfig) {
	if contact == nil {
		return
	}
	recipients := []*ContactRecipient{&contact.Admin, &contact.Security, &contact.Abuse, &contact.General}
	for _, recipient := range recipients {
		values := recipient.WebhookURLs()
		valid := make(map[string]string, len(recipient.Webhooks))
		for key, value := range values {
			endpoint, err := url.ParseRequestURI(value)
			if value != "" && (err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.Fragment != "" || len(value) > 2048 || strings.ContainsAny(value, "\r\n\x00")) {
				fmt.Fprintf(os.Stderr, "config: contact webhook %q is invalid — ignoring it\n", key)
				continue
			}
			if value != "" {
				valid[key] = value
			}
		}
		for key, value := range recipient.Webhooks {
			if strings.HasSuffix(key, "_secret") {
				transport := strings.TrimSuffix(key, "_secret")
				if knownContactWebhookKey(transport) && utf8.ValidString(value) && len(value) <= 4096 {
					valid[key] = value
				} else {
					fmt.Fprintf(os.Stderr, "config: contact webhook secret %q is invalid — ignoring it\n", key)
				}
				continue
			}
			if !knownContactWebhookKey(key) {
				fmt.Fprintf(os.Stderr, "config: contact webhook %q is unknown — ignoring it\n", key)
			}
		}
		recipient.Webhooks = valid
		recipient.WebhooksTelegram = valid["telegram"]
		recipient.WebhooksDiscord = valid["discord"]
		recipient.WebhooksSlack = valid["slack"]
		recipient.WebhooksGeneric = valid["generic"]
	}
}

func validateDNSCredentialNames(credentials *map[string]string) {
	if credentials == nil || *credentials == nil {
		return
	}
	validName := regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	for name := range *credentials {
		if name != "DNSUPDATE_TSIG_FILE" && !validName.MatchString(name) {
			fmt.Fprintf(os.Stderr, "config: ssl.letsencrypt.dns.credentials.%s has an invalid variable name — ignoring it\n", name)
			delete(*credentials, name)
		}
	}
}

func validateI18nConfig(cfg *I18nConfig) {
	if cfg.DefaultLanguage == "" {
		cfg.DefaultLanguage = "en"
	}
	codes := langreg.Codes()
	supported := make(map[string]struct{}, len(codes))
	for _, code := range codes {
		supported[code] = struct{}{}
	}
	if _, ok := supported[strings.ToLower(strings.TrimSpace(cfg.DefaultLanguage))]; !ok {
		fmt.Fprintln(os.Stderr, "config: i18n.default_language is unsupported — defaulting to en")
		cfg.DefaultLanguage = "en"
	} else {
		cfg.DefaultLanguage = strings.ToLower(strings.TrimSpace(cfg.DefaultLanguage))
	}
	if len(cfg.AvailableLanguages) == 0 {
		cfg.AvailableLanguages = codes
		return
	}
	seen := make(map[string]struct{}, len(cfg.AvailableLanguages))
	available := make([]string, 0, len(cfg.AvailableLanguages))
	for _, configured := range cfg.AvailableLanguages {
		code := strings.ToLower(strings.TrimSpace(configured))
		if _, ok := supported[code]; !ok {
			continue
		}
		if _, duplicate := seen[code]; duplicate {
			continue
		}
		seen[code] = struct{}{}
		available = append(available, code)
	}
	for _, required := range langreg.RequiredCodes() {
		if _, ok := seen[required]; !ok {
			fmt.Fprintln(os.Stderr, "config: i18n.available_languages must include all six required languages — restoring registry defaults")
			cfg.AvailableLanguages = codes
			return
		}
	}
	cfg.AvailableLanguages = available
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
	if err != nil || !u.IsAbs() || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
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
	if policy.MaxActiveRequests <= 0 || policy.MaxActiveRequests > MaxActiveRequests {
		fmt.Fprintf(os.Stderr, "config: limit.max_active_requests must be between 1 and %d; using CPU-scaled default\n", MaxActiveRequests)
		policy.MaxActiveRequests = defaults.MaxActiveRequests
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

func ValidateLogRotationPolicy(value string) error {
	if !validLogRotate(value) {
		return fmt.Errorf("invalid log rotation policy")
	}
	return nil
}

func ValidateLogRetention(value string) error {
	if !validLogKeep(value) {
		return fmt.Errorf("invalid log retention")
	}
	return nil
}

func ValidLogFileName(name string) bool {
	return validLogFileName(name)
}

func ValidLogDirectory(name string) bool {
	name = strings.TrimSpace(name)
	return name != "" && !strings.ContainsAny(name, "\x00\r\n")
}

func ResolveLogPath(logDir, name string) (string, error) {
	name = strings.TrimSpace(name)
	if !validLogFileName(name) {
		return "", fmt.Errorf("invalid log file path")
	}
	if filepath.IsAbs(name) {
		return filepath.Clean(name), nil
	}
	return filepath.Join(logDir, name), nil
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
	if value == "0" || value == "forever" {
		return true
	}
	for _, suffix := range []string{"mo", "d", "w", "y", "m"} {
		if strings.HasSuffix(value, suffix) {
			value = strings.TrimSuffix(value, suffix)
			break
		}
	}
	amount, err := strconv.Atoi(value)
	return err == nil && amount > 0
}

func validLogFileName(name string) bool {
	if len(name) < 1 || len(name) > 512 || strings.ContainsAny(name, "\x00\r\n") {
		return false
	}
	if filepath.IsAbs(name) {
		return filepath.Clean(name) == name
	}
	if !filepath.IsLocal(name) || name == "." {
		return false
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

// Load parses process arguments, environment variables, and path settings from
// the configuration files after the application has completed its early guard.
func Load(args []string) (ServerConfig, error) {
	return loadProcessConfig(args, true)
}

// LoadCLI parses flags and resolves environment/default paths without reading
// configuration files or correcting their permissions.
func LoadCLI(args []string) (ServerConfig, error) {
	return loadProcessConfig(args, false)
}

func loadProcessConfig(args []string, readDirectoryConfig bool) (ServerConfig, error) {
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
	cli.InputArgs = append([]string(nil), args...)
	cli.EarlyLoad = !readDirectoryConfig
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
	configInput, err := absoluteInputPath(configDir)
	if err != nil {
		return ServerConfig{}, fmt.Errorf("resolve configuration input path: %w", err)
	}
	configDir, err = resolveStartupDirectory("config", configDir, false)
	if err != nil {
		return ServerConfig{}, err
	}
	directoryValues := make(map[string]string)
	if readDirectoryConfig && !cli.ShowHelp && !cli.ShowVersion {
		if err := ensurePrivateConfigSources(configDir); err != nil {
			return ServerConfig{}, err
		}
		directoryValues = configuredDirectoryValues(configDir)
	}
	dataDir, dataSource := resolveDirectory(dataDir, os.Getenv("DATA_DIR"), directoryValues["data.dir"], defaults.Data)
	dataInput, err := absoluteInputPath(dataDir)
	if err != nil {
		return ServerConfig{}, fmt.Errorf("resolve data input path: %w", err)
	}
	dataDir, err = resolveStartupDirectory("data", dataDir, true)
	if err != nil {
		return ServerConfig{}, err
	}
	cacheDir, cacheSource := resolveDirectory(cacheDir, os.Getenv("CACHE_DIR"), directoryValues["cache.dir"], defaults.Cache)
	cacheInput, err := absoluteInputPath(cacheDir)
	if err != nil {
		return ServerConfig{}, fmt.Errorf("resolve cache input path: %w", err)
	}
	cacheDir, err = resolveStartupDirectory("cache", cacheDir, true)
	if err != nil {
		return ServerConfig{}, err
	}
	cacheTempDir, err := resolveStartupDirectory("cache temporary", filepath.Join(cacheDir, "tmp"), true)
	if err != nil {
		return ServerConfig{}, err
	}
	logDir, logSource := resolveDirectory(logDir, os.Getenv("LOG_DIR"), directoryValues["logging.dir"], defaults.Log)
	logInput, err := absoluteInputPath(logDir)
	if err != nil {
		return ServerConfig{}, fmt.Errorf("resolve log input path: %w", err)
	}
	logDir, err = resolveStartupDirectory("log", logDir, true)
	if err != nil {
		return ServerConfig{}, err
	}
	backupDefault := paths.GetDefaultBackupDir(paths.ExpandPath(dataDir))
	backupDir, backupSource := resolveDirectory(backupDir, os.Getenv("BACKUP_DIR"), directoryValues["backup.dir"], backupDefault)
	if readDirectoryConfig && backupSource == "default" {
		if recorded := loadRecordedBackupPrimary(dataDir); recorded != "" {
			backupDir = recorded
		}
	}
	backupInput, err := absoluteInputPath(backupDir)
	if err != nil {
		return ServerConfig{}, fmt.Errorf("resolve backup input path: %w", err)
	}
	backupDir = resolveOptionalBackupDirectory(backupDir)
	pidFile, _ = resolveDirectory(pidFile, os.Getenv("PID_FILE"), "", defaults.PID)
	pidFile, err = paths.ResolveRegularFile(paths.ExpandPath(pidFile))
	if err != nil {
		return ServerConfig{}, fmt.Errorf("resolve PID file path: %w", err)
	}
	databaseInput, err := absoluteInputPath(paths.GetDatabaseDir(dataInput))
	if err != nil {
		return ServerConfig{}, fmt.Errorf("resolve database input path: %w", err)
	}
	databaseDir, err := resolveStartupDirectory("database", paths.GetDatabaseDir(dataDir), true)
	if err != nil {
		return ServerConfig{}, err
	}
	databaseSource := "data"
	if strings.TrimSpace(os.Getenv("DATABASE_DIR")) != "" {
		databaseSource = "env"
	}
	resolvedPaths := ServerPaths{
		Config:         paths.ExpandPath(configDir),
		ConfigInput:    configInput,
		Data:           paths.ExpandPath(dataDir),
		DataInput:      dataInput,
		Cache:          paths.ExpandPath(cacheDir),
		CacheInput:     cacheInput,
		CacheTemp:      paths.ExpandPath(cacheTempDir),
		Backup:         paths.ExpandPath(backupDir),
		BackupInput:    backupInput,
		Log:            paths.ExpandPath(logDir),
		LogInput:       logInput,
		PID:            paths.ExpandPath(pidFile),
		Database:       databaseDir,
		DatabaseInput:  databaseInput,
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

func absoluteInputPath(path string) (string, error) {
	return filepath.Abs(paths.ExpandPath(path))
}

func resolveStartupDirectory(name, path string, create bool) (string, error) {
	expanded := paths.ExpandPath(path)
	var resolved string
	var err error
	if create {
		resolved, err = paths.EnsureDirectory(expanded)
	} else {
		resolved, err = paths.ResolveDirectory(expanded)
	}
	if err != nil {
		return "", fmt.Errorf("resolve %s directory: %w", name, err)
	}
	if filepath.Clean(expanded) != resolved {
		fmt.Fprintf(os.Stderr, "INFO: resolved %s directory %s -> %s\n", name, expanded, resolved)
	}
	return resolved, nil
}

func resolveOptionalBackupDirectory(path string) string {
	expanded := paths.ExpandPath(path)
	resolved, err := paths.ResolveDirectory(expanded)
	if err != nil {
		return expanded
	}
	if filepath.Clean(expanded) != resolved {
		fmt.Fprintf(os.Stderr, "INFO: resolved backup directory %s -> %s\n", expanded, resolved)
	}
	return resolved
}

func loadRecordedBackupPrimary(dataDir string) string {
	statePath, err := paths.ResolveRegularFile(filepath.Join(dataDir, "backup.state"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "WARN: cannot resolve backup state %s; using the selected default backup directory: %v\n", filepath.Join(dataDir, "backup.state"), err)
		return ""
	}
	data, err := readRegularConfigFile(statePath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ""
		}
		fmt.Fprintf(os.Stderr, "WARN: cannot read backup state %s; using the selected default backup directory: %v\n", statePath, err)
		return ""
	}
	var state struct {
		Primary string `json:"primary"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		fmt.Fprintf(os.Stderr, "WARN: cannot parse backup state %s; using the selected default backup directory: %v\n", statePath, err)
		return ""
	}
	return strings.TrimSpace(state.Primary)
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
		for _, key := range []string{"data.dir", "cache.dir", "logging.dir", "backup.dir"} {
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
		return nil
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
		logDir, source := resolveDirectory("", "", configured["logging.dir"], defaults.Log)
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
