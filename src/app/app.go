package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/caslink/src/backup"
	"github.com/webappsgo/caslink/src/common/display"
	appformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/httpretry"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	"github.com/webappsgo/caslink/src/mode"
	"github.com/webappsgo/caslink/src/paths"
	"github.com/webappsgo/caslink/src/server"
	startupbanner "github.com/webappsgo/caslink/src/server/banner"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	appssl "github.com/webappsgo/caslink/src/ssl"
	"github.com/webappsgo/caslink/src/svcmgr"
	"github.com/webappsgo/caslink/src/updater"
	"golang.org/x/term"
)

var (
	Version        = "devel"
	CommitID       = "N/A"
	BuildDate      = "N/A"
	BuildEpoch     = "0"
	OfficialSite   = ""
	checkCLIUpdate = updater.CheckForUpdateWithBuildEpoch
)

type exitCodeError struct {
	code int
	err  error
}

func (e *exitCodeError) Error() string { return e.err.Error() }
func (e *exitCodeError) Unwrap() error { return e.err }

// ExitCode returns the process status associated with an app command error.
func ExitCode(err error) int {
	if errors.Is(err, server.ErrRestartRequested) || errors.Is(err, server.ErrUpdateRestartRequested) {
		return 75
	}
	var coded *exitCodeError
	if errors.As(err, &coded) {
		return coded.code
	}
	return 1
}

// Run handles immediate commands and runs the server until its context ends.
func Run(ctx context.Context, cfg config.ServerConfig) error {
	if ctx == nil {
		return errors.New("application context is required")
	}
	Version, CommitID, BuildEpoch, OfficialSite = cfg.Version, cfg.CommitID, cfg.BuildEpoch, cfg.OfficialSite
	if epoch, err := strconv.ParseInt(BuildEpoch, 10, 64); err == nil && epoch > 0 {
		BuildDate = time.Unix(epoch, 0).UTC().Format(time.RFC3339)
	} else {
		BuildDate = "N/A"
	}
	ctx, stopSignals := contextWithSignals(ctx)
	defer stopSignals()
	return runProcess(ctx, cfg)
}

func runProcess(ctx context.Context, cfg config.ServerConfig) error {
	cli := cfg.CLI
	if cfg.Server.I18n.DefaultLanguage != "" {
		i18n.SetDefaultLanguage(cfg.Server.I18n.DefaultLanguage)
	}
	binaryName := cli.BinaryName
	if binaryName == "" {
		binaryName = filepath.Base(os.Args[0])
	}
	if cli.Language != "" {
		i18n.SetDefaultLanguage(cli.Language)
	}
	if cli.ShellCommand != "" {
		return handleShellCmd(cli.ShellCommand, binaryName, cli.Args)
	}
	if cli.ShowHelp {
		printHelp(binaryName)
		return nil
	}
	if cli.ShowVersion {
		printVersion(binaryName)
		return nil
	}
	if cli.ServiceCommand != "" {
		return runServiceCommand(cli.ServiceCommand, cfg.Paths.Config, cfg.Paths.Data, cfg.Paths.Cache, cfg.Paths.Log, cfg.Paths.Backup, cfg.Paths.PID)
	}
	if cli.MaintenanceCommand != "" {
		return handleMaintenance(ctx, cli.MaintenanceCommand, cli.Args, cfg.Paths.Config, cfg.Paths.Data, cfg.Paths.Cache, cfg.Paths.Backup, cfg.Paths.Log, cfg.Paths.PID, binaryName)
	}
	if cli.UpdateCommand != "" {
		return handleUpdate(ctx, cli.UpdateCommand, cli.Args, binaryName, cfg.Paths.Config, cfg.Paths.Data, cfg.Paths.Log)
	}
	if cli.ShowStatus {
		peek := config.PeekStartupConfig(cfg.Paths.Config)
		statusConfig := cfg
		statusConfig.Server.Port = cfg.Server.Port
		if cli.ListenPort != "" {
			var portConfig config.ServerSettings
			if err := yaml.Unmarshal([]byte("port: "+cli.ListenPort), &portConfig); err != nil {
				return &exitCodeError{code: 2, err: fmt.Errorf("invalid --port: %w", err)}
			}
			statusConfig.Server.Port, statusConfig.Server.HTTPSPort = portConfig.Port, portConfig.HTTPSPort
		} else if peek.PortSet {
			var portConfig config.ServerSettings
			if err := yaml.Unmarshal([]byte("port: "+peek.Port), &portConfig); err != nil {
				return fmt.Errorf("invalid early server.port: %w", err)
			}
			statusConfig.Server.Port, statusConfig.Server.HTTPSPort = portConfig.Port, portConfig.HTTPSPort
		}
		if statusConfig.Server.Port == 0 {
			port, err := defaultListenPort(mode.IsContainer())
			if err != nil {
				return err
			}
			statusConfig.Server.Port = port
		}
		return showServerStatus(binaryName, &statusConfig, mode.Detect(cli.AppMode, statusConfig.Server.Mode), cfg.Paths.PID)
	}
	if cli.EarlyLoad && !cli.StartupReady {
		return prepareNormalStartup(ctx, cfg)
	}
	if !cli.StartupReady {
		if err := checkServerPID(cfg); err != nil {
			return err
		}
		didReset, configurationReset, resetVersion, resetErr := resetStaleInstallation(ctx, cfg)
		if resetErr != nil {
			return resetErr
		}
		if didReset {
			fmt.Fprintln(os.Stderr, resetWarning(resetVersion, configurationReset))
		}
	}
	updateAttempt, err := prepareElevatedUpdate(ctx, cfg.Paths.Data, cfg.Paths.Config, cfg.Paths.Log)
	if err != nil {
		if reportErr := reportRollbackRestoreFailure(context.Background(), cfg.Paths.Config, cfg.Paths.Data, cfg.Paths.Log); reportErr != nil && !errors.Is(reportErr, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "report failed update rollback: %v\n", reportErr)
		}
		return fmt.Errorf("prepare staged update: %w", err)
	}
	updatePreviousVersion := ""
	var updateWatchdog *time.Timer
	if updateAttempt != "" {
		executable, err := os.Executable()
		if err != nil {
			return fmt.Errorf("resolve update candidate binary: %w", err)
		}
		executable, err = filepath.EvalSymlinks(executable)
		if err != nil {
			return fmt.Errorf("resolve update candidate symlink: %w", err)
		}
		pending, err := updater.ReadPendingUpdate(updater.PendingUpdatePath(executable))
		if err != nil {
			return fmt.Errorf("read matching pending update record: %w", err)
		}
		if pending.AttemptedVersion != updateAttempt {
			return errors.New("update attempt does not match pending transaction")
		}
		updatePreviousVersion = pending.PreviousVersion
		updateWatchdog = time.AfterFunc(60*time.Second, func() {
			fmt.Fprintln(os.Stderr, "staged update did not pass local readiness within 60 seconds")
			os.Exit(1)
		})
		defer updateWatchdog.Stop()
	}

	configDir, dataDir, cacheDir := cfg.Paths.Config, cfg.Paths.Data, cfg.Paths.Cache
	cacheTempDir := cfg.Paths.TemporaryDirectory()
	backupDir, logDir, pidFile, databaseDir := cfg.Paths.Backup, cfg.Paths.Log, cfg.Paths.PID, cfg.Paths.Database
	peek := config.PeekStartupConfig(configDir)
	unixSystemMode := runtime.GOOS != "windows" && os.Geteuid() == 0
	auditGroupName := ""
	auditFilename := cfg.Logs.Audit.Filename
	if auditFilename == "" {
		auditFilename = "audit.log"
	}
	if unixSystemMode {
		auditGroupName, auditFilename = config.PeekAuditLogSettings(configDir)
	}
	for _, path := range []string{configDir, dataDir, cacheDir, cacheTempDir, logDir} {
		if err := paths.EnsureDir(path); err != nil {
			return fmt.Errorf("create runtime directory %s: %w", path, err)
		}
	}
	if err := paths.EnsurePIDFile(pidFile); err != nil {
		return fmt.Errorf("create PID file directory: %w", err)
	}
	_, err = svcmgr.PrepareRuntimePathsWithAuditGroup(configDir, dataDir, cacheDir, logDir, backupDir, pidFile, databaseDir, "", auditFilename)
	if err != nil {
		return fmt.Errorf("prepare service runtime paths: %w", err)
	}
	svcmgr.PrepareSAMLProviderPaths(configDir, cfg.Server.Auth.SAML.Providers)
	auditGroupApplied := false
	if unixSystemMode {
		if auditGroupName != "" {
			auditGroupApplied, err = svcmgr.PrepareRuntimePathsWithAuditGroup(configDir, dataDir, cacheDir, logDir, backupDir, pidFile, databaseDir, auditGroupName, auditFilename)
			if err != nil {
				return fmt.Errorf("prepare audit log group permissions: %w", err)
			}
		}
	}

	address := cli.ListenAddress
	if address == "" {
		address = peek.Address
	}
	address = strings.Trim(address, "[]")
	if address == "" {
		address = "::"
	}
	if net.ParseIP(address) == nil {
		if hasCLIFlag(os.Args[1:], "address") {
			return &exitCodeError{code: 2, err: fmt.Errorf("invalid --address %q", address)}
		}
		fmt.Fprintf(os.Stderr, "WARN invalid listen address %q; using [::]\n", address)
		address = "::"
	}
	if address == "::" {
		probe, probeErr := net.Listen("tcp", net.JoinHostPort(address, "0"))
		if probeErr != nil {
			address = "0.0.0.0"
			fmt.Fprintln(os.Stderr, "WARN IPv6 listen address unavailable; falling back to 0.0.0.0")
		} else {
			_ = probe.Close()
		}
	}
	portValue := cli.ListenPort
	if portValue == "" && peek.PortSet {
		portValue = peek.Port
	}
	portFromEnvironment := portValue != "" && portValue == os.Getenv("PORT") && !hasCLIFlag(os.Args[1:], "port")
	portConfig := config.ServerSettings{}
	if portValue != "" {
		if err := yaml.Unmarshal([]byte("port: "+portValue), &portConfig); err != nil {
			if hasCLIFlag(os.Args[1:], "port") {
				return &exitCodeError{code: 2, err: fmt.Errorf("invalid --port: %w", err)}
			}
			if portFromEnvironment {
				fmt.Fprintf(os.Stderr, "WARN invalid PORT value %q; selecting a context default\n", portValue)
			}
			portConfig = config.ServerSettings{}
		}
	}
	if portConfig.Port < 0 || portConfig.Port > 65535 || portConfig.HTTPSPort < 0 || portConfig.HTTPSPort > 65535 {
		if hasCLIFlag(os.Args[1:], "port") {
			return &exitCodeError{code: 2, err: fmt.Errorf("invalid --port value %q", portValue)}
		}
		if portFromEnvironment {
			fmt.Fprintf(os.Stderr, "WARN invalid PORT value %q; selecting a context default\n", portValue)
		}
		portConfig = config.ServerSettings{}
	}
	if portConfig.Port == 0 {
		selectedPort, err := defaultListenPort(mode.IsContainer())
		if err != nil {
			return err
		}
		portConfig.Port = selectedPort
	}
	if shouldDaemonize(cli.Daemonize, peek.Daemonize, mode.IsContainer(), cli.ServiceCommand == "start") {
		parent, err := daemonize(os.Args[1:])
		if err != nil {
			return fmt.Errorf("daemonize: %w", err)
		}
		if parent {
			return nil
		}
	}
	listeners, err := bindPrivilegedListeners(address, portConfig.Port, portConfig.HTTPSPort)
	if err != nil {
		return err
	}

	if err := svcmgr.DropPrivilegesIfRoot("caslink"); err != nil {
		closeListeners(listeners)
		return err
	}
	if os.Geteuid() == 0 && os.Getuid() == 0 && runtime.GOOS != "windows" {
		closeListeners(listeners)
		return errors.New("privilege drop did not change the effective identity")
	}
	if _, err := paths.CleanupApplicationTempFiles(cacheTempDir, time.Now().UTC()); err != nil {
		fmt.Fprintf(os.Stderr, "WARN: application temporary-file cleanup failed: %v\n", err)
	}
	fallbackDir, primaryBackupErr, fallbackBackupErr := prepareBackupDirectories(backupDir, dataDir)
	if primaryBackupErr != nil {
		runningUser := "unknown"
		if account, userErr := user.Current(); userErr == nil {
			runningUser = account.Username
		}
		if fallbackBackupErr != nil {
			fmt.Fprintf(os.Stderr, "WARN: backup directory %s and fallback %s are unavailable to user %s; scheduled backups will report failure until either is writable: primary: %v; fallback: %v\n", backupDir, fallbackDir, runningUser, primaryBackupErr, fallbackBackupErr)
		} else {
			fmt.Fprintf(os.Stderr, "WARN: backup directory %s is unavailable to user %s; backups can use data fallback %s: %v\n", backupDir, runningUser, fallbackDir, primaryBackupErr)
		}
	} else if syncErr := backup.SyncFallbackBackups(backupDir, dataDir); syncErr != nil {
		fmt.Fprintf(os.Stderr, "WARN: backup fallback sync from %s to %s failed; local backups are retained: %v\n", fallbackDir, backupDir, syncErr)
	}
	detectedMode := mode.Detect(cli.AppMode, cfg.Server.Mode)
	initialLogDevelopment := detectedMode.IsDevelopment()
	auditFileMode := os.FileMode(0600)
	if auditGroupApplied {
		auditFileMode = 0640
	}
	appLogger, err := logger.NewWithAuditFileModeAndName(logDir, initialLogDevelopment, auditFileMode, auditFilename)
	if err != nil {
		closeListeners(listeners)
		return fmt.Errorf("initialize logger: %w", err)
	}
	defer func() { appLogger.Close() }()
	pidEnabled := peek.PIDFile && !mode.IsContainer() && runtime.GOOS != "windows"
	if pidEnabled {
		if existingPID, pidErr := paths.CheckPIDFile(pidFile, binaryName); pidErr == paths.ErrAlreadyRunning {
			closeListeners(listeners)
			return &exitCodeError{code: 1, err: fmt.Errorf("%s is already running (PID %d); use --service stop first", binaryName, existingPID)}
		} else if pidErr != nil {
			closeListeners(listeners)
			return fmt.Errorf("check PID file: %w", pidErr)
		}
		if err := paths.WritePIDFile(pidFile); err != nil {
			closeListeners(listeners)
			return fmt.Errorf("write PID file: %w", err)
		}
		defer paths.RemovePIDFile(pidFile)
	}

	serverConfig, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		closeListeners(listeners)
		return fmt.Errorf("load configuration: %w", err)
	}
	serverConfig.CLI, serverConfig.Paths = cfg.CLI, cfg.Paths
	serverConfig.Version, serverConfig.CommitID = cfg.Version, cfg.CommitID
	serverConfig.BuildEpoch, serverConfig.OfficialSite = cfg.BuildEpoch, cfg.OfficialSite
	serverConfig.Server.Scheduler.UpdateBuildEpoch = cfg.BuildEpoch
	detectedMode = mode.Detect(cli.AppMode, serverConfig.Server.Mode)
	if detectedMode == mode.Debug && !cli.DebugSet {
		cli.Debug = true
	}
	serverConfig.CLI = cli
	serverConfig.Server.Mode = detectedMode.String()
	auditGroupConfig := strings.TrimSpace(serverConfig.Logs.Audit.Group)
	if runtime.GOOS != "windows" && !unixSystemMode && auditGroupConfig != "" {
		fmt.Fprintln(os.Stderr, "WARN: logging.audit_log.group is ignored in user mode")
	} else if unixSystemMode && auditGroupConfig != "" && auditGroupConfig != auditGroupName {
		fmt.Fprintf(os.Stderr, "WARN: logging.audit_log.group was not applied before startup; keeping %s private\n", serverConfig.Logs.Audit.Filename)
	}
	serverConfig.Server.Address = address
	serverConfig.Server.Port, serverConfig.Server.HTTPSPort = portConfig.Port, portConfig.HTTPSPort
	if serverConfig.Server.Port == 0 {
		serverConfig.Server.Port = portConfig.Port
	}
	resolveSSLEnabled(serverConfig, configDir)
	if !peek.PortSet && cli.ListenPort == "" {
		if err := config.SetServerValue(configDir, []string{"server", "port"}, serverConfig.Server.Port); err != nil {
			closeListeners(listeners)
			return fmt.Errorf("save selected listen port: %w", err)
		}
	}
	if cli.I2PSet {
		serverConfig.Server.I2P.SetEnabled(cli.I2PEnabled, false)
	}
	if cli.BaseURL != "" {
		serverConfig.Server.BaseURL = cli.BaseURL
	}
	if err := config.Validate(serverConfig); err != nil {
		closeListeners(listeners)
		return fmt.Errorf("validate configuration: %w", err)
	}
	if err := configureOutputPreferences(serverConfig); err != nil {
		closeListeners(listeners)
		return fmt.Errorf("configure terminal output: %w", err)
	}
	detectedMode = mode.Detect(cli.AppMode, serverConfig.Server.Mode)
	if detectedMode.IsDevelopment() != initialLogDevelopment {
		appLogger.Close()
		appLogger, err = logger.NewWithAuditFileModeAndName(logDir, detectedMode.IsDevelopment(), auditFileMode, serverConfig.Logs.Audit.Filename)
		if err != nil {
			closeListeners(listeners)
			return fmt.Errorf("configure logger: %w", err)
		}
	}
	if level := strings.TrimSpace(serverConfig.Logs.Level); level != "" {
		if err := appLogger.ConfigureLevel(level); err != nil {
			closeListeners(listeners)
			return fmt.Errorf("configure log level: %w", err)
		}
	}
	if err := appLogger.ConfigureDebug(serverConfig.Logs.Debug.Enabled); err != nil {
		closeListeners(listeners)
		return fmt.Errorf("configure debug log: %w", err)
	}
	appLogger.ConfigureSyslogRedactions(logger.ConfiguredSecretValues(serverConfig))
	if err := appLogger.ConfigureLogFormatsAt(serverConfig.Logs, filepath.Join(configDir, "ssl")); err != nil {
		closeListeners(listeners)
		return fmt.Errorf("configure log formats: %w", err)
	}
	if err := appLogger.ConfigureLokiFromConfig(serverConfig, configDir); err != nil {
		closeListeners(listeners)
		return fmt.Errorf("configure Loki logging: %w", err)
	}
	configureAuditLogger(appLogger, serverConfig.Logs.Audit, serverConfig.Logs.Compress, serverConfig.Server.Compliance)
	appLogger.Server.Printf("Server starting, version %s", Version)
	stopRuntimeSignals := monitorRuntimeSignals(ctx, appLogger)
	defer stopRuntimeSignals()
	srv, err := server.New(serverConfig, detectedMode, dataDir, logDir, pidFile, appLogger, Version, CommitID, BuildDate, OfficialSite, configDir, backupDir)
	if err != nil {
		closeListeners(listeners)
		return fmt.Errorf("initialize server: %w", err)
	}
	if rollback, rollbackErr := updater.ReadRollbackUpdateResult(dataDir); rollbackErr == nil {
		if err := srv.NotifyUpdateRollback(context.Background(), rollback.PreviousVersion, rollback.AttemptedVersion, rollback.FailureStage, rollback.Reason); err != nil {
			fmt.Fprintf(os.Stderr, "record staged update rollback result: %v\n", err)
		} else if err := os.Remove(updater.RollbackUpdateResultPath(dataDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "clear staged update rollback result: %v\n", err)
		}
	} else if !errors.Is(rollbackErr, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "read staged update rollback result: %v\n", rollbackErr)
	}
	if failure, failureErr := updater.ReadStagedUpdateFailure(dataDir); failureErr == nil {
		if !failure.AuditRecorded {
			if err := srv.RecordUpdateFailedAudit(context.Background(), failure.Version, failure.FailureStage, failure.Reason); err != nil {
				fmt.Fprintf(os.Stderr, "record staged update failure: %v\n", err)
			} else if err := updater.UpdateStagedUpdateFailureDelivery(dataDir, true, false); err != nil {
				fmt.Fprintf(os.Stderr, "persist staged update failure audit delivery: %v\n", err)
			} else {
				failure.AuditRecorded = true
			}
		}
		if !failure.NotificationSent {
			if err := srv.NotifyUpdateFailedNotification(context.Background(), failure.Version, failure.FailureStage, failure.Reason); err != nil {
				fmt.Fprintf(os.Stderr, "notify Server Admins about staged update failure: %v\n", err)
			} else if err := updater.UpdateStagedUpdateFailureDelivery(dataDir, false, true); err != nil {
				fmt.Fprintf(os.Stderr, "persist staged update failure notification delivery: %v\n", err)
			} else {
				failure.NotificationSent = true
			}
		}
		if failure.AuditRecorded && failure.NotificationSent {
			if err := os.Remove(updater.StagedUpdateFailurePath(dataDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(os.Stderr, "clear staged update failure record: %v\n", err)
			}
		}
	} else if !errors.Is(failureErr, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "read staged update failure record: %v\n", failureErr)
	}
	if runtime.GOOS == "windows" {
		rollbackMarkers, markerErr := updater.ReadWindowsRollbackMarkers(dataDir)
		if markerErr != nil {
			fmt.Fprintf(os.Stderr, "read Windows update rollback notification markers: %v\n", markerErr)
		} else {
			for _, rollback := range rollbackMarkers {
				if err := srv.NotifyUpdateRollbackNotification(context.Background(), rollback.PreviousVersion, rollback.AttemptedVersion, rollback.FailureStage, rollback.Reason); err != nil {
					fmt.Fprintf(os.Stderr, "send Windows update rollback notification: %v\n", err)
					continue
				}
				marker, err := updater.WindowsRollbackMarkerPath(dataDir, rollback.AttemptedVersion)
				if err == nil {
					err = os.Remove(marker)
				}
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					fmt.Fprintf(os.Stderr, "clear Windows update rollback notification marker: %v\n", err)
				}
			}
		}
	}
	adminToken, setupToken, setupNeeded := srv.ConsumeStartupDisclosure()
	if updateAttempt != "" {
		probeCtx, cancelProbe := context.WithTimeout(ctx, 60*time.Second)
		defer cancelProbe()
		proto, healthPort := readinessEndpoint(serverConfig.Server)
		go func() {
			if err := probeUpdateReadiness(probeCtx, proto, healthPort, serverConfig.Server.BaseURL, config.StartupFQDN(serverConfig.Server.Domains, serverConfig.Server.Mode)); err != nil {
				fmt.Fprintf(os.Stderr, "staged update readiness check failed: %v\n", err)
				return
			}
			if err := updater.WriteReadyMarker(dataDir, updateAttempt); err != nil {
				fmt.Fprintf(os.Stderr, "write staged update readiness marker: %v\n", err)
				return
			}
			if err := srv.NotifyUpdateInstalled(context.Background(), updatePreviousVersion, updateAttempt); err != nil {
				fmt.Fprintf(os.Stderr, "record staged update completion notification: %v\n", err)
			}
			updateWatchdog.Stop()
		}()
	}
	return runServer(ctx, srv, address, portConfig.Port, listeners, func() {
		printStartupInfo(serverConfig, detectedMode, binaryName, adminToken, setupToken, setupNeeded, srv)
		if srv.InMaintenanceMode() {
			fmt.Fprintln(os.Stderr, "WARNING: Caslink is in read-only maintenance mode while database recovery is in progress; see /server/healthz for status.")
		}
	})
}

func resolveSSLEnabled(cfg *config.ServerConfig, configDir string) {
	if cfg == nil {
		return
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Server.SSL.EnabledMode))
	switch mode {
	case "true":
		cfg.Server.SSL.Enabled = true
	case "false":
		cfg.Server.SSL.Enabled = false
	default:
		enabled := cfg.Server.SSL.LetsEncrypt.Enabled || cfg.Server.Port == 443 || cfg.Server.HTTPSPort > 0
		if !enabled {
			host := config.StartupFQDN(cfg.Server.Domains, cfg.Server.Mode)
			if host != "" {
				_, enabled = appssl.DiscoverCertificate(host, configDir)
			}
		}
		cfg.Server.SSL.Enabled = enabled
	}
	cfg.SSL = cfg.Server.SSL
}

func prepareBackupDirectories(primaryDir, dataDir string) (fallbackDir string, primaryErr, fallbackErr error) {
	fallbackDir = filepath.Join(dataDir, "backup")
	if primaryDir == "" {
		primaryErr = errors.New("backup directory is not configured")
	} else {
		primaryErr = svcmgr.CheckBackupWritable(primaryDir)
	}
	if primaryErr == nil {
		return fallbackDir, nil, nil
	}
	resolvedFallback, fallbackErr := paths.EnsureDirectory(fallbackDir)
	if fallbackErr == nil {
		fallbackDir = resolvedFallback
		fallbackErr = svcmgr.CheckBackupWritable(fallbackDir)
	}
	return fallbackDir, primaryErr, fallbackErr
}

func configureOutputPreferences(cfg *config.ServerConfig) error {
	color, emoji, err := resolveOutputPreferences(cfg)
	if err != nil {
		return err
	}
	display.SetOutputPreferences(color, emoji)
	return nil
}

func resolveOutputPreferences(cfg *config.ServerConfig) (*bool, *bool, error) {
	colorMode := cfg.Output.Color
	if environmentValue := strings.TrimSpace(os.Getenv("CASLINK_OUTPUT_COLOR")); environmentValue != "" {
		colorMode = environmentValue
	}
	if cfg.CLI.ColorFlagSet {
		colorMode = cfg.CLI.ColorMode
	}
	var color *bool
	switch colorMode {
	case "", "auto":
	case "yes":
		value := true
		color = &value
	case "no":
		value := false
		color = &value
	default:
		return nil, nil, fmt.Errorf("invalid output color %q; expected auto, yes, or no", colorMode)
	}

	emoji := cfg.Output.Emoji
	if environmentValue := strings.TrimSpace(os.Getenv("CASLINK_OUTPUT_EMOJI")); environmentValue != "" {
		value, err := config.ParseBool(environmentValue, false)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid CASLINK_OUTPUT_EMOJI: %w", err)
		}
		emoji = &value
	}
	return color, emoji, nil
}

func configureAuditLogger(appLogger *logger.Logger, audit config.AuditLogConfig, globalCompress bool, compliance config.ComplianceConfig) {
	appLogger.ConfigureAudit(logger.AuditConfig{
		Enabled: audit.Enabled, Format: audit.Format, ProductVersion: Version, PCIEnabled: compliance.PCIDSS, Compliance: compliance, Events: audit.Events, MaskUsernames: audit.MaskUsernames,
		IncludeUserAgent: audit.IncludeUserAgent, Rotate: audit.Rotate, Keep: audit.Keep, Compress: audit.AuditCompression(globalCompress),
	})
}

// prepareElevatedUpdate recovers Unix system updates and consumes Windows
// attempt markers before runtime setup. It returns only a matching candidate.
func prepareElevatedUpdate(ctx context.Context, dataDir, configDir, logDir string) (string, error) {
	if err := validateUpdateRecoveryAuditIfNeeded(dataDir, configDir, logDir); err != nil {
		return "", err
	}
	if runtime.GOOS == "windows" {
		attempt, err := windowsPendingUpdateAttempt(dataDir)
		if err != nil || attempt != "" {
			return attempt, err
		}
		return "", nil
	}
	systemMode := paths.IsSystemMode()
	executable, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve installed binary: %w", err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return "", fmt.Errorf("resolve installed binary symlink: %w", err)
	}
	expectedUID := updater.CurrentUpdateUserID()
	resolveExpectedUID := func() error {
		if !systemMode {
			return nil
		}
		serviceAccount, lookupErr := user.Lookup("caslink")
		if lookupErr != nil {
			return fmt.Errorf("resolve expected update staging user: %w", lookupErr)
		}
		serviceUID, parseErr := strconv.ParseUint(serviceAccount.Uid, 10, 32)
		if parseErr != nil {
			return fmt.Errorf("parse expected update staging user id: %w", parseErr)
		}
		expectedUID = uint32(serviceUID)
		return nil
	}
	if _, err := os.Lstat(updater.PendingUpdatePath(executable)); err == nil {
		if err := resolveExpectedUID(); err != nil {
			return "", err
		}
		record, err := updater.ReadPendingUpdate(updater.PendingUpdatePath(executable))
		if err != nil {
			return "", err
		}
		attempt := os.Getenv("CASLINK_UPDATE_ATTEMPT")
		if attempt == record.Attempt && attempt == record.AttemptedVersion {
			return attempt, nil
		}
		consumed, err := updater.ConsumeUpdateAttemptMarker(dataDir, record.Attempt, expectedUID)
		if err != nil {
			return "", fmt.Errorf("consume update attempt marker: %w", err)
		}
		if consumed {
			return record.Attempt, nil
		}
		ready, err := updater.HasReadyMarker(dataDir, record.AttemptedVersion)
		if err != nil {
			return "", err
		}
		if ready {
			if err := updater.FinalizePendingUpdate(executable, dataDir); err != nil {
				return "", err
			}
		} else {
			if _, err := updater.RollbackPendingUpdate(executable, dataDir); err != nil {
				return "", err
			}
			return "", updater.RestartSelf()
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("inspect pending update: %w", err)
	}
	if _, err := os.Lstat(updater.StagedBinaryPath(dataDir)); errors.Is(err, os.ErrNotExist) {
		if err := removeStagedUpdate(dataDir); err != nil {
			return "", fmt.Errorf("remove orphaned staged update files: %w", err)
		}
		return "", nil
	} else if err != nil {
		return "", fmt.Errorf("inspect staged update: %w", err)
	}
	if err := resolveExpectedUID(); err != nil {
		return "", err
	}
	verifyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	version, versionErr := updater.ReadStagedVersionSelector(dataDir, expectedUID)
	if versionErr != nil {
		version = "unknown"
	}
	release, protectedPath, err := updater.PrepareStagedUpdate(verifyCtx, dataDir, filepath.Dir(executable), currentBranch(configDir), expectedUID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "staged update verification failed; continuing with the installed version: %v\n", err)
		if failureErr := failStagedUpdate(dataDir, version, "verification", "staged update failed verification"); failureErr != nil {
			return "", failureErr
		}
		return "", nil
	}
	defer func() { _ = os.Remove(protectedPath) }()
	latest, err := updater.CheckForUpdateWithBuildEpoch(verifyCtx, Version, BuildEpoch, currentBranch(configDir))
	if err != nil {
		fmt.Fprintf(os.Stderr, "could not confirm staged release is current; continuing with the installed version: %v\n", err)
		if failureErr := failStagedUpdate(dataDir, release.TagName, "release_check", "official release could not be confirmed"); failureErr != nil {
			return "", failureErr
		}
		return "", nil
	}
	if latest == nil || latest.TagName != release.TagName {
		fmt.Fprintf(os.Stderr, "staged update %s is no longer the newest eligible release; discarding it\n", release.TagName)
		if err := removeStagedUpdate(dataDir); err != nil {
			return "", fmt.Errorf("discard outdated staged update: %w", err)
		}
		return "", nil
	}
	if release.PublishedAt.IsZero() || release.TagName == Version || release.TagName == "v"+Version || "v"+release.TagName == Version {
		fmt.Fprintf(os.Stderr, "staged update %s is not newer than installed version %s; discarding it\n", release.TagName, Version)
		if err := removeStagedUpdate(dataDir); err != nil {
			return "", fmt.Errorf("discard non-newer staged update: %w", err)
		}
		return "", nil
	}
	if epoch, parseErr := strconv.ParseInt(BuildEpoch, 10, 64); parseErr == nil && epoch > 0 && !release.PublishedAt.After(time.Unix(epoch, 0)) {
		fmt.Fprintf(os.Stderr, "staged update %s was published before the installed build; discarding it\n", release.TagName)
		if err := removeStagedUpdate(dataDir); err != nil {
			return "", fmt.Errorf("discard stale staged update: %w", err)
		}
		return "", nil
	}
	if err := updater.ApplyStagedUpdate(executable, protectedPath, dataDir, Version, release.TagName); err != nil {
		if _, pendingErr := os.Lstat(updater.PendingUpdatePath(executable)); pendingErr == nil {
			return "", fmt.Errorf("apply staged update left a pending transaction: %w", err)
		}
		fmt.Fprintf(os.Stderr, "staged update could not be applied; continuing with the installed version: %v\n", err)
		if failureErr := failStagedUpdate(dataDir, release.TagName, "replacement", "staged update could not be applied"); failureErr != nil {
			return "", failureErr
		}
		return "", nil
	}
	if err := removeStagedUpdate(dataDir); err != nil {
		return "", fmt.Errorf("remove staged update metadata after replacement: %w", err)
	}
	if runtime.GOOS == "windows" {
		if err := updater.WriteWindowsUpdateAttemptMarker(dataDir, release.TagName, svcmgr.New().ServiceName); err != nil {
			return "", fmt.Errorf("write Windows update attempt marker: %w", err)
		}
	} else if err := os.Setenv("CASLINK_UPDATE_ATTEMPT", release.TagName); err != nil {
		return "", err
	}
	return "", updater.RestartSelf()
}

func validateUpdateAuditFile(configDir, logDir string) error {
	_, auditFilename := config.PeekAuditLogSettings(configDir)
	if auditFilename == "" {
		auditFilename = "audit.log"
	}
	return updater.ValidateAuditAppend(filepath.Join(logDir, auditFilename))
}

func validateUpdateRecoveryAuditIfNeeded(dataDir, configDir, logDir string) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable for update audit prerequisite: %w", err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return fmt.Errorf("resolve executable symlink for update audit prerequisite: %w", err)
	}
	_, pendingErr := os.Lstat(updater.PendingUpdatePath(executable))
	_, stagedErr := os.Lstat(updater.StagedBinaryPath(dataDir))
	if pendingErr != nil && !errors.Is(pendingErr, os.ErrNotExist) {
		return fmt.Errorf("inspect pending update for audit prerequisite: %w", pendingErr)
	}
	if stagedErr != nil && !errors.Is(stagedErr, os.ErrNotExist) {
		return fmt.Errorf("inspect staged update for audit prerequisite: %w", stagedErr)
	}
	if errors.Is(pendingErr, os.ErrNotExist) && errors.Is(stagedErr, os.ErrNotExist) {
		return nil
	}
	if err := validateUpdateAuditFile(configDir, logDir); err != nil {
		return fmt.Errorf("update recovery audit prerequisite: %w", err)
	}
	return nil
}

func removeStagedUpdate(dataDir string) error {
	for _, path := range []string{updater.StagedBinaryPath(dataDir), updater.StagedDigestPath(dataDir), updater.StagedUpdateMetadataPath(dataDir)} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove staged update file %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}

func failStagedUpdate(dataDir, version, stage, safeReason string) error {
	if err := updater.WriteStagedUpdateFailure(dataDir, updater.StagedUpdateFailure{
		Version: version, FailureStage: stage, Reason: safeReason,
	}); err != nil {
		return fmt.Errorf("persist staged update failure: %w", err)
	}
	if err := removeStagedUpdate(dataDir); err != nil {
		return fmt.Errorf("remove failed staged update: %w", err)
	}
	return nil
}

func readinessEndpoint(cfg config.ServerSettings) (string, int) {
	if cfg.HTTPSPort > 0 {
		return "http", cfg.Port
	}
	if cfg.SSL.Enabled || cfg.Port == 443 {
		return "https", cfg.Port
	}
	return "http", cfg.Port
}

func probeUpdateReadiness(ctx context.Context, proto string, port int, basePath, fqdn string) error {
	client := statusHTTPClient(fqdn)
	client.Timeout = 2 * time.Second
	url := statusHealthURL(proto, port, basePath)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err == nil {
			response, requestErr := client.Do(request)
			if requestErr == nil {
				_ = response.Body.Close()
				if response.StatusCode == http.StatusOK {
					return nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("local health endpoint did not return HTTP 200: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func run(ctx context.Context, listener net.Listener, start func(context.Context, net.Listener, chan<- struct{}) error) error {
	return runWithReady(ctx, listener, start, nil)
}

func runWithReady(ctx context.Context, listener net.Listener, start func(context.Context, net.Listener, chan<- struct{}) error, onReady func()) error {
	ready := make(chan struct{})
	result := make(chan error, 1)
	go func() { result <- start(ctx, listener, ready) }()
	select {
	case <-ready:
		if onReady != nil {
			onReady()
		}
	case err := <-result:
		return err
	case <-ctx.Done():
		return nil
	}
	select {
	case err := <-result:
		if errors.Is(err, context.Canceled) && ctx.Err() != nil {
			return nil
		}
		return err
	case <-ctx.Done():
		err := <-result
		if errors.Is(err, context.Canceled) || err == nil {
			return nil
		}
		return err
	}
}

func shouldDaemonize(flag, configured, inContainer, serviceStart bool) bool {
	return !serviceStart && !inContainer && !underServiceManager() && (flag || configured) && os.Getenv("_DAEMON_CHILD") == ""
}

func hasCLIFlag(args []string, name string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if arg == "--"+name || strings.HasPrefix(arg, "--"+name+"=") {
			return true
		}
	}
	return false
}

func underServiceManager() bool {
	for _, name := range []string{"INVOCATION_ID", "NOTIFY_SOCKET", "RC_SVCNAME", "LAUNCHD_SOCKET", "RUNSVC", "S6_SERVICE_NAME"} {
		if os.Getenv(name) != "" {
			return true
		}
	}
	return false
}

func bindPrivilegedListeners(address string, httpPort, httpsPort int) (server.ServerListeners, error) {
	var listeners server.ServerListeners
	bind := func(port int) (net.Listener, error) {
		return net.Listen("tcp", net.JoinHostPort(address, strconv.Itoa(port)))
	}
	if httpPort > 0 && httpPort < 1024 {
		listener, err := bind(httpPort)
		if err != nil {
			return listeners, fmt.Errorf("bind privileged HTTP port %d: %w", httpPort, err)
		}
		listeners.HTTP = listener
	}
	if httpsPort > 0 && httpsPort < 1024 {
		listener, err := bind(httpsPort)
		if err != nil {
			closeListeners(listeners)
			return server.ServerListeners{}, fmt.Errorf("bind privileged HTTPS port %d: %w", httpsPort, err)
		}
		listeners.HTTPS = listener
	}
	return listeners, nil
}

func closeListeners(listeners server.ServerListeners) {
	if listeners.HTTP != nil {
		_ = listeners.HTTP.Close()
	}
	if listeners.HTTPS != nil {
		_ = listeners.HTTPS.Close()
	}
}

func runServer(ctx context.Context, srv *server.Server, address string, port int, listeners server.ServerListeners, onReady func()) error {
	return runWithReady(ctx, listeners.HTTP, func(runCtx context.Context, _ net.Listener, ready chan<- struct{}) error {
		return srv.StartWithListeners(runCtx, address, port, listeners, nil, ready)
	}, onReady)
}

func showServerStatus(binaryName string, cfg *config.ServerConfig, appMode mode.Mode, pidFile string) error {
	port, proto := cfg.Server.Port, "http"
	if cfg.Server.HTTPSPort > 0 {
		port, proto = cfg.Server.HTTPSPort, "https"
	} else if cfg.Server.SSL.Enabled || cfg.Server.Port == 443 {
		proto = "https"
	}
	healthURL := statusHealthURL(proto, port, cfg.Server.BaseURL)
	client := statusHTTPClient(cfg.Server.FQDN)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var body []byte
	err := httpretry.DoWithResponse(ctx, client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(requestCtx, http.MethodGet, healthURL, nil)
	}, func(response *http.Response) error {
		if response.StatusCode != http.StatusOK {
			return httpretry.StatusError(response)
		}
		var readErr error
		body, readErr = io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		if readErr != nil {
			return readErr
		}
		if len(body) > 1<<20 {
			return errors.New("health response exceeds size limit")
		}
		return nil
	})
	if err != nil {
		pid, _ := paths.CheckPIDFile(pidFile, binaryName)
		if pid > 0 {
			fmt.Fprintf(os.Stderr, "%s: not responding (PID %d found): %v\n", binaryName, pid, err)
		} else {
			fmt.Fprintf(os.Stderr, "%s: not running: %v\n", binaryName, err)
		}
		return &exitCodeError{code: 1, err: err}
	}
	pid, _ := paths.CheckPIDFile(pidFile, binaryName)
	if pid > 0 {
		fmt.Printf("%s is running (PID %d)\n", binaryName, pid)
	} else {
		fmt.Printf("%s is running\n", binaryName)
	}
	fmt.Printf("  Version: %s\n  Mode:    %s\n  Port:    %d\n  Health:  %s\n", Version, appMode, port, strings.TrimSpace(string(body)))
	fmt.Printf("  Update:  %s\n", readPersistedUpdateStatus(cfg.Paths.Config, cfg.Paths.Data, Version, time.Now().UTC()))
	apiURL := fmt.Sprintf("%s://127.0.0.1:%d/api/healthz", proto, port)
	var health struct {
		Data struct {
			Features struct {
				I2P struct {
					State, Status, Hostname, Provider string
					Enabled, Running                  bool
				} `json:"i2p"`
			} `json:"features"`
		} `json:"data"`
	}
	apiErr := httpretry.DoWithResponse(ctx, client, 3, time.Second, func(requestCtx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(requestCtx, http.MethodGet, apiURL, nil)
	}, func(response *http.Response) error {
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return httpretry.StatusError(response)
		}
		var attemptHealth struct {
			Data struct {
				Features struct {
					I2P struct {
						State, Status, Hostname, Provider string
						Enabled, Running                  bool
					} `json:"i2p"`
				} `json:"features"`
			} `json:"data"`
		}
		if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&attemptHealth); err != nil {
			return err
		}
		health = attemptHealth
		return nil
	})
	if apiErr == nil {
		i2p := health.Data.Features.I2P
		if !i2p.Enabled {
			fmt.Printf("  I2P Eepsite: %s\n", strings.ReplaceAll(i2p.State, "_", " "))
		} else if i2p.Running {
			fmt.Printf("  I2P Eepsite: Running (%s)\n", i2p.Provider)
			if cfg.Paths.Data != "" {
				hostname, err := os.ReadFile(filepath.Join(cfg.Paths.Data, "i2p", "site", "hostname"))
				if err == nil && strings.TrimSpace(string(hostname)) != "" {
					fmt.Printf("  Address: %s\n", strings.TrimSpace(string(hostname)))
				}
			}
		} else {
			fmt.Printf("  I2P Eepsite: %s\n", i2p.State)
		}
	}
	return nil
}

func readPersistedUpdateStatus(configDir, dataDir, runningVersion string, now time.Time) string {
	serverConfig, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		return "unknown"
	}
	statusStore, err := store.OpenStoreWithRuntimeConfig(serverConfig.Server.Database, config.CacheConfig{}, configDir, dataDir, serverConfig.Paths.Backup)
	if err != nil {
		return "unknown"
	}
	defer func() { _ = statusStore.Close() }()
	return formatPersistedUpdateStatus(statusStore, runningVersion, now)
}

func formatPersistedUpdateStatus(statusStore *store.Store, runningVersion string, now time.Time) string {
	lang := i18n.DefaultLanguage()
	result, err := statusStore.ReadUpdateCheck(context.Background())
	hasResult := err == nil
	status := i18n.T(lang, "admin.update_page.status_unknown")
	if hasResult {
		if !result.CheckedAt.After(now) && now.Sub(result.CheckedAt) <= 48*time.Hour && result.Current == runningVersion {
			status = i18n.T(lang, "admin.update_page.no_update")
			if result.Available {
				status = i18n.Tf(lang, "admin.update_page.update_available", "version", result.Latest)
			}
		} else {
			status += " (" + i18n.Tf(lang, "admin.update_page.status_last_checked", "time", result.CheckedAt.Format(time.RFC3339)) + ")"
		}
	}
	if taskStatus, taskErr := statusStore.LatestUpdateCheckAttempt(context.Background()); taskErr == nil && taskStatus == "failed" {
		status += " (" + i18n.T(lang, "admin.update_page.status_task_failed")
		if hasResult {
			status += " " + i18n.T(lang, "admin.update_page.status_last_successful_result")
		}
		status += ")"
	}
	return status
}

func runServiceCommand(command, configDir, dataDir, cacheDir, logDir, backupDir, pidFile string) error {
	manager := svcmgr.New()
	manager.DataDir = dataDir
	switch command {
	case "--help", "help":
		manager.PrintHelp()
	case "--install", "install":
		return manager.Install()
	case "--uninstall", "uninstall":
		return manager.Uninstall(configDir, dataDir, cacheDir, logDir, backupDir, pidFile)
	case "--disable", "disable":
		return manager.Disable()
	case "start":
		return manager.Start()
	case "stop":
		return manager.Stop()
	case "restart":
		return manager.Restart()
	case "reload":
		return manager.Reload()
	default:
		return &exitCodeError{code: 2, err: fmt.Errorf("unknown service command: %s", command)}
	}
	return nil
}

func buildStartupBannerInfo(cfg *config.ServerConfig, appMode mode.Mode, binaryName, adminToken string, setupNeeded bool, srv *server.Server, startedAt time.Time) startupbanner.ServerBannerInfo {
	startupFQDN := config.StartupFQDN(cfg.Server.Domains, cfg.Server.Mode)
	return buildStartupBannerInfoWithFQDN(cfg, appMode, binaryName, adminToken, setupNeeded, srv, startedAt, startupFQDN)
}

func buildStartupBannerInfoWithFQDN(cfg *config.ServerConfig, appMode mode.Mode, binaryName, adminToken string, setupNeeded bool, srv *server.Server, startedAt time.Time, startupFQDN string) startupbanner.ServerBannerInfo {
	if binaryName == "" {
		binaryName = filepath.Base(os.Args[0])
	}
	modeLabel := appMode.String()
	if cfg.CLI.Debug {
		modeLabel += " [debugging]"
	}
	endpoints := startupEndpointURLs(startupFQDN, cfg.Server.BaseURL, cfg.Server.ListenPort, cfg.Server.TLSListenPort, cfg.Server.SSL.Enabled)
	urls := make([]string, 0, len(endpoints))
	for _, endpoint := range endpoints {
		if endpoint != "" {
			urls = append(urls, endpoint)
		}
	}
	adminPath := strings.Trim(cfg.Server.AdminPath, "/")
	if adminPath == "" {
		adminPath = "administration"
	}
	setupURL := ""
	if setupNeeded && len(urls) > 0 {
		setupURL = strings.TrimRight(urls[0], "/") + "/server/" + adminPath + "/setup"
	}
	onionURL, i2pURL := "", ""
	if srv != nil {
		onionURL, i2pURL = srv.StartupOverlayURLs()
	}
	return startupbanner.ServerBannerInfo{
		AppName:         binaryName,
		Version:         Version,
		AppMode:         modeLabel,
		StartupDatetime: startedAt.In(appformat.ServerLocation()).Format("January 02, 2006 at 15:04:05 MST"),
		URLs:            urls,
		OnionURL:        onionURL,
		I2PURL:          i2pURL,
		AdminToken:      adminToken,
		SetupURL:        setupURL,
		Lang:            i18n.DefaultLanguage(),
	}
}

func printStartupInfo(cfg *config.ServerConfig, appMode mode.Mode, binaryName, adminToken, setupToken string, setupNeeded bool, srv *server.Server) {
	info := buildStartupBannerInfo(cfg, appMode, binaryName, adminToken, setupNeeded, srv, time.Now())
	if len(info.URLs) == 0 {
		log.Printf("WARN public FQDN is unresolved; endpoint URLs are omitted")
	}
	startupbanner.Print(info)
	interactive := term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
	if err := writeSetupTokenDisclosure(os.Stdout, interactive, setupToken, info.Lang); err != nil {
		log.Printf("write one-time setup token to operator terminal: %v", err)
	}
}

func writeSetupTokenDisclosure(stdout io.Writer, interactive bool, setupToken, lang string) error {
	if setupToken == "" || !interactive {
		return nil
	}
	logger.ConsoleMu.Lock()
	defer logger.ConsoleMu.Unlock()
	_, err := fmt.Fprintf(stdout, "%s (shown once): %s\n", i18n.T(lang, "admin.setup.legacy_token_label"), setupToken)
	return err
}

func statusHealthURL(proto string, port int, basePath string) string {
	basePath = strings.TrimRight(basePath, "/")
	return fmt.Sprintf("%s://127.0.0.1:%d%s/server/healthz", proto, port, basePath)
}

func startupEndpointURLs(fqdn, baseURL string, httpPort, httpsPort int, sslEnabled bool) []string {
	if strings.TrimSpace(fqdn) == "" {
		return []string{""}
	}
	basePath := strings.TrimRight(config.RequestBaseURL(&http.Request{Header: make(http.Header)}, baseURL), "/")
	endpoint := func(proto string, port int) string {
		request := &http.Request{Host: fqdn, Header: make(http.Header)}
		if proto == "https" {
			request.TLS = &tls.ConnectionState{}
		}
		authority := config.RequestAuthority(request, fqdn, port)
		if authority == "" {
			return ""
		}
		return proto + "://" + authority + basePath
	}
	if httpsPort > 0 {
		return []string{endpoint("http", httpPort), endpoint("https", httpsPort)}
	}
	proto := "http"
	if sslEnabled || httpPort == 443 {
		proto = "https"
	}
	return []string{endpoint(proto, httpPort)}
}

func defaultListenPort(inContainer bool) (int, error) {
	if inContainer {
		return 80, nil
	}
	port := server.SelectRandomPort()
	if port == 0 {
		return 0, fmt.Errorf("no unused port is available in the 64000-64999 range")
	}
	return port, nil
}

func statusHTTPClient(fqdn string) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if fqdn != "" {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: fqdn}
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: transport}
}

func clusterRestartEnvironment() []string {
	blocked := map[string]struct{}{
		"DATABASE_URL": {}, "DB_PASSWORD": {}, "DB_TOKEN": {},
		"CACHE_URL": {}, "CACHE_TYPE": {}, "CACHE_HOST": {}, "CACHE_PORT": {}, "CACHE_USERNAME": {}, "CACHE_PASSWORD": {}, "CACHE_DB": {},
	}
	env := os.Environ()
	filtered := env[:0]
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if _, remove := blocked[key]; !remove {
			filtered = append(filtered, entry)
		}
	}
	return filtered
}

func handleMaintenance(ctx context.Context, cmd string, args []string, configDir, dataDir, cacheDir, backupDir, logDir, pidFile, binaryName string) error {
	switch cmd {
	case "--help", "help":
		fmt.Printf(`Maintenance commands:

  backup [file] [--include-ssl] [--include-data]
                    Include the config SSL directory and/or all data files
                    Default: %s/caslink-<timestamp>.tar.gz

  restore <file>    Restore from backup file

  update [cmd]      Manage updates
                    check         - Check for available updates
                    yes           - Download and install update
                    branch <name> - Switch update branch (stable|beta|devel; daily/rolling/dev/development are aliases)

  mode <mode>       Set application mode
                    production    - Normal operation (default)
                    development   - Detailed logging without debug endpoints
                    debug         - Maximum diagnostic logging and debug endpoints

  setup             Run interactive setup wizard
  setup-token       Rotate a pending setup token (root + interactive TTY)
  secret rotate     Rotate installation_secret or encryption_key
                    Requires root or server.operator_token, typed confirmation, and --reason

Examples:
  %s --maintenance backup
  %s --maintenance restore /path/to/backup.tar.gz
  %s --maintenance update check
  %s --maintenance mode development
  %s --maintenance setup-token
  %s --maintenance secret rotate encryption_key --confirm encryption_key --reason "planned key rotation"
`, backupDir, binaryName, binaryName, binaryName, binaryName, binaryName, binaryName)
		return nil
	case "update":
		sub := "yes"
		if len(args) > 0 {
			sub = args[0]
		}
		return handleUpdate(ctx, sub, args[1:], binaryName, configDir, dataDir, logDir)
	case "mode":
		if len(args) == 0 {
			fmt.Fprintf(os.Stderr, "Usage: %s --maintenance mode <production|development|debug>\n", binaryName)
			return &exitCodeError{code: 2, err: errors.New("maintenance mode requires production, development, or debug")}
		}
		m := args[0]
		if m != "production" && m != "development" && m != "debug" {
			fmt.Fprintf(os.Stderr, "Unknown mode: %s (must be production, development, or debug)\n", m)
			return &exitCodeError{code: 2, err: fmt.Errorf("unknown mode %q", m)}
		}
		if err := authorizeMaintenanceMode(ctx, configDir, dataDir); err != nil {
			return &exitCodeError{code: 77, err: err}
		}
		if err := persistMaintenanceMode(configDir, m); err != nil {
			return fmt.Errorf("save application mode: %w", err)
		}
		fmt.Printf("Mode set to: %s\nRestart the server for changes to take effect.\n", m)
		return nil
	case "backup":
		// Offline backup: pack config + data into a tar.gz[.enc]. The server
		// may or may not be running — for SQLite, callers should stop the
		// service first (warning printed). For external DBs (Postgres/MySQL/
		// MSSQL) this only captures the filesystem state; DB dumps are out of
		// scope for this offline path and remain the admin-panel job.
		password, rest := extractPasswordFlag(args)
		rest, includeSSL, includeData := extractBackupModifiers(rest)
		dst := ""
		if len(rest) > 0 {
			dst = rest[0]
		}
		cfg, cfgErr := config.LoadServerConfigFromDir(configDir)
		complianceRequired := cfgErr == nil && cfg.Server.Compliance.IsEnabled()
		diskThreshold := 90
		if cfgErr == nil && cfg != nil {
			diskThreshold = cfg.Server.Maintenance.Cleanup.DiskThreshold
		}
		if password == "" && complianceRequired {
			password = promptBackupPassword("Compliance mode requires an encrypted backup.\nBackup password: ")
		}
		opts := backup.Options{
			Password:           password,
			ComplianceRequired: complianceRequired,
			CreatedBy:          "administrator",
			AppVersion:         Version,
			DiskThreshold:      diskThreshold,
			IncludeSSL:         includeSSL,
			IncludeData:        includeData,
		}
		if err := runOfflineBackup(configDir, dataDir, cacheDir, backupDir, dst, opts); err != nil {
			if errors.Is(err, backup.ErrCompliancePasswordRequired) {
				fmt.Fprintf(os.Stderr, "Backup failed: %v\nSet a backup encryption password first (admin panel: /server/{admin_path}/backup) or pass --password.\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "Backup failed: %v\n", err)
			}
			return &exitCodeError{code: 1, err: err}
		}
	case "restore":
		password, rest := extractPasswordFlag(args)
		if len(rest) == 0 {
			fmt.Fprintf(os.Stderr, "Usage: %s --maintenance restore <file> [--password <password>]\n", binaryName)
			return &exitCodeError{code: 2, err: errors.New("restore file is required")}
		}
		src := rest[0]
		if password == "" && strings.HasSuffix(src, ".enc") {
			password = os.Getenv("CASLINK_BACKUP_PASSWORD")
			if password == "" {
				password = promptBackupPassword("Enter backup password: ")
			}
		}
		scheduledPassword := ""
		if strings.HasSuffix(src, ".enc") {
			scheduledPassword = os.Getenv("CASLINK_BACKUP_PASSWORD_NEW")
			if scheduledPassword == "" {
				scheduledPassword = promptBackupPassword("New scheduled-backup password: ")
				confirmation := promptBackupPassword("Confirm scheduled-backup password: ")
				if scheduledPassword == "" || scheduledPassword != confirmation {
					return &exitCodeError{code: 1, err: errors.New("scheduled-backup passwords are empty or do not match")}
				}
			}
		}
		limits := backup.RestoreLimits{}
		if cfg, err := config.LoadServerConfigFromDir(configDir); err == nil {
			limits = backup.RestoreLimitsFromValues(cfg.Server.Restore.MaxArchiveSize, cfg.Server.Restore.MaxExpandedSize, cfg.Server.Restore.MaxFiles, cfg.Server.Restore.MaxPathLength)
		}
		if err := runOfflineRestore(src, configDir, dataDir, password, scheduledPassword, limits); err != nil {
			fmt.Fprintf(os.Stderr, "Restore failed: %v\n", err)
			return &exitCodeError{code: 1, err: err}
		}
	case "setup":
		return runMaintenanceSetup(ctx, args, configDir, dataDir, logDir)
	case "setup-token":
		if len(args) != 0 {
			return &exitCodeError{code: 2, err: errors.New("setup-token accepts no arguments")}
		}
		if !paths.IsSystemMode() {
			return &exitCodeError{code: 77, err: errors.New("rotating the setup token requires root")}
		}
		if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
			return &exitCodeError{code: 77, err: errors.New("rotating the setup token requires an interactive TTY")}
		}
		token, err := rotatePendingSetupToken(ctx, configDir, dataDir)
		if err != nil {
			return fmt.Errorf("rotate pending setup token: %w", err)
		}
		fmt.Printf("Setup token (shown once): %s\n", token)
		return nil
	case "secret":
		return handleSecretMaintenance(ctx, args, configDir, dataDir)
	default:
		fmt.Fprintf(os.Stderr, "Unknown maintenance command: %s\nRun '%s --maintenance --help' for usage.\n", cmd, binaryName)
		return &exitCodeError{code: 2, err: fmt.Errorf("unknown maintenance command %q", cmd)}
	}
	// Suppress unused parameter warnings for dirs not used in all branches.
	_, _, _, _ = configDir, dataDir, logDir, pidFile
	return nil
}

func persistMaintenanceMode(configDir, selectedMode string) error {
	if selectedMode != "production" && selectedMode != "development" && selectedMode != "debug" {
		return fmt.Errorf("unknown application mode %q", selectedMode)
	}
	return config.SetServerValue(configDir, []string{"server", "mode"}, selectedMode)
}

// currentBranch reads the canonical update channel from the merged config.
func currentBranch(configDir string) string {
	cfg, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		return "stable"
	}
	branch, ok := updater.CanonicalBranch(cfg.Server.Update.Branch)
	if !ok {
		return "stable"
	}
	return branch
}

// saveBranch persists the canonical update channel in its effective source file.
func saveBranch(configDir, branch string) error {
	canonical, ok := updater.CanonicalBranch(branch)
	if !ok {
		return fmt.Errorf("unknown update channel %q", branch)
	}
	return config.SetDropInValue(configDir, "maintenance.yml", []string{"update", "branch"}, canonical)
}

func handleUpdate(ctx context.Context, cmd string, args []string, binaryName, configDir, dataDir, logDir string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	switch strings.TrimSpace(cmd) {
	case "--help", "help":
		fmt.Printf(`Update management:

  check             Check for available updates (no privileges required)
  yes               Download and install update (default)
  branch <name>     Set update branch: stable, beta, devel

Examples:
  %s --update check
  %s --update yes
  %s --update branch beta
  %s --update branch stable
`, binaryName, binaryName, binaryName, binaryName)
		return nil
	case "check":
		branch := currentBranch(configDir)
		fmt.Printf("Checking for updates (branch: %s)...\n", branch)
		release, err := checkCLIUpdate(ctx, Version, BuildEpoch, branch)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Update check failed: %v\n", err)
			return &exitCodeError{code: 1, err: err}
		}
		serverConfig, err := config.LoadServerConfigFromDir(configDir)
		if err != nil {
			return fmt.Errorf("load update status configuration: %w", err)
		}
		statusStore, err := store.OpenStoreWithRuntimeConfig(serverConfig.Server.Database, config.CacheConfig{}, configDir, dataDir, serverConfig.Paths.Backup)
		if err != nil {
			return fmt.Errorf("open update status database: %w", err)
		}
		persistErr := persistManualUpdateCheck(ctx, statusStore, branch, Version, release, time.Now().UTC())
		closeErr := statusStore.Close()
		if err := errors.Join(persistErr, closeErr); err != nil {
			return fmt.Errorf("persist update check result: %w", err)
		}
		if release == nil {
			fmt.Printf("Already up to date (%s)\n", Version)
		} else {
			fmt.Printf("Update available: %s -> %s\n", Version, release.TagName)
			fmt.Printf("Run '%s --update yes' to install.\n", binaryName)
		}
		return nil
	case "branch":
		if len(args) == 0 {
			fmt.Fprintf(os.Stderr, "Usage: %s --update branch <stable|beta|devel>\n", binaryName)
			return &exitCodeError{code: 2, err: errors.New("update branch is required")}
		}
		branchName, ok := updater.CanonicalBranch(args[0])
		if !ok {
			fmt.Fprintf(os.Stderr, "Unknown branch: %s (must be stable, beta, or devel)\n", args[0])
			return &exitCodeError{code: 2, err: fmt.Errorf("unknown branch %q", args[0])}
		}
		if err := saveBranch(configDir, branchName); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to persist branch: %v\n", err)
			return &exitCodeError{code: 1, err: err}
		}
		fmt.Printf("Update branch set to: %s\n", branchName)
		return nil
	case "yes", "":
		branch := currentBranch(configDir)
		fmt.Printf("Checking for updates (branch: %s)...\n", branch)
		release, err := updater.CheckForUpdateWithBuildEpoch(ctx, Version, BuildEpoch, branch)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Update check failed: %v\n", err)
			return &exitCodeError{code: 1, err: err}
		}
		if release == nil {
			fmt.Printf("Already up to date (%s)\n", Version)
			return nil
		}
		fmt.Printf("Downloading update %s...\n", release.TagName)
		if !paths.IsSystemMode() || runtime.GOOS == "windows" {
			if err := updater.CanUpdateUserBinary(); err == nil {
				if err := applyUserServerUpdate(ctx, release, configDir, dataDir, logDir); err != nil {
					fmt.Fprintf(os.Stderr, "Update failed: %v\n", err)
					return &exitCodeError{code: 1, err: err}
				}
				return nil
			} else if !paths.IsSystemMode() {
				fmt.Fprintf(os.Stderr, "Update failed: %v\n", err)
				return &exitCodeError{code: 1, err: err}
			}
		}
		return stageAndRestartServerUpdate(ctx, release, configDir, dataDir, logDir, true, updater.StageUpdate, svcmgr.New().Restart)
	default:
		fmt.Fprintf(os.Stderr, "Unknown update command: %s\nRun '%s --update --help' for usage.\n", cmd, binaryName)
		return &exitCodeError{code: 2, err: fmt.Errorf("unknown update command %q", cmd)}
	}
}

func applyUserServerUpdate(ctx context.Context, release *updater.Release, configDir, dataDir, logDir string) error {
	if err := updater.CanUpdateUserBinary(); err != nil {
		return fmt.Errorf("validate per-user installation: %w", err)
	}
	if err := validateUpdateAuditFile(configDir, logDir); err != nil {
		return fmt.Errorf("validate audit file before per-user update: %w", err)
	}
	if err := updater.StageUpdate(ctx, release, dataDir); err != nil {
		return fmt.Errorf("stage per-user update: %w", err)
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve per-user executable: %w", err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return fmt.Errorf("resolve per-user executable symlink: %w", err)
	}
	verified, protectedPath, err := updater.PrepareStagedUpdate(ctx, dataDir, filepath.Dir(executable), currentBranch(configDir), updater.CurrentUpdateUserID())
	if err != nil {
		if failureErr := failStagedUpdate(dataDir, release.TagName, "verification", "staged update failed verification"); failureErr != nil {
			return errors.Join(fmt.Errorf("verify per-user update: %w", err), failureErr)
		}
		return fmt.Errorf("verify per-user update: %w", err)
	}
	defer func() { _ = os.Remove(protectedPath) }()
	if verified.TagName != release.TagName {
		if err := removeStagedUpdate(dataDir); err != nil {
			return err
		}
		return errors.New("verified per-user update version changed")
	}
	if err := updater.ApplyStagedUpdate(executable, protectedPath, dataDir, Version, verified.TagName); err != nil {
		if _, pendingErr := os.Lstat(updater.PendingUpdatePath(executable)); pendingErr != nil {
			if failureErr := failStagedUpdate(dataDir, verified.TagName, "replacement", "staged update could not be applied"); failureErr != nil {
				return errors.Join(fmt.Errorf("apply per-user update: %w", err), failureErr)
			}
		}
		return fmt.Errorf("apply per-user update: %w", err)
	}
	if err := removeStagedUpdate(dataDir); err != nil {
		return fmt.Errorf("remove staged per-user update metadata: %w", err)
	}
	if err := updater.WriteUpdateAttemptMarker(dataDir, verified.TagName, updater.CurrentUpdateUserID()); err != nil {
		return fmt.Errorf("write per-user update attempt marker: %w", err)
	}
	manager := svcmgr.New()
	if !manager.HasUserService() {
		fmt.Printf("Update %s is installed; start the server to complete readiness verification.\n", verified.TagName)
		return nil
	}
	if err := manager.Restart(); err != nil {
		return rollbackUserServerUpdate(manager, executable, configDir, dataDir, logDir, "service_restart", err)
	}
	readyCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err := waitForWindowsUpdateReady(readyCtx, dataDir, verified.TagName); err != nil {
		if ready, markerErr := updater.HasReadyMarker(dataDir, verified.TagName); markerErr == nil && ready {
			return updater.FinalizePendingUpdate(executable, dataDir)
		}
		return rollbackUserServerUpdate(manager, executable, configDir, dataDir, logDir, "readiness", err)
	}
	return updater.FinalizePendingUpdate(executable, dataDir)
}

func rollbackUserServerUpdate(manager *svcmgr.Manager, executable, configDir, dataDir, logDir, failureStage string, cause error) error {
	if _, err := os.Lstat(updater.PendingUpdatePath(executable)); errors.Is(err, os.ErrNotExist) {
		return cause
	} else if err != nil {
		return fmt.Errorf("inspect per-user pending update after %s failure: %w", failureStage, err)
	}
	if err := manager.Stop(); err != nil {
		return fmt.Errorf("%v; stop unhealthy per-user server: %w", cause, err)
	}
	if _, err := updater.RollbackPendingUpdate(executable, dataDir); err != nil {
		reportErr := reportRollbackRestoreFailure(context.Background(), configDir, dataDir, logDir)
		return errors.Join(fmt.Errorf("%v; roll back per-user update: %w", cause, err), reportErr)
	}
	if err := manager.Start(); err != nil {
		return fmt.Errorf("%v; restart restored per-user server after %s failure: %w", cause, failureStage, err)
	}
	return cause
}

func persistManualUpdateCheck(ctx context.Context, statusStore *store.Store, channel, current string, release *updater.Release, checkedAt time.Time) error {
	latest, available := current, false
	if release != nil {
		latest, available = release.TagName, true
	}
	return statusStore.PersistUpdateCheck(ctx, channel, current, latest, available, checkedAt)
}

func stageAndRestartServerUpdate(ctx context.Context, release *updater.Release, configDir, dataDir, logDir string, startedElevated bool, stage func(context.Context, *updater.Release, string) error, restart func() error) error {
	if !startedElevated {
		err := errors.New("installing a server update requires starting the command as root or Administrator")
		fmt.Fprintf(os.Stderr, "Update failed: %v\n", err)
		return &exitCodeError{code: 1, err: err}
	}
	if err := validateUpdateAuditFile(configDir, logDir); err != nil {
		return &exitCodeError{code: 1, err: fmt.Errorf("validate audit file before server update: %w", err)}
	}
	if err := stage(ctx, release, dataDir); err != nil {
		fmt.Fprintf(os.Stderr, "Update failed: %v\n", err)
		return &exitCodeError{code: 1, err: err}
	}
	if runtime.GOOS == "windows" {
		return applyWindowsManualServerUpdate(ctx, release, configDir, dataDir, logDir)
	}
	fmt.Printf("Update %s staged. Restarting the service to apply it...\n", release.TagName)
	if err := restart(); err != nil {
		return &exitCodeError{code: 75, err: fmt.Errorf("update %s is staged; privileged service restart is required: %w", release.TagName, err)}
	}
	return &exitCodeError{code: 75, err: server.ErrUpdateRestartRequested}
}

func windowsPendingUpdateAttempt(dataDir string) (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve installed binary: %w", err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return "", fmt.Errorf("resolve installed binary symlink: %w", err)
	}
	record, err := updater.ReadPendingUpdate(updater.PendingUpdatePath(executable))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read pending Windows update: %w", err)
	}
	if filepath.Clean(record.InstallPath) != filepath.Clean(executable) {
		return "", errors.New("pending Windows update path does not match installed binary")
	}
	if record.Attempt != record.AttemptedVersion {
		return "", errors.New("pending Windows update attempt does not match candidate version")
	}
	if updateVersionsMatch(Version, record.Attempt) {
		consumed, err := updater.ConsumeWindowsUpdateAttemptMarker(dataDir, record.Attempt)
		if err != nil {
			return "", fmt.Errorf("consume Windows update attempt marker: %w", err)
		}
		if consumed {
			return record.AttemptedVersion, nil
		}
	}
	if !paths.IsSystemMode() && updater.CanUpdateUserBinary() == nil {
		ready, err := updater.HasReadyMarker(dataDir, record.AttemptedVersion)
		if err != nil {
			return "", fmt.Errorf("check per-user Windows update readiness: %w", err)
		}
		if ready {
			if err := updater.FinalizePendingUpdate(executable, dataDir); err != nil {
				return "", fmt.Errorf("finalize per-user Windows update: %w", err)
			}
			return "", nil
		}
		if _, err := updater.RollbackPendingUpdate(executable, dataDir); err != nil {
			return "", fmt.Errorf("roll back per-user Windows update: %w", err)
		}
		return "", updater.RestartSelf()
	}
	return "", nil
}

func updateVersionsMatch(running, attempted string) bool {
	return strings.TrimPrefix(strings.TrimSpace(running), "v") == strings.TrimPrefix(strings.TrimSpace(attempted), "v")
}

func applyWindowsManualServerUpdate(ctx context.Context, release *updater.Release, configDir, dataDir, logDir string) error {
	executable, err := os.Executable()
	if err != nil {
		return &exitCodeError{code: 1, err: fmt.Errorf("resolve installed binary: %w", err)}
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return &exitCodeError{code: 1, err: fmt.Errorf("resolve installed binary symlink: %w", err)}
	}
	manager := svcmgr.New()
	if err := manager.Stop(); err != nil {
		return &exitCodeError{code: 1, err: fmt.Errorf("stop Windows service before update: %w", err)}
	}
	if err := updater.ApplyStagedUpdate(executable, updater.StagedBinaryPath(dataDir), dataDir, Version, release.TagName); err != nil {
		if pending, statErr := os.Lstat(updater.PendingUpdatePath(executable)); statErr != nil || pending == nil {
			_ = manager.Start()
			return &exitCodeError{code: 1, err: fmt.Errorf("apply staged Windows update: %w", err)}
		}
		fmt.Fprintf(os.Stderr, "Update transaction needs readiness recovery: %v\n", err)
	}
	if err := updater.WriteWindowsUpdateAttemptMarker(dataDir, release.TagName, manager.ServiceName); err != nil {
		return rollbackWindowsManualServerUpdate(manager, executable, configDir, dataDir, logDir, "attempt_marker", fmt.Errorf("write Windows update attempt marker: %w", err))
	}
	if err := manager.Start(); err != nil {
		return rollbackWindowsManualServerUpdate(manager, executable, configDir, dataDir, logDir, "service_start", fmt.Errorf("start updated Windows service: %w", err))
	}
	readyCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err := waitForWindowsUpdateReady(readyCtx, dataDir, release.TagName); err != nil {
		ready, markerErr := updater.HasReadyMarker(dataDir, release.TagName)
		if markerErr != nil {
			return &exitCodeError{code: 1, err: fmt.Errorf("%v; inspect Windows update readiness: %w", err, markerErr)}
		}
		if ready {
			if finalizeErr := updater.FinalizePendingUpdate(executable, dataDir); finalizeErr != nil {
				return &exitCodeError{code: 1, err: fmt.Errorf("%v; finalize ready Windows update: %w", err, finalizeErr)}
			}
			return nil
		}
		return rollbackWindowsManualServerUpdate(manager, executable, configDir, dataDir, logDir, "readiness", err)
	}
	if err := updater.FinalizePendingUpdate(executable, dataDir); err != nil {
		return &exitCodeError{code: 1, err: fmt.Errorf("finalize ready Windows update: %w", err)}
	}
	return nil
}

func waitForWindowsUpdateReady(ctx context.Context, dataDir, version string) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		ready, err := updater.HasReadyMarker(dataDir, version)
		if err != nil {
			return fmt.Errorf("check Windows update readiness: %w", err)
		}
		if ready {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("updated Windows service did not become ready within 90 seconds: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func rollbackWindowsManualServerUpdate(manager *svcmgr.Manager, executable, configDir, dataDir, logDir, failureStage string, cause error) error {
	stopErr := manager.Stop()
	record, rollbackErr := updater.RollbackPendingUpdate(executable, dataDir)
	if rollbackErr != nil {
		reportErr := reportRollbackRestoreFailure(context.Background(), configDir, dataDir, logDir)
		if stopErr != nil {
			return &exitCodeError{code: 1, err: errors.Join(fmt.Errorf("%v; stop unhealthy Windows service: %v; roll back update: %w", cause, stopErr, rollbackErr), reportErr)}
		}
		return &exitCodeError{code: 1, err: errors.Join(fmt.Errorf("%v; roll back Windows update: %w", cause, rollbackErr), reportErr)}
	}
	if err := os.Remove(updater.RollbackUpdateResultPath(dataDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &exitCodeError{code: 1, err: fmt.Errorf("%v; clear Windows rollback result: %w", cause, err)}
	}
	reason := "candidate did not reach local readiness before rollback"
	if err := appendWindowsRollbackAudit(configDir, logDir, "update.rollback_started", record, failureStage, reason, "success"); err != nil {
		fmt.Fprintf(os.Stderr, "record Windows update rollback start: %v\n", err)
	}
	if err := appendWindowsRollbackAudit(configDir, logDir, "update.rolled_back", record, failureStage, reason, "success"); err != nil {
		fmt.Fprintf(os.Stderr, "record Windows update rollback result: %v\n", err)
	}
	if err := updater.WriteWindowsRollbackMarker(dataDir, record.AttemptedVersion, manager.ServiceName, updater.RollbackUpdateResult{
		PreviousVersion: record.PreviousVersion, AttemptedVersion: record.AttemptedVersion,
		FailureStage: failureStage, Reason: reason,
	}); err != nil {
		return &exitCodeError{code: 1, err: fmt.Errorf("%v; write Windows rollback notification marker: %w", cause, err)}
	}
	startErr := manager.Start()
	if startErr != nil {
		return &exitCodeError{code: 1, err: fmt.Errorf("%v; restart restored Windows service: %w", cause, startErr)}
	}
	return &exitCodeError{code: 1, err: cause}
}

func appendWindowsRollbackAudit(configDir, logDir, event string, record updater.PendingUpdateRecord, failureStage, reason, result string) error {
	serverConfig, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		return fmt.Errorf("load audit configuration for Windows update event: %w", err)
	}
	auditFilename := serverConfig.Logs.Audit.Filename
	fileMode := os.FileMode(0o600)
	if info, err := os.Stat(filepath.Join(logDir, auditFilename)); err == nil && info.Mode().Perm() == 0o640 {
		fileMode = 0o640
	}
	appLogger, err := logger.NewWithAuditFileModeAndName(logDir, false, fileMode, auditFilename)
	if err != nil {
		return fmt.Errorf("open audit log for Windows update event: %w", err)
	}
	defer appLogger.Close()
	configureAuditLogger(appLogger, serverConfig.Logs.Audit, serverConfig.Logs.Compress, serverConfig.Server.Compliance)
	details := map[string]string{
		"previous_version":  record.PreviousVersion,
		"attempted_version": record.AttemptedVersion,
		"failure_stage":     failureStage,
		"reason":            reason,
	}
	_, err = appLogger.AppendAudit(logger.AuditEvent{
		Event: event, Actor: logger.AuditActor{Type: "system"},
		Details: details, Result: result,
	})
	if err != nil {
		return fmt.Errorf("append Windows update event %s: %w", event, err)
	}
	return nil
}

func reportRollbackRestoreFailure(ctx context.Context, configDir, dataDir, logDir string) error {
	failure, err := updater.ReadRollbackRestoreFailure(dataDir)
	if err != nil {
		return err
	}
	record := updater.PendingUpdateRecord{
		PreviousVersion: failure.PreviousVersion, AttemptedVersion: failure.AttemptedVersion,
	}
	if !failure.RollbackStartedAudit {
		if err := appendWindowsRollbackAudit(configDir, logDir, "update.rollback_started", record, failure.FailureStage, failure.Reason, "success"); err != nil {
			return err
		}
		if err := updater.UpdateRollbackRestoreFailureDelivery(dataDir, true, false, false); err != nil {
			return err
		}
		failure.RollbackStartedAudit = true
	}
	if !failure.RollbackFailedAudit {
		if err := appendWindowsRollbackAudit(configDir, logDir, "update.rollback_failed", record, failure.FailureStage, failure.Reason, "failure"); err != nil {
			return err
		}
		if err := updater.UpdateRollbackRestoreFailureDelivery(dataDir, false, true, false); err != nil {
			return err
		}
		failure.RollbackFailedAudit = true
	}
	if !failure.NotificationSent {
		serverConfig, err := config.LoadServerConfigFromDir(configDir)
		if err != nil {
			return fmt.Errorf("load configuration for update rollback notification: %w", err)
		}
		st, err := store.OpenStoreWithRuntimeConfig(serverConfig.Server.Database, serverConfig.Server.Cache, configDir, dataDir, serverConfig.Paths.Backup)
		if err != nil {
			return fmt.Errorf("open store for update rollback notification: %w", err)
		}
		notifications := service.NewNotificationService(st)
		notifyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		notifyErr := notifications.NotifyAdminsEvent(notifyCtx, "update_failed", "error", "Update failed: "+failure.AttemptedVersion, fmt.Sprintf("Update %s failed during %s; restoring %s failed: %s", failure.AttemptedVersion, failure.FailureStage, failure.PreviousVersion, failure.Reason))
		cancel()
		closeErr := st.Close()
		if err := errors.Join(notifyErr, closeErr); err != nil {
			return fmt.Errorf("notify Server Admins about failed update rollback: %w", err)
		}
		if err := updater.UpdateRollbackRestoreFailureDelivery(dataDir, false, false, true); err != nil {
			return err
		}
		failure.NotificationSent = true
	}
	if failure.RollbackStartedAudit && failure.RollbackFailedAudit && failure.NotificationSent {
		if err := os.Remove(updater.RollbackRestoreFailurePath(dataDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("clear reported rollback restore failure: %w", err)
		}
	}
	return nil
}

func printHelp(binaryName string) {
	lang := i18n.DefaultLanguage()
	fmt.Print(i18n.Tf(lang, "cli.help_usage", "binary", binaryName))
	fmt.Printf("\n%s - %s\n\n", i18n.T(lang, "cli.help_product"), i18n.T(lang, "cli.help_product_description"))
	fmt.Printf("%s:\n", i18n.T(lang, "cli.help_options"))
	for _, option := range []struct{ flag, key string }{
		{"-h, --help", "help_help"}, {"-v, --version", "help_version"}, {"--mode MODE", "help_mode"},
		{"--config DIR", "help_config"}, {"--data DIR", "help_data"}, {"--cache DIR", "help_cache"},
		{"--backup DIR", "help_backup"}, {"--log DIR", "help_log"}, {"--pid FILE", "help_pid"},
		{"--address ADDR", "help_address"}, {"--port PORT", "help_port"}, {"--baseurl PATH", "help_baseurl"},
		{"--color MODE", "help_color"}, {"--lang CODE", "help_lang"}, {"--shell CMD", "help_shell"},
		{"--status", "help_status"}, {"--service CMD", "help_service"}, {"--daemon", "help_daemon"},
		{"--debug", "help_debug"}, {"--i2p", "help_i2p"}, {"--maintenance CMD", "help_maintenance"},
		{"--update CMD", "help_update"},
	} {
		fmt.Printf("  %-26s %s\n", option.flag, i18n.T(lang, "cli."+option.key))
	}

	fmt.Printf("\n%s:\n", i18n.T(lang, "cli.help_examples"))
	for _, example := range []struct{ args, key string }{
		{"", "help_example_default"}, {"--mode production --port 8080", "help_example_mode"},
		{"--baseurl /myproject", "help_example_baseurl"}, {"--status", "help_example_status"},
		{"--shell completions bash", "help_example_shell"}, {"--maintenance backup", "help_example_backup"},
		{"--update check", "help_example_update"},
	} {
		fmt.Printf("  %-38s # %s\n", strings.TrimSpace(binaryName+" "+example.args), i18n.T(lang, "cli."+example.key))
	}

	fmt.Printf("\n%s:\n", i18n.T(lang, "cli.help_default_paths"))
	defaultPaths := paths.GetDefaultPaths("webappsgo", "caslink")
	for _, path := range []struct{ label, value string }{
		{"help_path_config", defaultPaths.Config}, {"help_path_data", defaultPaths.Data},
		{"help_path_cache", defaultPaths.Cache}, {"help_path_backup", defaultPaths.Backup},
		{"help_path_log", defaultPaths.Log}, {"help_path_pid", defaultPaths.PID},
	} {
		fmt.Printf("  %s: %s\n", i18n.T(lang, "cli."+path.label), path.value)
	}

	fmt.Printf("\n%s: https://caslink.casapps.us\n", i18n.T(lang, "cli.help_documentation"))
	fmt.Printf("%s: https://github.com/webappsgo/caslink/issues\n", i18n.T(lang, "cli.help_issues"))
}

// handleShellCmd prints shell completions or init script for the given shell.
// Format: "completions bash", "completions zsh", "completions fish",
// "init bash", "init zsh", "init fish".
func handleShellCmd(cmd, binaryName string, args []string) error {
	if cmd == "--help" || cmd == "help" {
		fmt.Printf("Usage: %s --shell <completions|init> [SHELL]\n", binaryName)
		return nil
	}
	if cmd != "completions" && cmd != "init" {
		return &exitCodeError{code: 2, err: fmt.Errorf("unknown shell command %q", cmd)}
	}
	shell := strings.TrimSpace(os.Getenv("SHELL"))
	shell = filepath.Base(shell)
	if shell == "" || shell == "." || shell == string(filepath.Separator) {
		shell = "bash"
	}
	if len(args) > 0 {
		shell = args[0]
	}
	switch shell {
	case "sh", "dash", "ksh":
		if cmd == "init" {
			fmt.Printf("# Caslink has no completions for %s\n", shell)
			return nil
		}
		return &exitCodeError{code: 2, err: fmt.Errorf("shell completions are unavailable for %s", shell)}
	case "bash", "zsh", "fish", "powershell", "pwsh":
	default:
		return &exitCodeError{code: 2, err: fmt.Errorf("unsupported shell %q", shell)}
	}
	if cmd == "init" {
		switch shell {
		case "bash", "zsh":
			fmt.Printf("source <(%s --shell completions %s)\n", binaryName, shell)
		case "fish":
			fmt.Printf("%s --shell completions fish | source\n", binaryName)
		case "powershell", "pwsh":
			fmt.Printf("Invoke-Expression (& %s --shell completions powershell)\n", binaryName)
		}
		return nil
	}

	switch shell {
	case "bash":
		fmt.Printf("# Bash completions for %s\n", binaryName)
		fmt.Printf("complete -W '--help --version --mode --config --data --cache --backup --log --pid --address --port --baseurl --color --lang --shell --status --service --daemon --debug --maintenance --update' %s\n", binaryName)
	case "zsh":
		fmt.Printf("# Zsh completions for %s\n", binaryName)
		fmt.Printf("compdef _%s %s\n", binaryName, binaryName)
		fmt.Printf("_%s() {\n", binaryName)
		fmt.Printf("  _arguments \\\n")
		fmt.Printf("    '--help[Show help]' '--version[Show version]' \\\n")
		fmt.Printf("    '--mode[Application mode]:mode:(production development debug)' \\\n")
		fmt.Printf("    '--config[Config dir]:dir:_files' '--data[Data dir]:dir:_files' \\\n")
		fmt.Printf("    '--port[Port]:port:' '--address[Address]:addr:' \\\n")
		fmt.Printf("    '--color[Color]:mode:(auto yes no)' '--debug[Debug mode]'\n")
		fmt.Printf("}\n")
	case "fish":
		fmt.Printf("# Fish completions for %s\n", binaryName)
		for _, f := range []string{"help", "version", "status", "daemon", "debug"} {
			fmt.Printf("complete -c %s -l %s\n", binaryName, f)
		}
		for _, f := range []string{"mode", "config", "data", "cache", "backup", "log", "pid", "address", "port", "baseurl", "lang", "color"} {
			fmt.Printf("complete -c %s -l %s -r\n", binaryName, f)
		}
	case "powershell", "pwsh":
		fmt.Printf("Register-ArgumentCompleter -Native -CommandName %q -ScriptBlock { param($wordToComplete) @('--help','--version','--status','--service','--maintenance','--update','--shell','--mode','--config','--data','--cache','--backup','--log','--pid','--address','--port','--baseurl') | Where-Object { $_ -like \"$wordToComplete*\" } }\n", binaryName)
	default:
		return &exitCodeError{code: 2, err: fmt.Errorf("unsupported shell %q", shell)}
	}
	return nil
}

func printVersion(binaryName string) {
	fmt.Printf("%s version %s\n", binaryName, Version)
	if CommitID != "N/A" && CommitID != "" {
		fmt.Printf("Commit: %s\n", CommitID)
	}
	if BuildDate != "N/A" && BuildDate != "" {
		fmt.Printf("Built: %s\n", BuildDate)
	}
	if OfficialSite != "" {
		fmt.Printf("%s\n", OfficialSite)
	}
}
