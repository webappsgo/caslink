package app

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"strings"

	"golang.org/x/term"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/logger"
	"github.com/webappsgo/caslink/src/paths"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
)

func authorizeMaintenanceMode(ctx context.Context, configDir, dataDir string) error {
	if paths.IsSystemMode() {
		return authorizeModeChange(true, false, nil)
	}
	current, err := user.Current()
	if err != nil {
		return fmt.Errorf("identify current account: %w", err)
	}
	serviceAccount := isCaslinkServiceAccount(current.Username)
	return authorizeModeChange(false, serviceAccount, func() error {
		return authenticateMaintenanceAdmin(ctx, configDir, dataDir)
	})
}

func authorizeModeChange(isElevated, isServiceAccount bool, authenticate func() error) error {
	if isElevated {
		fmt.Fprintln(os.Stderr, "WARNING: changing the configured application mode affects server behavior.")
		return nil
	}
	if !isServiceAccount {
		return errors.New("changing application mode requires administrator authorization or root")
	}
	if authenticate == nil {
		return errors.New("administrator authentication is unavailable")
	}
	return authenticate()
}

func isCaslinkServiceAccount(username string) bool {
	username = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(username), "\\", "/"))
	return username == "caslink" || strings.HasSuffix(username, "/caslink")
}

func authenticateMaintenanceAdmin(ctx context.Context, configDir, dataDir string) error {
	reader := bufio.NewReader(os.Stdin)
	username, err := readMaintenanceInput(reader, "Admin username: ", false)
	if err != nil {
		return fmt.Errorf("read administrator username: %w", err)
	}
	password, err := readMaintenanceInput(reader, "Admin password: ", true)
	if err != nil {
		return fmt.Errorf("read administrator password: %w", err)
	}
	if strings.TrimSpace(username) == "" || password == "" {
		return errors.New("administrator credentials are required")
	}
	cfg, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		return fmt.Errorf("load configuration for administrator authentication: %w", err)
	}
	st, err := store.OpenStoreWithRuntimeConfig(cfg.Server.Database, cfg.Server.Cache, configDir, dataDir, cfg.Paths.Backup)
	if err != nil {
		return fmt.Errorf("open account database for administrator authentication: %w", err)
	}
	defer func() { _ = st.Close() }()
	admin, err := service.NewAuthService(st).AuthenticateAdmin(ctx, strings.TrimSpace(username), password)
	if err != nil {
		return errors.New("invalid administrator credentials")
	}
	if !admin.TOTPEnabled {
		return nil
	}
	key, err := appcrypto.DecodeKey(cfg.Server.Security.EncryptionKey)
	if err != nil {
		return fmt.Errorf("load administrator MFA key: %w", err)
	}
	totp := service.NewTOTPService(st, key, cfg.Server.Security.EncryptionKeyVersion)
	secret, err := totp.GetTOTPSecretFor("admin", admin.ID)
	if err != nil {
		return fmt.Errorf("load administrator MFA secret: %w", err)
	}
	code, err := readMaintenanceInput(reader, "Admin authenticator code: ", true)
	if err != nil {
		return fmt.Errorf("read administrator authenticator code: %w", err)
	}
	if !totp.VerifyTOTPCode(secret, strings.TrimSpace(code)) {
		return errors.New("invalid administrator authenticator code")
	}
	return nil
}

func rotatePendingSetupToken(ctx context.Context, configDir, dataDir string) (string, error) {
	cfg, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		return "", fmt.Errorf("load configuration for setup-state check: %w", err)
	}
	hasPrimaryAdmin, err := store.PrimaryAdminExistsReadOnly(ctx, cfg.Server.Database, dataDir)
	if err != nil {
		return "", fmt.Errorf("check primary administrator setup state: %w", err)
	}
	if hasPrimaryAdmin {
		st, err := store.OpenStoreWithRuntimeConfig(cfg.Server.Database, cfg.Server.Cache, configDir, dataDir, cfg.Paths.Backup)
		if err != nil {
			return "", fmt.Errorf("open database for setup-token rotation: %w", err)
		}
		defer func() { _ = st.Close() }()
		if st.ClusterEnabled() {
			cluster := service.NewClusterService(st)
			_, recoveryPending, err := cluster.SetupRecoveryMarker(ctx)
			if err != nil {
				return "", fmt.Errorf("check cluster recovery state: %w", err)
			}
			if !recoveryPending {
				return "", &exitCodeError{code: 2, err: errors.New("setup is already complete")}
			}
			return cluster.RotateSetupRecoveryToken(ctx)
		}
	}
	recoveryPending, err := config.IsSetupRecoveryPending(configDir)
	if err != nil {
		return "", fmt.Errorf("check setup recovery state: %w", err)
	}
	if hasPrimaryAdmin && !recoveryPending {
		return "", &exitCodeError{code: 2, err: errors.New("setup is already complete")}
	}
	return config.RotateSetupToken(configDir)
}

func runMaintenanceSetup(ctx context.Context, args []string, configDir, dataDir, logDir string) error {
	if len(args) != 0 {
		return &exitCodeError{code: 2, err: errors.New("setup accepts no arguments")}
	}
	cfg, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		return fmt.Errorf("load configuration for setup recovery: %w", err)
	}
	primaryExists, err := store.PrimaryAdminExistsReadOnly(ctx, cfg.Server.Database, dataDir)
	if err != nil {
		return fmt.Errorf("check primary administrator setup state: %w", err)
	}
	if !primaryExists {
		token, err := config.EnsureSetupToken(configDir, true)
		if err != nil {
			return fmt.Errorf("initialize first-run setup token: %w", err)
		}
		if token != "" && isInteractiveMaintenance() {
			fmt.Printf("Setup token (shown once): %s\n", token)
		}
		return nil
	}
	if !paths.IsSystemMode() {
		return errors.New("setup is for first-run initialization or privileged admin recovery, not configuration reset; edit server.yml or the server.d drop-ins and restart to reconfigure")
	}
	if !isInteractiveMaintenance() {
		return errors.New("installed-server setup recovery requires an interactive TTY for scope selection and typed confirmation")
	}
	return runPrimaryAdminRecovery(ctx, cfg, configDir, dataDir, logDir, bufio.NewReader(os.Stdin), os.Stdout)
}

func runPrimaryAdminRecovery(ctx context.Context, cfg *config.ServerConfig, configDir, dataDir, logDir string, reader *bufio.Reader, output io.Writer) error {
	scope, err := readMaintenanceInput(reader, "Primary admin recovery scope (credentials/mfa): ", false)
	if err != nil {
		return fmt.Errorf("read primary administrator recovery scope: %w", err)
	}
	scope = strings.TrimSpace(scope)
	if scope != "credentials" && scope != "mfa" {
		return errors.New("recovery scope must be credentials or mfa")
	}
	phrase := "RECOVER PRIMARY ADMIN CREDENTIALS"
	if scope == "mfa" {
		phrase = "RESET PRIMARY ADMIN MFA"
	}
	confirmed, err := readMaintenanceInput(reader, "Type "+phrase+" to confirm: ", false)
	if err != nil {
		return fmt.Errorf("read recovery confirmation: %w", err)
	}
	if confirmed != phrase {
		return errors.New("primary administrator recovery confirmation did not match")
	}
	st, err := store.OpenStoreWithRuntimeConfig(cfg.Server.Database, cfg.Server.Cache, configDir, dataDir, cfg.Paths.Backup)
	if err != nil {
		return fmt.Errorf("open account database for primary administrator recovery: %w", err)
	}
	defer func() { _ = st.Close() }()
	if scope == "credentials" {
		if st.ClusterEnabled() {
			token, err := service.NewClusterService(st).CreateSetupRecoveryToken(ctx, scope)
			if err != nil {
				return fmt.Errorf("create cluster credentials recovery token: %w", err)
			}
			if _, err := fmt.Fprintf(output, "Setup token (shown once): %s\n", token); err != nil {
				return fmt.Errorf("display credentials recovery token: %w", err)
			}
			return nil
		}
		token, err := config.CreateSetupRecoveryTokenForScope(configDir, scope)
		if err != nil {
			return fmt.Errorf("create credentials recovery token: %w", err)
		}
		if _, err := fmt.Fprintf(output, "Setup token (shown once): %s\n", token); err != nil {
			return fmt.Errorf("display credentials recovery token: %w", err)
		}
		return nil
	}
	return recoverPrimaryAdminMFA(ctx, st, cfg.Server.Security.RuntimeEncryptionKey(), logDir, output)
}

func recoverPrimaryAdminMFA(ctx context.Context, st *store.Store, encodedKey, logDir string, output io.Writer) error {
	encryptionKey, err := appcrypto.DecodeKey(encodedKey)
	if err != nil {
		return fmt.Errorf("load encryption key for primary administrator MFA recovery: %w", err)
	}
	if err := st.SetMFAEncryptionKey(encryptionKey); err != nil {
		return fmt.Errorf("migrate stored MFA secrets before primary administrator recovery: %w", err)
	}
	auth := service.NewAuthService(st)
	adminID, err := auth.PrimaryAdminID(ctx)
	if err != nil {
		return fmt.Errorf("load primary administrator: %w", err)
	}
	admin, err := auth.GetAdminByID(ctx, adminID)
	if err != nil {
		return fmt.Errorf("load primary administrator identity: %w", err)
	}
	err = st.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM totp_secrets WHERE user_type='admin' AND user_id=?`, adminID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM passkeys WHERE user_type='admin' AND user_id=?`, adminID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type='admin' AND user_id=?`, adminID)
		return err
	})
	if err != nil {
		return fmt.Errorf("clear primary administrator MFA factors: %w", err)
	}
	appLogger, err := logger.New(logDir, false)
	if err != nil {
		return fmt.Errorf("open audit log for MFA recovery: %w", err)
	}
	defer appLogger.Close()
	if _, err := appLogger.AppendAudit(logger.AuditEvent{Event: "admin.mfa_recovered", Category: "admin", Actor: logger.AuditActor{Type: "root"}, Details: map[string]string{"username": admin.Username, "actor": "root"}, Result: "success", Source: "cli"}); err != nil {
		return fmt.Errorf("record primary administrator MFA recovery: %w", err)
	}
	if _, err := fmt.Fprintln(output, "Primary administrator MFA recovery completed."); err != nil {
		return fmt.Errorf("display primary administrator MFA recovery result: %w", err)
	}
	return nil
}

func readMaintenanceInput(reader *bufio.Reader, prompt string, secret bool) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		if secret {
			value, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			return string(value), err
		}
		var value strings.Builder
		var oneByte [1]byte
		for value.Len() < 4096 {
			count, err := os.Stdin.Read(oneByte[:])
			if count > 0 {
				if oneByte[0] == '\n' {
					return strings.TrimSuffix(value.String(), "\r"), nil
				}
				value.WriteByte(oneByte[0])
			}
			if err != nil {
				if value.Len() > 0 {
					return value.String(), nil
				}
				return "", err
			}
		}
		return "", errors.New("administrator username exceeds the maximum length")
	}
	value, err := reader.ReadString('\n')
	if err != nil && len(value) == 0 {
		return "", err
	}
	return strings.TrimRight(value, "\r\n"), nil
}
