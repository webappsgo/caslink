package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strings"

	"golang.org/x/term"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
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
	st, err := store.OpenStoreWithRuntimeConfig(cfg.Server.Database, cfg.Server.Cache, configDir, dataDir)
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
		return "", &exitCodeError{code: 2, err: errors.New("setup is already complete")}
	}
	return config.RotateSetupToken(configDir)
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
