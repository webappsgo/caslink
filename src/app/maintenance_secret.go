package app

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	"github.com/webappsgo/caslink/src/svcmgr"
	"golang.org/x/term"
)

type secretRotationOptions struct {
	name      string
	confirm   string
	reason    string
	tokenFile string
}

func handleSecretMaintenance(ctx context.Context, args []string, configDir, dataDir string) error {
	if len(args) == 0 || args[0] != "rotate" {
		return &exitCodeError{code: 2, err: errors.New("usage: --maintenance secret rotate <installation_secret|encryption_key>")}
	}
	args = args[1:]
	options, err := parseSecretRotationOptions(args)
	if err != nil {
		return &exitCodeError{code: 2, err: err}
	}
	isRoot := os.Geteuid() == 0
	if isRoot && options.tokenFile != "" {
		return &exitCodeError{code: 2, err: errors.New("--token-file is only used with server.operator_token authorization")}
	}
	actor := "cli:root"
	if !isRoot {
		token, readErr := readMaintenanceOperatorToken(options.tokenFile)
		if readErr != nil {
			return &exitCodeError{code: 77, err: readErr}
		}
		stored, found, readErr := config.GetSecretValue(configDir, "server.operator_token")
		if readErr != nil || !found || !config.ValidOperatorToken(stored) || subtle.ConstantTimeCompare([]byte(token), []byte(stored)) != 1 {
			return &exitCodeError{code: 77, err: errors.New("operator authorization failed")}
		}
		actor = "cli:server.operator_token"
	}
	if err := confirmSecretRotation(options); err != nil {
		return &exitCodeError{code: 77, err: err}
	}
	if n := utf8.RuneCountInString(strings.TrimSpace(options.reason)); n < 10 || n > 500 {
		return &exitCodeError{code: 2, err: errors.New("--reason must contain 10–500 characters")}
	}

	cfg, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		return fmt.Errorf("load configuration for secret rotation: %w", err)
	}
	key, err := appcrypto.DecodeKey(cfg.Server.Security.EncryptionKey)
	if err != nil {
		return fmt.Errorf("load encryption key for secret rotation: %w", err)
	}
	if isRoot {
		if err := svcmgr.DropPrivilegesIfRoot("caslink"); err != nil {
			return fmt.Errorf("drop privileges before secret rotation: %w", err)
		}
		if os.Geteuid() == 0 {
			return errors.New("secret rotation requires the caslink service account when run as root")
		}
	}
	db, err := store.OpenStoreWithRuntimeConfig(cfg.Server.Database, cfg.Server.Cache, configDir, dataDir, cfg.Paths.Backup)
	if err != nil {
		return fmt.Errorf("open application database for secret rotation: %w", err)
	}
	defer func() { _ = db.Close() }()
	cluster := service.NewClusterService(db)
	cluster.SetConfigDir(configDir)
	rotation, err := service.NewRootSecretRotationService(db, configDir, key, cluster.CheckSecretRotationHealth)
	if err != nil {
		return fmt.Errorf("initialize secret rotation: %w", err)
	}
	exports := service.NewUserDataService(db)
	if dataDir != "" {
		exports.ConfigureExportStorage(filepath.Join(dataDir, "privacy", "exports"), key)
	}
	rotation.SetEncryptionKeyChangeHook(func(ctx context.Context, previous, next []byte, _ int) error {
		return exports.ReencryptExports(ctx, previous, next)
	})
	if err := rotation.RecoverPending(ctx); err != nil {
		return fmt.Errorf("recover pending secret rotation: %w", err)
	}
	result, err := rotation.Rotate(ctx, service.RootSecretRotationRequest{
		Name: options.name, Actor: actor, Reason: options.reason, SourceIP: "local",
	})
	if err != nil {
		return fmt.Errorf("rotate %s: %w", options.name, err)
	}
	fmt.Printf("Rotated %s at %s; previous value valid until %s. A running server reloads the key within 30 seconds; restart to apply it immediately.\n", result.Name, result.RotatedAt.UTC().Format("2006-01-02T15:04:05Z"), result.PreviousTo.UTC().Format("2006-01-02T15:04:05Z"))
	return nil
}

func parseSecretRotationOptions(args []string) (secretRotationOptions, error) {
	var options secretRotationOptions
	if len(args) == 0 || (args[0] != "installation_secret" && args[0] != "encryption_key") {
		return options, errors.New("usage: --maintenance secret rotate <installation_secret|encryption_key> --reason <10–500 characters> [--confirm <name>] [--token-file <path|->]")
	}
	options.name = args[0]
	for i := 1; i < len(args); i++ {
		arg := args[i]
		if i+1 >= len(args) {
			return options, fmt.Errorf("%s requires a value", arg)
		}
		i++
		switch arg {
		case "--confirm":
			if options.confirm != "" {
				return options, errors.New("--confirm may be specified only once")
			}
			options.confirm = args[i]
		case "--reason":
			if options.reason != "" {
				return options, errors.New("--reason may be specified only once")
			}
			options.reason = args[i]
		case "--token-file":
			if options.tokenFile != "" {
				return options, errors.New("--token-file may be specified only once")
			}
			options.tokenFile = args[i]
		default:
			return options, fmt.Errorf("unknown secret rotation option %q", arg)
		}
	}
	if strings.TrimSpace(options.reason) == "" {
		return options, errors.New("--reason is required")
	}
	if n := utf8.RuneCountInString(strings.TrimSpace(options.reason)); n < 10 || n > 500 {
		return options, errors.New("--reason must contain 10–500 characters")
	}
	return options, nil
}

func confirmSecretRotation(options secretRotationOptions) error {
	if !isInteractiveMaintenance() {
		if options.confirm != options.name {
			return errors.New("non-interactive secret rotation requires --confirm with the secret name")
		}
		return nil
	}
	if options.confirm == "" {
		confirmed, err := readMaintenanceInput(bufio.NewReader(os.Stdin), "Type "+options.name+" to confirm: ", false)
		if err != nil {
			return fmt.Errorf("read secret rotation confirmation: %w", err)
		}
		options.confirm = confirmed
	}
	if options.confirm != options.name {
		return errors.New("secret rotation confirmation did not match the secret name")
	}
	return nil
}

func isInteractiveMaintenance() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

func readMaintenanceOperatorToken(tokenFile string) (string, error) {
	if tokenFile == "" {
		if term.IsTerminal(int(os.Stdin.Fd())) {
			return readMaintenanceInput(bufio.NewReader(os.Stdin), "Operator token: ", true)
		}
		return "", errors.New("non-interactive operator authorization requires --token-file -")
	}
	var reader io.Reader
	var readerCloser io.Closer
	if tokenFile == "-" {
		if term.IsTerminal(int(os.Stdin.Fd())) {
			return "", errors.New("--token-file - is only valid when standard input is not a terminal")
		}
		reader = os.Stdin
	} else {
		file, err := openPrivateTokenFile(tokenFile)
		if err != nil {
			return "", err
		}
		reader = file
		readerCloser = file
	}
	data, err := io.ReadAll(io.LimitReader(reader, 256))
	if readerCloser != nil {
		if closeErr := readerCloser.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		return "", errors.New("could not read operator token")
	}
	token := strings.TrimSpace(string(data))
	if !config.ValidOperatorToken(token) {
		return "", errors.New("operator token is invalid")
	}
	return token, nil
}
