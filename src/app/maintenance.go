// Offline maintenance helpers for `caslink --maintenance backup` and
// `caslink --maintenance restore` (AI.md PART 22). These run against the
// local files and every shared app_secrets row; remote database contents need
// a separate provider dump. SQLite databases are included from the data dir.
package app

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/caslink/src/backup"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/paths"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
	"golang.org/x/term"
)

// runOfflineBackup delegates to backup.RunBackup.
func runOfflineBackup(configDir, dataDir, cacheDir, backupDir, explicitDst string, opts backup.Options) error {
	cfg, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		return fmt.Errorf("load configuration for backup: %w", err)
	}
	opts.TempDir, err = paths.EnsureDirectory(filepath.Join(cacheDir, "tmp"))
	if err != nil {
		return fmt.Errorf("prepare application temporary directory: %w", err)
	}
	db, err := store.OpenStoreWithRuntimeConfig(cfg.Server.Database, cfg.Server.Cache, configDir, dataDir, backupDir)
	if err != nil {
		return fmt.Errorf("open application database for backup: %w", err)
	}
	defer func() { _ = db.Close() }()
	if err := db.EnsureGeneratedAppSecrets(context.Background()); err != nil {
		return fmt.Errorf("initialize application secrets for backup: %w", err)
	}
	rows, err := db.ExportAppSecrets(context.Background())
	if err != nil {
		return fmt.Errorf("read application secrets for backup: %w", err)
	}
	opts.AppSecrets = make(map[string]backup.AppSecret, len(rows))
	for _, row := range rows {
		opts.AppSecrets[row.Name] = backup.AppSecret{Value: row.Value, Version: row.Version, UpdatedAt: row.UpdatedAt}
	}
	return backup.RunBackup(configDir, dataDir, backupDir, explicitDst, opts)
}

// runOfflineRestore delegates to backup.RunRestore.
func runOfflineRestore(src, configDir, dataDir, password, scheduledPassword string, limits backup.RestoreLimits) error {
	if strings.HasSuffix(src, ".enc") && scheduledPassword == "" {
		return fmt.Errorf("encrypted restore requires a scheduled-backup password")
	}
	if !strings.HasSuffix(src, ".enc") {
		scheduledPassword = ""
	}
	secrets, err := backup.ReadAppSecrets(src, password)
	if err != nil {
		return fmt.Errorf("read application secrets from backup: %w", err)
	}
	if err := backup.RunRestoreWithLimits(src, configDir, dataDir, password, limits); err != nil {
		return err
	}
	cfg, err := config.LoadServerConfigFromDir(configDir)
	if err != nil {
		return fmt.Errorf("load restored configuration: %w", err)
	}
	db, err := store.OpenStoreWithRuntimeConfig(cfg.Server.Database, cfg.Server.Cache, configDir, dataDir, cfg.Paths.Backup)
	if err != nil {
		return fmt.Errorf("open restored application database: %w", err)
	}
	defer func() { _ = db.Close() }()
	rows := make([]store.AppSecret, 0, len(secrets))
	for name, secret := range secrets {
		rows = append(rows, store.AppSecret{Name: name, Value: secret.Value, Version: secret.Version, UpdatedAt: secret.UpdatedAt})
	}
	if err := db.RestoreAppSecrets(context.Background(), rows); err != nil {
		return fmt.Errorf("restore application secrets: %w", err)
	}
	if scheduledPassword != "" {
		if err := config.SetBackupEncryptionPassword(configDir, cfg, scheduledPassword); err != nil {
			return fmt.Errorf("restore scheduled-backup password: %w", err)
		}
	}
	var recoveryToken string
	if db.ClusterEnabled() {
		recoveryToken, err = service.NewClusterService(db).CreateSetupRecoveryToken(context.Background(), "restore")
	} else {
		recoveryToken, err = config.CreateSetupRecoveryTokenForScope(configDir, "restore")
	}
	if err != nil {
		return fmt.Errorf("create restored primary-admin verification token: %w", err)
	}
	if recoveryToken != "" && isInteractiveMaintenance() {
		if _, err := fmt.Fprintf(os.Stdout, "Setup token (shown once): %s\n", recoveryToken); err != nil {
			return fmt.Errorf("display restored primary-admin verification token: %w", err)
		}
	}
	return nil
}

// extractPasswordFlag scans args for "--password <value>" (or
// "--password=<value>") per AI.md PART 22's CLI usage, returning the
// password and the remaining positional args in order.
func extractPasswordFlag(args []string) (password string, rest []string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--password":
			if i+1 < len(args) {
				password = args[i+1]
				i++
			}
		case len(arg) > len("--password=") && arg[:len("--password=")] == "--password=":
			password = arg[len("--password="):]
		default:
			rest = append(rest, arg)
		}
	}
	return password, rest
}

func extractBackupModifiers(args []string) (rest []string, includeSSL, includeData bool) {
	for _, arg := range args {
		switch arg {
		case "--include-ssl":
			includeSSL = true
		case "--include-data":
			includeData = true
		default:
			rest = append(rest, arg)
		}
	}
	return rest, includeSSL, includeData
}

// promptBackupPassword prints prompt to stderr and reads a password from the
// terminal without echoing it, per AI.md PART 22 ("Prompts for password").
// Falls back to a plain (echoed) line read when stdin is not a terminal, so
// scripted/non-interactive callers do not hang.
func promptBackupPassword(prompt string) string {
	fmt.Fprint(os.Stderr, prompt)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		pw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return ""
		}
		return string(pw)
	}
	// Non-terminal stdin: read a full line so passwords containing spaces are
	// preserved (Fscanln would truncate at the first whitespace).
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimRight(line, "\r\n")
}
