package store

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

// ErrSecurityThanksOptIn rejects acknowledgments edited beyond the researcher's credit preference.
var ErrSecurityThanksOptIn = errors.New("security acknowledgment edit exceeds researcher credit preference")

// AppSecret is one persisted cluster-wide application secret row.
type AppSecret struct {
	Name      string
	Value     string
	Version   int
	UpdatedAt string
}

// ClusterSecret is one encrypted shared secrets.yml value.
type ClusterSecret struct {
	Key       string
	ValueEnc  string
	Version   int64
	UpdatedAt string
	UpdatedBy string
}

var ErrClusterSecretRevisionConflict = errors.New("cluster secret revision conflict")
var ErrClusterEncryptionKeyNotShared = errors.New("cluster encryption key cannot be stored as a shared secret")

// ListClusterSecrets returns the current encrypted shared-secret snapshot.
func (s *Store) ListClusterSecrets(ctx context.Context) ([]ClusterSecret, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.ServerDB.QueryContext(queryCtx, `SELECT key,value_enc,version,updated_at,updated_by FROM srv_secrets ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	secrets := make([]ClusterSecret, 0)
	for rows.Next() {
		var secret ClusterSecret
		if err := rows.Scan(&secret.Key, &secret.ValueEnc, &secret.Version, &secret.UpdatedAt, &secret.UpdatedBy); err != nil {
			return nil, err
		}
		secrets = append(secrets, secret)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return secrets, nil
}

// GetClusterSecretVersion returns the shared configuration version used by
// nodes to detect secret changes, including removals.
func (s *Store) GetClusterSecretVersion(ctx context.Context) (int64, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var version int64
	err := s.ServerDB.QueryRowContext(queryCtx, `SELECT version FROM `+s.clusterConfigMetaTable()+` WHERE id=1`).Scan(&version)
	return version, err
}

func (s *Store) clusterConfigMetaTable() string {
	if s.ClusterEnabled() {
		return "srv_config_meta"
	}
	return "config_meta"
}

func (s *Store) advanceClusterConfigVersion(ctx context.Context, tx *sql.Tx) error {
	if s.ClusterEnabled() {
		_, err := tx.ExecContext(ctx, `UPDATE srv_config_meta SET version=version+1,updated_at=? WHERE id=1`, time.Now().UTC().Unix())
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE config_meta SET version=version+1,updated_at=? WHERE id=1`, time.Now().UTC().Unix())
	return err
}

// SetClusterSecret stores an encrypted value and advances both its row
// revision and the shared configuration version in one transaction.
func (s *Store) SetClusterSecret(ctx context.Context, key, valueEnc, updatedBy string, expectedVersion *int64) (int64, error) {
	if key == "security.encryption_key" {
		return 0, ErrClusterEncryptionKeyNotShared
	}
	if strings.TrimSpace(key) == "" || len(key) > 255 || updatedBy == "" || !strings.HasPrefix(valueEnc, "enc:v1:") {
		return 0, errors.New("cluster secret requires a key, encrypted value, and writer")
	}
	updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
	var nextVersion int64
	err := s.WriteServer(ctx, func(tx *sql.Tx) error {
		var current int64
		err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets WHERE key=?`, key).Scan(&current)
		if err == sql.ErrNoRows {
			if expectedVersion != nil {
				return ErrClusterSecretRevisionConflict
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO srv_secrets(key,value_enc,version,updated_at,updated_by) VALUES(?,?,1,?,?)`, key, valueEnc, updatedAt, updatedBy); err != nil {
				if isDuplicateKeyError(err) {
					return ErrClusterSecretRevisionConflict
				}
				return fmt.Errorf("insert cluster secret: %w", err)
			}
			nextVersion = 1
		} else if err != nil {
			return fmt.Errorf("read cluster secret version: %w", err)
		} else {
			if expectedVersion != nil && current != *expectedVersion {
				return ErrClusterSecretRevisionConflict
			}
			result, err := tx.ExecContext(ctx, `UPDATE srv_secrets SET value_enc=?,version=version+1,updated_at=?,updated_by=? WHERE key=? AND version=?`, valueEnc, updatedAt, updatedBy, key, current)
			if err != nil {
				return fmt.Errorf("update cluster secret: %w", err)
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("read cluster secret update result: %w", err)
			}
			if changed != 1 {
				return ErrClusterSecretRevisionConflict
			}
			nextVersion = current + 1
		}
		if err := s.advanceClusterConfigVersion(ctx, tx); err != nil {
			return fmt.Errorf("advance shared configuration version: %w", err)
		}
		return nil
	})
	return nextVersion, err
}

// DeleteClusterSecret removes one shared secret and advances the shared
// configuration version so every node rewrites its local secrets file.
func (s *Store) DeleteClusterSecret(ctx context.Context, key string, expectedVersion *int64) error {
	if key == "security.encryption_key" {
		return ErrClusterEncryptionKeyNotShared
	}
	if strings.TrimSpace(key) == "" {
		return errors.New("cluster secret key is required")
	}
	return s.WriteServer(ctx, func(tx *sql.Tx) error {
		var current int64
		if err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets WHERE key=?`, key).Scan(&current); err != nil {
			if err == sql.ErrNoRows {
				return ErrClusterSecretRevisionConflict
			}
			return fmt.Errorf("read cluster secret version: %w", err)
		}
		if expectedVersion != nil && current != *expectedVersion {
			return ErrClusterSecretRevisionConflict
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM srv_secrets WHERE key=? AND version=?`, key, current)
		if err != nil {
			return fmt.Errorf("delete cluster secret: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read cluster secret delete result: %w", err)
		}
		if changed != 1 {
			return ErrClusterSecretRevisionConflict
		}
		if err := s.advanceClusterConfigVersion(ctx, tx); err != nil {
			return fmt.Errorf("advance shared configuration version: %w", err)
		}
		return nil
	})
}

// ExportAppSecrets returns every app_secrets row, including grace-period keys.
func (s *Store) ExportAppSecrets(ctx context.Context) ([]AppSecret, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.ServerDB.QueryContext(queryCtx, `SELECT name,value,version,updated_at FROM app_secrets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	secrets := make([]AppSecret, 0)
	for rows.Next() {
		var secret AppSecret
		if err := rows.Scan(&secret.Name, &secret.Value, &secret.Version, &secret.UpdatedAt); err != nil {
			return nil, err
		}
		secrets = append(secrets, secret)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := validateRequiredAppSecrets(secrets); err != nil {
		return nil, err
	}
	return secrets, nil
}

func validateRequiredAppSecrets(secrets []AppSecret) error {
	seen := make(map[string]bool, len(secrets))
	for _, secret := range secrets {
		if secret.Name == "" || secret.Value == "" || secret.Version < 1 || secret.UpdatedAt == "" {
			return fmt.Errorf("application secrets contain invalid row metadata")
		}
		if !strings.HasSuffix(secret.UpdatedAt, "Z") {
			return fmt.Errorf("application secret %q updated_at is not RFC 3339 UTC text", secret.Name)
		}
		if _, err := ParseAppSecretTimestamp(secret.UpdatedAt); err != nil {
			return fmt.Errorf("application secret %q updated_at is invalid: %w", secret.Name, err)
		}
		seen[secret.Name] = true
	}
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		if !seen[name] {
			return fmt.Errorf("application secret %q is missing", name)
		}
	}
	return nil
}

// RestoreAppSecrets replaces rows for SQLite restores; for remote databases it
// seeds only an empty app_secrets table, preserving live cluster keys otherwise.
func (s *Store) RestoreAppSecrets(ctx context.Context, secrets []AppSecret) error {
	if err := validateRequiredAppSecrets(secrets); err != nil {
		return fmt.Errorf("backup application secrets are incomplete: %w", err)
	}
	return s.WriteServer(ctx, func(tx *sql.Tx) error {
		if s.driver != "sqlite" {
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets`).Scan(&count); err != nil {
				return err
			}
			if count != 0 {
				return nil
			}
		} else if _, err := tx.ExecContext(ctx, `DELETE FROM app_secrets`); err != nil {
			return err
		}
		for _, secret := range secrets {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES(?,?,?,?)`, secret.Name, secret.Value, secret.Version, secret.UpdatedAt); err != nil {
				return fmt.Errorf("restore application secret row: %w", err)
			}
		}
		return nil
	})
}

// EnsureInstallationSecret returns the cluster-wide 32-byte installation secret,
// creating it once in server.db when the database has no value.
func (s *Store) EnsureInstallationSecret() ([]byte, error) {
	if err := s.EnsureGeneratedAppSecrets(context.Background()); err != nil {
		return nil, err
	}
	lookupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	var encoded string
	err := s.ServerDB.QueryRowContext(lookupCtx, `SELECT value FROM app_secrets WHERE name = ?`, "installation_secret").Scan(&encoded)
	cancel()
	if err == nil {
		return base64.StdEncoding.DecodeString(encoded)
	}
	if err != sql.ErrNoRows {
		return nil, err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	encoded = base64.StdEncoding.EncodeToString(secret)
	updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
	writeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	_, err = s.ServerDB.ExecContext(writeCtx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON CONFLICT(name) DO NOTHING`, "installation_secret", encoded, updatedAt)
	cancel()
	if err != nil {
		return nil, err
	}
	verifyCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	err = s.ServerDB.QueryRowContext(verifyCtx, `SELECT value FROM app_secrets WHERE name = ?`, "installation_secret").Scan(&encoded)
	cancel()
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(encoded)
}

// InstallationSecretGrace returns the previous cluster installation secret
// only while its recorded validation window remains active.
func (s *Store) InstallationSecretGrace(ctx context.Context, now time.Time) ([]byte, time.Time, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	defer cancelQuery()
	var encoded, until string
	err := s.ServerDB.QueryRowContext(queryCtx, `SELECT p.value,u.value FROM app_secrets p JOIN app_secrets u ON u.name='installation_secret_previous_until' WHERE p.name='installation_secret_previous'`).Scan(&encoded, &until)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	expiresAt, err := time.Parse(time.RFC3339, until)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("parse previous installation secret expiry: %w", err)
	}
	if !now.Before(expiresAt) {
		return nil, expiresAt, nil
	}
	secret, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(secret) != 32 {
		return nil, time.Time{}, errors.New("previous installation secret is invalid")
	}
	return secret, expiresAt, nil
}

// EnsureGeneratedAppSecrets creates missing cluster-shared generated secrets
// without replacing values that another process already initialized.
func (s *Store) EnsureGeneratedAppSecrets(ctx context.Context) error {
	return s.WriteServer(ctx, func(tx *sql.Tx) error {
		for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name=?`, name).Scan(&count); err != nil {
				return err
			}
			if count != 0 {
				continue
			}
			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				return err
			}
			encoded := base64.StdEncoding.EncodeToString(secret)
			updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,updated_at) VALUES(?,?,?) ON CONFLICT(name) DO NOTHING`, name, encoded, updatedAt); err != nil {
				return err
			}
		}
		return nil
	})
}

// CSRFTokenSecrets returns the current HMAC key and a previous key while its
// configured grace period remains active.
func (s *Store) CSRFTokenSecrets(ctx context.Context) ([]byte, []byte, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	var currentEncoded string
	if err := s.ServerDB.QueryRowContext(queryCtx, `SELECT value FROM app_secrets WHERE name='csrf_token_secret'`).Scan(&currentEncoded); err != nil {
		return nil, nil, err
	}
	cancelQuery()
	current, err := base64.StdEncoding.DecodeString(currentEncoded)
	if err != nil || len(current) != 32 {
		return nil, nil, fmt.Errorf("invalid stored CSRF token secret")
	}
	var previousEncoded, previousUntil string
	queryCtx, cancelQuery = context.WithTimeout(ctx, 15*time.Second)
	err = s.ServerDB.QueryRowContext(queryCtx, `SELECT value,(SELECT value FROM app_secrets WHERE name='csrf_token_secret_previous_until') FROM app_secrets WHERE name='csrf_token_secret_previous'`).Scan(&previousEncoded, &previousUntil)
	cancelQuery()
	if err == sql.ErrNoRows {
		return current, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	until, err := time.Parse(time.RFC3339, previousUntil)
	if err != nil || !time.Now().Before(until) {
		return current, nil, nil
	}
	previous, err := base64.StdEncoding.DecodeString(previousEncoded)
	if err != nil || len(previous) != 32 {
		return nil, nil, fmt.Errorf("invalid stored previous CSRF token secret")
	}
	return current, previous, nil
}

// CookieSigningSecrets returns the active session-cookie key and its previous
// value while the configured rotation grace period remains in effect.
func (s *Store) CookieSigningSecrets(ctx context.Context) ([]byte, []byte, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	var currentEncoded string
	if err := s.ServerDB.QueryRowContext(queryCtx, `SELECT value FROM app_secrets WHERE name='cookie_signing_key'`).Scan(&currentEncoded); err != nil {
		return nil, nil, err
	}
	cancelQuery()
	current, err := base64.StdEncoding.DecodeString(currentEncoded)
	if err != nil || len(current) != 32 {
		return nil, nil, fmt.Errorf("invalid stored cookie signing key")
	}
	var previousEncoded, previousUntil string
	queryCtx, cancelQuery = context.WithTimeout(ctx, 15*time.Second)
	err = s.ServerDB.QueryRowContext(queryCtx, `SELECT value,(SELECT value FROM app_secrets WHERE name='cookie_signing_key_previous_until') FROM app_secrets WHERE name='cookie_signing_key_previous'`).Scan(&previousEncoded, &previousUntil)
	cancelQuery()
	if err == sql.ErrNoRows {
		return current, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	until, err := time.Parse(time.RFC3339, previousUntil)
	if err != nil || !time.Now().UTC().Before(until) {
		return current, nil, nil
	}
	previous, err := base64.StdEncoding.DecodeString(previousEncoded)
	if err != nil || len(previous) != 32 {
		return nil, nil, fmt.Errorf("invalid stored previous cookie signing key")
	}
	return current, previous, nil
}

// CleanupExpiredPreviousAppSecrets retires previous secret values only after
// their recorded grace period has ended.
func (s *Store) CleanupExpiredPreviousAppSecrets(ctx context.Context, now time.Time) (int64, error) {
	var removed int64
	err := s.WriteServer(ctx, func(tx *sql.Tx) error {
		for _, name := range []string{"installation_secret", "encryption_key", "cookie_signing_key", "csrf_token_secret"} {
			var previous, until sql.NullString
			err := tx.QueryRowContext(ctx, `SELECT p.value,u.value FROM app_secrets p LEFT JOIN app_secrets u ON u.name=? WHERE p.name=?`, name+"_previous_until", name+"_previous").Scan(&previous, &until)
			if err == sql.ErrNoRows {
				continue
			}
			if err != nil {
				return fmt.Errorf("read previous %s expiration: %w", name, err)
			}
			if !previous.Valid || !until.Valid {
				return fmt.Errorf("previous %s secret has incomplete rotation metadata", name)
			}
			expiresAt, err := time.Parse(time.RFC3339, until.String)
			if err != nil {
				return fmt.Errorf("parse previous %s expiration: %w", name, err)
			}
			if now.UTC().Before(expiresAt) {
				continue
			}
			result, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name IN (?,?)`, name+"_previous", name+"_previous_until")
			if err != nil {
				return fmt.Errorf("delete expired previous %s secret: %w", name, err)
			}
			count, err := result.RowsAffected()
			if err != nil {
				return err
			}
			removed += count
			if name == "encryption_key" && s.ClusterEnabled() {
				result, err := tx.ExecContext(ctx, `DELETE FROM srv_secrets WHERE key='security.encryption_key_rotation'`)
				if err != nil {
					return fmt.Errorf("retire expired cluster encryption key rotation: %w", err)
				}
				count, err := result.RowsAffected()
				if err != nil {
					return err
				}
				removed += count
				if count > 0 {
					if _, err := tx.ExecContext(ctx, `UPDATE srv_config_meta SET version=version+1,updated_at=? WHERE id=1`, now.UTC().Unix()); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
	return removed, err
}

// RotateCookieSigningKeyIfDue rotates the key after maxAge while preserving
// the old key during the supplied grace period.
func (s *Store) RotateCookieSigningKeyIfDue(ctx context.Context, now time.Time, maxAge, grace time.Duration) (bool, error) {
	var rotated bool
	err := s.WithSecretRotationLock(ctx, "cookie_signing_key", func(lockCtx context.Context) error {
		var err error
		rotated, err = s.rotateCookieSigningKeyIfDueLocked(lockCtx, now, maxAge, grace)
		return err
	})
	return rotated, err
}

func (s *Store) rotateCookieSigningKeyIfDueLocked(ctx context.Context, now time.Time, maxAge, grace time.Duration) (bool, error) {
	if maxAge <= 0 || grace <= 0 {
		return false, fmt.Errorf("cookie signing key rotation intervals must be positive")
	}
	if err := s.EnsureGeneratedAppSecrets(ctx); err != nil {
		return false, err
	}
	rotated := false
	err := s.WriteServer(ctx, func(tx *sql.Tx) error {
		var updated string
		if err := tx.QueryRowContext(ctx, `SELECT updated_at FROM app_secrets WHERE name='cookie_signing_key'`).Scan(&updated); err != nil {
			return err
		}
		updatedAt, err := ParseAppSecretTimestamp(updated)
		if err != nil {
			return err
		}
		if now.Sub(updatedAt) < maxAge {
			return nil
		}
		var current string
		if err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='cookie_signing_key'`).Scan(&current); err != nil {
			return err
		}
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return err
		}
		updatedAtText := now.UTC().Format(time.RFC3339Nano)
		until := now.UTC().Add(grace).Format(time.RFC3339Nano)
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('cookie_signing_key_previous',?,1,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,version=app_secrets.version+1,updated_at=excluded.updated_at`, current, updatedAtText); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('cookie_signing_key_previous_until',?,1,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,version=app_secrets.version+1,updated_at=excluded.updated_at`, until, updatedAtText); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value=?,version=version+1,updated_at=? WHERE name='cookie_signing_key'`, base64.StdEncoding.EncodeToString(secret), updatedAtText); err != nil {
			return err
		}
		rotated = true
		return nil
	})
	return rotated, err
}

// RotateCSRFTokenSecret preserves the previous key for the specified grace
// period and installs a new random key in one server database transaction.
func (s *Store) RotateCSRFTokenSecret(ctx context.Context, grace time.Duration) error {
	return s.WithSecretRotationLock(ctx, "csrf_token_secret", func(lockCtx context.Context) error {
		return s.rotateCSRFTokenSecretLocked(lockCtx, grace)
	})
}

func (s *Store) rotateCSRFTokenSecretLocked(ctx context.Context, grace time.Duration) error {
	if grace <= 0 {
		return fmt.Errorf("CSRF token secret grace period must be positive")
	}
	if err := s.EnsureGeneratedAppSecrets(ctx); err != nil {
		return err
	}
	return s.WriteServer(ctx, func(tx *sql.Tx) error {
		return rotateCSRFTokenSecretTx(ctx, tx, time.Now().UTC(), grace)
	})
}

// RotateCSRFTokenSecretIfDue rotates the key after maxAge has elapsed.
func (s *Store) RotateCSRFTokenSecretIfDue(ctx context.Context, now time.Time, maxAge, grace time.Duration) (bool, error) {
	var rotated bool
	err := s.WithSecretRotationLock(ctx, "csrf_token_secret", func(lockCtx context.Context) error {
		var err error
		rotated, err = s.rotateCSRFTokenSecretIfDueLocked(lockCtx, now, maxAge, grace)
		return err
	})
	return rotated, err
}

func (s *Store) rotateCSRFTokenSecretIfDueLocked(ctx context.Context, now time.Time, maxAge, grace time.Duration) (bool, error) {
	if maxAge <= 0 || grace <= 0 {
		return false, fmt.Errorf("CSRF token secret rotation intervals must be positive")
	}
	if err := s.EnsureGeneratedAppSecrets(ctx); err != nil {
		return false, err
	}
	rotated := false
	err := s.WriteServer(ctx, func(tx *sql.Tx) error {
		var updated string
		if err := tx.QueryRowContext(ctx, `SELECT updated_at FROM app_secrets WHERE name='csrf_token_secret'`).Scan(&updated); err != nil {
			return err
		}
		updatedAt, err := ParseAppSecretTimestamp(updated)
		if err != nil {
			return err
		}
		if now.Sub(updatedAt) < maxAge {
			return nil
		}
		if err := rotateCSRFTokenSecretTx(ctx, tx, now.UTC(), grace); err != nil {
			return err
		}
		rotated = true
		return nil
	})
	return rotated, err
}

func rotateCSRFTokenSecretTx(ctx context.Context, tx *sql.Tx, now time.Time, grace time.Duration) error {
	var current string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name='csrf_token_secret'`).Scan(&current); err != nil {
		return err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	updatedAt := now.UTC().Format(time.RFC3339Nano)
	until := now.UTC().Add(grace).Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('csrf_token_secret_previous',?,1,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,version=app_secrets.version+1,updated_at=excluded.updated_at`, current, updatedAt); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('csrf_token_secret_previous_until',?,1,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,version=app_secrets.version+1,updated_at=excluded.updated_at`, until, updatedAt); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value=?,version=version+1,updated_at=? WHERE name='csrf_token_secret'`, base64.StdEncoding.EncodeToString(secret), updatedAt)
	return err
}

func ParseAppSecretTimestamp(value string) (time.Time, error) {
	for _, layout := range []string{
		time.RFC3339Nano,
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999-07",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05-07:00",
		"2006-01-02 15:04:05-07",
		"2006-01-02 15:04:05",
	} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid application secret timestamp")
}

// SecurityReport is the encrypted report record stored in server.db.
type SecurityReport struct {
	TrackingID, Severity, Component, Status        string
	IDWindow                                       int64
	BodyEncrypted, BodyAlgorithm, ContactEncrypted string
	CreditPreference, CreditName, TokenHash        string
}

type SecurityReportDetail struct {
	TrackingID, Severity, Component, Status, BodyEncrypted, BodyAlgorithm, ContactEncrypted, CreditPreference, CreditName, Comment string
	DisclosureDate, ClosedAt, CVEID                                                                                                string
}

func (s *Store) ListSecurityReports(status string) ([]SecurityReportDetail, error) {
	query := `SELECT tracking_id,severity,component,status,body_enc,body_alg,COALESCE(contact_enc,''),credit_pref,COALESCE(credit_name,''),researcher_comment,COALESCE(disclosure_date,''),COALESCE(closed_at,''),COALESCE(cve_id,'') FROM security_reports`
	args := []any{}
	if status != "" {
		query += ` WHERE status = ?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC`
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rows, err := s.ServerDB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []SecurityReportDetail
	for rows.Next() {
		var v SecurityReportDetail
		if err := rows.Scan(&v.TrackingID, &v.Severity, &v.Component, &v.Status, &v.BodyEncrypted, &v.BodyAlgorithm, &v.ContactEncrypted, &v.CreditPreference, &v.CreditName, &v.Comment, &v.DisclosureDate, &v.ClosedAt, &v.CVEID); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) GetSecurityReport(trackingID string) (SecurityReportDetail, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var v SecurityReportDetail
	err := s.ServerDB.QueryRowContext(ctx, `SELECT tracking_id,severity,component,status,body_enc,body_alg,COALESCE(contact_enc,''),credit_pref,COALESCE(credit_name,''),researcher_comment,COALESCE(disclosure_date,''),COALESCE(closed_at,''),COALESCE(cve_id,'') FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&v.TrackingID, &v.Severity, &v.Component, &v.Status, &v.BodyEncrypted, &v.BodyAlgorithm, &v.ContactEncrypted, &v.CreditPreference, &v.CreditName, &v.Comment, &v.DisclosureDate, &v.ClosedAt, &v.CVEID)
	return v, err
}

func (s *Store) UpdateSecurityReport(trackingID, oldStatus, newStatus, severity, comment, disclosureDate, cveID, creditPref, creditName, utcDate string) error {
	return s.WriteServer(context.Background(), func(tx *sql.Tx) error {
		setClosedAt := oldStatus != newStatus && (newStatus == "disclosed" || newStatus == "wont_fix")
		if _, err := tx.Exec(`UPDATE security_reports SET status=?,severity=?,researcher_comment=?,disclosure_date=?,cve_id=?,updated_at=?,closed_at=CASE WHEN ? THEN ? ELSE closed_at END WHERE tracking_id=? AND status=?`, newStatus, severity, comment, disclosureDate, nullableString(cveID), utcDate, setClosedAt, nullableString(utcDate), trackingID, oldStatus); err != nil {
			return err
		}
		if newStatus == "disclosed" && creditPref != "no" {
			credit := creditName
			handle := ""
			if creditPref == "handle" {
				handle = creditName
			}
			if creditPref == "anon" {
				var n int
				if err := tx.QueryRow(`SELECT COUNT(*) FROM security_thanks WHERE credit LIKE 'Anonymous Researcher #%'`).Scan(&n); err != nil {
					return err
				}
				credit = fmt.Sprintf("Anonymous Researcher #%d", n+1)
			}
			if _, err := tx.Exec(`INSERT INTO security_thanks(tracking_id,credit,severity,disclosed_on,visible,handle,credit_pref) VALUES(?,?,?,?,1,?,?) ON CONFLICT(tracking_id) DO NOTHING`, trackingID, credit, severity, utcDate, handle, creditPref); err != nil {
				return err
			}
		}
		return nil
	})
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// InsertCaptchaChallenge stores only the challenge answer hash and expiry.
func (s *Store) InsertCaptchaChallenge(id, answerHash string, expiresAt time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := s.ServerDB.ExecContext(ctx, `INSERT INTO captcha_challenges (id, answer_hash, expires_at) VALUES (?, ?, ?)`, id, answerHash, expiresAt.UTC())
	return err
}

// ConsumeCaptchaChallenge atomically validates and removes a single-use challenge.
func (s *Store) ConsumeCaptchaChallenge(id, answerHash string, now time.Time) (bool, error) {
	valid := false
	err := s.WriteServer(context.Background(), func(tx *sql.Tx) error {
		var stored string
		var expires time.Time
		err := tx.QueryRow(`SELECT answer_hash, expires_at FROM captcha_challenges WHERE id = ?`, id).Scan(&stored, &expires)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		valid = subtle.ConstantTimeCompare([]byte(stored), []byte(answerHash)) == 1 && now.Before(expires)
		_, err = tx.Exec(`DELETE FROM captcha_challenges WHERE id = ?`, id)
		return err
	})
	return valid, err
}

// CleanupCaptchaChallenges deletes expired one-time challenges.
func (s *Store) CleanupCaptchaChallenges(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.ServerDB.ExecContext(ctx, `DELETE FROM captcha_challenges WHERE expires_at <= ?`, now.UTC())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// InsertSecurityReport persists only encrypted report and contact payloads.
func (s *Store) InsertSecurityReport(report SecurityReport) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := s.ServerDB.ExecContext(ctx, `INSERT INTO security_reports (tracking_id,id_window,severity,component,status,body_enc,body_alg,contact_enc,credit_pref,credit_name,token_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)`, report.TrackingID, report.IDWindow, report.Severity, report.Component, report.Status, report.BodyEncrypted, report.BodyAlgorithm, report.ContactEncrypted, report.CreditPreference, report.CreditName, report.TokenHash)
	return err
}

// CleanupSecurityReports removes closed reports after the configured retention period.
func (s *Store) CleanupSecurityReports(ctx context.Context, retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		retentionDays = 365
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays).Format(time.RFC3339)
	result, err := s.ServerDB.ExecContext(ctx, `DELETE FROM security_reports WHERE closed_at IS NOT NULL AND closed_at <= ?`, cutoff)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// ListSecurityThanks returns published researcher credits, newest first.
func (s *Store) ListSecurityThanks() ([]map[string]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := s.ServerDB.QueryContext(ctx, `SELECT credit,severity,disclosed_on FROM security_thanks WHERE visible=1 ORDER BY disclosed_on DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	entries := make([]map[string]string, 0)
	for rows.Next() {
		var credit, severity, date string
		if err := rows.Scan(&credit, &severity, &date); err != nil {
			return nil, err
		}
		entries = append(entries, map[string]string{"credit": credit, "severity": severity, "date": date})
	}
	return entries, rows.Err()
}

type SecurityThanksEntry struct {
	TrackingID  string
	Credit      string
	Handle      string
	CreditPref  string
	Severity    string
	DisclosedOn string
	Visible     bool
}

// ListAdminSecurityThanks returns every eligible acknowledgment for operator review.
func (s *Store) ListAdminSecurityThanks(sortBy string) ([]SecurityThanksEntry, error) {
	query := `SELECT tracking_id,credit,COALESCE(handle,''),credit_pref,severity,disclosed_on,visible FROM security_thanks ORDER BY disclosed_on DESC, tracking_id`
	if sortBy == "severity" {
		query = `SELECT tracking_id,credit,COALESCE(handle,''),credit_pref,severity,disclosed_on,visible FROM security_thanks ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, disclosed_on DESC, tracking_id`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := s.ServerDB.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	entries := make([]SecurityThanksEntry, 0)
	for rows.Next() {
		var entry SecurityThanksEntry
		if err := rows.Scan(&entry.TrackingID, &entry.Credit, &entry.Handle, &entry.CreditPref, &entry.Severity, &entry.DisclosedOn, &entry.Visible); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

// UpdateSecurityThanks changes only operator-editable public acknowledgment fields.
func (s *Store) UpdateSecurityThanks(ctx context.Context, trackingID, credit, handle string, visible bool) error {
	return s.WriteServer(ctx, func(tx *sql.Tx) error {
		var creditPref, existingCredit string
		if err := tx.QueryRow(`SELECT credit_pref,credit FROM security_thanks WHERE tracking_id=?`, trackingID).Scan(&creditPref, &existingCredit); err != nil {
			return err
		}
		switch creditPref {
		case "name":
			if handle != "" {
				return ErrSecurityThanksOptIn
			}
		case "handle":
			if handle == "" || credit != handle {
				return ErrSecurityThanksOptIn
			}
		case "anon":
			if handle != "" || credit != existingCredit {
				return ErrSecurityThanksOptIn
			}
		default:
			return ErrSecurityThanksOptIn
		}
		_, err := tx.Exec(`UPDATE security_thanks SET credit=?,handle=?,visible=? WHERE tracking_id=?`, credit, handle, visible, trackingID)
		return err
	})
}

// SecurityReportStatus contains only researcher-safe public status fields.
type SecurityReportStatus struct{ Status, Comment, DisclosureDate string }

// ReadSecurityReportToken validates a status token without consuming its daily use.
func (s *Store) ReadSecurityReportToken(trackingID, tokenHash, utcDate string) (SecurityReportStatus, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	var storedHash, lastUsed, status, comment string
	var disclosure sql.NullString
	var closed sql.NullString
	err := s.ServerDB.QueryRowContext(ctx, `SELECT token_hash, COALESCE(token_last_used,''), status, researcher_comment, disclosure_date, closed_at FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&storedHash, &lastUsed, &status, &comment, &disclosure, &closed)
	if err == sql.ErrNoRows {
		return SecurityReportStatus{}, false, nil
	}
	if err != nil {
		return SecurityReportStatus{}, false, err
	}
	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(tokenHash)) != 1 || lastUsed == utcDate {
		return SecurityReportStatus{}, false, nil
	}
	if closed.Valid && closed.String != "" {
		closedAt, parseErr := time.Parse(time.RFC3339, closed.String)
		if parseErr != nil {
			closedAt, parseErr = time.Parse("2006-01-02", closed.String)
		}
		if parseErr == nil && time.Now().UTC().After(closedAt.Add(30*24*time.Hour)) {
			return SecurityReportStatus{}, false, nil
		}
	}
	date := ""
	if disclosure.Valid {
		date = disclosure.String
	}
	return SecurityReportStatus{Status: status, Comment: comment, DisclosureDate: date}, true, nil
}

// ConsumeSecurityReportToken validates and consumes a status token at most once per UTC day.
func (s *Store) ConsumeSecurityReportToken(trackingID, tokenHash, utcDate string) (SecurityReportStatus, bool, error) {
	var output SecurityReportStatus
	consumed := false
	err := s.WriteServer(context.Background(), func(tx *sql.Tx) error {
		var storedHash, lastUsed, status, comment string
		var disclosure sql.NullString
		var closed sql.NullString
		queryErr := tx.QueryRow(`SELECT token_hash, COALESCE(token_last_used,''), status, researcher_comment, disclosure_date, closed_at FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&storedHash, &lastUsed, &status, &comment, &disclosure, &closed)
		if queryErr == sql.ErrNoRows {
			return nil
		}
		if queryErr != nil {
			return queryErr
		}
		if subtle.ConstantTimeCompare([]byte(storedHash), []byte(tokenHash)) != 1 || lastUsed == utcDate {
			return nil
		}
		if closed.Valid && closed.String != "" {
			closedAt, parseErr := time.Parse(time.RFC3339, closed.String)
			if parseErr != nil {
				closedAt, parseErr = time.Parse("2006-01-02", closed.String)
			}
			if parseErr == nil && time.Now().UTC().After(closedAt.Add(30*24*time.Hour)) {
				return nil
			}
		}
		result, updateErr := tx.Exec(`UPDATE security_reports SET token_last_used = ? WHERE tracking_id = ? AND (token_last_used IS NULL OR token_last_used <> ?)`, utcDate, trackingID, utcDate)
		if updateErr != nil {
			return updateErr
		}
		changed, updateErr := result.RowsAffected()
		if updateErr != nil {
			return updateErr
		}
		if changed != 1 {
			return nil
		}
		date := ""
		if disclosure.Valid {
			date = disclosure.String
		}
		output = SecurityReportStatus{Status: status, Comment: comment, DisclosureDate: date}
		consumed = true
		return nil
	})
	return output, consumed, err
}

// GetConfigValue retrieves a value from the config key-value store in server.db.
// Returns ("", false, nil) when the key does not exist.
func (s *Store) GetConfigValue(key string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()

	var value string
	err := s.ServerDB.QueryRowContext(ctx,
		`SELECT value FROM config WHERE key = ?`, key,
	).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

// SetConfigValue inserts or updates a key in the config table in server.db.
// updatedBy is the admin username performing the change (used for auditing).
func (s *Store) SetConfigValue(key, value, updatedBy string) error {
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	return s.writeConfigValue(ctx, key, value, updatedBy, nil, false)
}

// SetConfigValues inserts or updates several configuration keys atomically.
// Each row keeps the same revision semantics as SetConfigValue, while the
// shared configuration version advances once for the complete write.
func (s *Store) SetConfigValues(values map[string]string, updatedBy string) error {
	if len(values) == 0 || updatedBy == "" {
		return errors.New("configuration values and writer are required")
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		if key == "" {
			return errors.New("configuration key is required")
		}
		if len(key) > 255 {
			return fmt.Errorf("configuration key exceeds 255 characters")
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	now := time.Now().UTC().Unix()
	return s.WriteServer(ctx, func(tx *sql.Tx) error {
		for _, key := range keys {
			var revision int64
			err := tx.QueryRowContext(ctx, `SELECT revision FROM config WHERE key=?`, key).Scan(&revision)
			if errors.Is(err, sql.ErrNoRows) {
				if _, err := tx.ExecContext(ctx, `INSERT INTO config(key,value,revision,updated_at,updated_by) VALUES(?,?,1,?,?)`, key, values[key], now, updatedBy); err != nil {
					if isDuplicateKeyError(err) {
						return ErrConfigRevisionConflict
					}
					return fmt.Errorf("insert configuration value %q: %w", key, err)
				}
				continue
			}
			if err != nil {
				return fmt.Errorf("read configuration revision for %q: %w", key, err)
			}
			result, err := tx.ExecContext(ctx, `UPDATE config SET value=?,revision=revision+1,updated_at=?,updated_by=? WHERE key=? AND revision=?`, values[key], now, updatedBy, key, revision)
			if err != nil {
				return fmt.Errorf("update configuration value %q: %w", key, err)
			}
			rows, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("read configuration update result for %q: %w", key, err)
			}
			if rows != 1 {
				return ErrConfigRevisionConflict
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE config_meta SET version=version+1,updated_at=? WHERE id=1`, now); err != nil {
			return fmt.Errorf("advance configuration version: %w", err)
		}
		return nil
	})
}

// CompareAndSwapConfigValue updates an observed config row only when its
// revision is unchanged. A nil revision means the key must not already exist.
func (s *Store) CompareAndSwapConfigValue(ctx context.Context, key, value, updatedBy string, revision *int64) error {
	return s.writeConfigValue(ctx, key, value, updatedBy, revision, true)
}

// ErrConfigRevisionConflict reports a concurrent write to the same config key.
var ErrConfigRevisionConflict = errors.New("configuration revision conflict")

func (s *Store) writeConfigValue(ctx context.Context, key, value, updatedBy string, expectedRevision *int64, compareAndSwap bool) error {
	if key == "" || updatedBy == "" {
		return fmt.Errorf("configuration key and writer are required")
	}
	if len(key) > 255 {
		return fmt.Errorf("configuration key exceeds 255 characters")
	}
	now := time.Now().UTC().Unix()
	return s.WriteServer(ctx, func(tx *sql.Tx) error {
		var revision int64
		err := tx.QueryRowContext(ctx, `SELECT revision FROM config WHERE key=?`, key).Scan(&revision)
		if err == sql.ErrNoRows {
			if compareAndSwap && expectedRevision != nil {
				return ErrConfigRevisionConflict
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO config(key,value,revision,updated_at,updated_by) VALUES(?,?,1,?,?)`, key, value, now, updatedBy); err != nil {
				if isDuplicateKeyError(err) {
					return ErrConfigRevisionConflict
				}
				return fmt.Errorf("insert configuration value: %w", err)
			}
		} else if err != nil {
			return fmt.Errorf("read configuration revision: %w", err)
		} else {
			if compareAndSwap && expectedRevision == nil {
				return ErrConfigRevisionConflict
			}
			if expectedRevision != nil && revision != *expectedRevision {
				return ErrConfigRevisionConflict
			}
			result, err := tx.ExecContext(ctx, `UPDATE config SET value=?,revision=revision+1,updated_at=?,updated_by=? WHERE key=? AND revision=?`, value, now, updatedBy, key, revision)
			if err != nil {
				return fmt.Errorf("update configuration value: %w", err)
			}
			rows, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("read configuration update result: %w", err)
			}
			if rows != 1 {
				return ErrConfigRevisionConflict
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE config_meta SET version=version+1,updated_at=? WHERE id=1`, now); err != nil {
			return fmt.Errorf("advance configuration version: %w", err)
		}
		return nil
	})
}

// GetConfigValues retrieves multiple keys in one query from server.db.
// Returns a map of key → value for keys that exist.
func (s *Store) GetConfigValues(keys ...string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()

	result := make(map[string]string, len(keys))
	if len(keys) == 0 {
		return result, nil
	}

	args := make([]any, len(keys))
	for i, k := range keys {
		args[i] = k
	}

	placeholders := "?"
	for i := 1; i < len(keys); i++ {
		placeholders += ",?"
	}

	rows, err := s.ServerDB.QueryContext(ctx,
		`SELECT key, value FROM config WHERE key IN (`+placeholders+`)`,
		args...,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		result[k] = v
	}
	return result, rows.Err()
}

// ConfigRecord contains one shared configuration value and its observed row
// revision for cluster synchronization.
type ConfigRecord struct {
	Key      string
	Value    string
	Revision int64
}

// GetConfigRecord returns one shared configuration row and whether it exists.
func (s *Store) GetConfigRecord(ctx context.Context, key string) (ConfigRecord, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var record ConfigRecord
	err := s.ServerDB.QueryRowContext(ctx, `SELECT key,value,revision FROM config WHERE key=?`, key).Scan(&record.Key, &record.Value, &record.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return ConfigRecord{}, false, nil
	}
	if err != nil {
		return ConfigRecord{}, false, err
	}
	return record, true, nil
}

// ListConfigRecords reads the current configuration snapshot in stable key
// order so a joining node can create deterministic area files.
func (s *Store) ListConfigRecords(ctx context.Context) ([]ConfigRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.ServerDB.QueryContext(ctx, `SELECT key,value,revision FROM config ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	records := make([]ConfigRecord, 0)
	for rows.Next() {
		var record ConfigRecord
		if err := rows.Scan(&record.Key, &record.Value, &record.Revision); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

// SeedClusterConfigIfEmpty writes the first node's shared settings only while
// the shared table is empty. The driver-scoped initialization lock keeps two
// first nodes from both seeding their local configuration.
func (s *Store) SeedClusterConfigIfEmpty(ctx context.Context, values map[string]string, updatedBy string) (bool, error) {
	if !s.ClusterEnabled() {
		return false, errors.New("cluster configuration initialization requires a cluster database")
	}
	if len(values) == 0 || updatedBy == "" {
		return false, errors.New("cluster configuration values and writer are required")
	}
	if _, err := config.BuildClusterSharedFiles(values); err != nil {
		return false, fmt.Errorf("validate first-node shared configuration: %w", err)
	}
	seeded := false
	err := s.WithClusterInitializationLock(ctx, func(lockCtx context.Context) error {
		return s.WriteServer(lockCtx, func(tx *sql.Tx) error {
			var count int64
			if err := tx.QueryRowContext(lockCtx, `SELECT COUNT(*) FROM config`).Scan(&count); err != nil {
				return fmt.Errorf("check shared configuration table: %w", err)
			}
			if count != 0 {
				return nil
			}
			now := time.Now().UTC().Unix()
			for key, value := range values {
				if _, err := tx.ExecContext(lockCtx, `INSERT INTO config(key,value,revision,updated_at,updated_by) VALUES(?,?,1,?,?)`, key, value, now, updatedBy); err != nil {
					return fmt.Errorf("seed shared configuration key %q: %w", key, err)
				}
			}
			if err := s.advanceClusterConfigVersion(lockCtx, tx); err != nil {
				return fmt.Errorf("advance shared configuration version: %w", err)
			}
			seeded = true
			return nil
		})
	})
	return seeded, err
}
