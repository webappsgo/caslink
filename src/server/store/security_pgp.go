package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var ErrSecurityPGPExportRateLimited = errors.New("security private-key export is limited to once per hour")

// SecurityPGPMetadata is the non-secret keypair state persisted in server.db.
type SecurityPGPMetadata struct {
	Fingerprint         string
	CreatedAt           time.Time
	ExpiresAt           time.Time
	LastRotatedAt       *time.Time
	KeyserversPublished string
	Revoked             bool
}

// AdminSecurityRecipient contains one admin's notification destination and
// optional personal OpenPGP key. Public keys are not secret, but remain
// account-scoped so only the self-service profile can change them.
type AdminSecurityRecipient struct {
	AdminID   int64
	Username  string
	Email     string
	PublicKey string
}

// GetAdminSecurityPublicKey returns the authenticated admin's registered key.
func (s *Store) GetAdminSecurityPublicKey(ctx context.Context, adminID int64) (string, error) {
	var publicKey string
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := s.UsersDB.QueryRowContext(queryCtx, `SELECT public_key FROM admin_security_pubkeys WHERE admin_id=?`, adminID).Scan(&publicKey)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return publicKey, err
}

// SetAdminSecurityPublicKey saves or clears a registered admin public key.
func (s *Store) SetAdminSecurityPublicKey(ctx context.Context, adminID int64, publicKey string) error {
	if publicKey == "" {
		_, err := s.UsersDB.ExecContext(ctx, `DELETE FROM admin_security_pubkeys WHERE admin_id=?`, adminID)
		return err
	}
	_, err := s.UsersDB.ExecContext(ctx, `INSERT INTO admin_security_pubkeys (admin_id,public_key,updated_at) VALUES (?,?,?) ON CONFLICT(admin_id) DO UPDATE SET public_key=excluded.public_key,updated_at=excluded.updated_at`, adminID, publicKey, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

// ListAdminSecurityRecipients returns every administrator and registered key.
func (s *Store) ListAdminSecurityRecipients(ctx context.Context) ([]AdminSecurityRecipient, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	rows, err := s.UsersDB.QueryContext(queryCtx, `SELECT a.id,a.username,a.email,COALESCE(k.public_key,'') FROM admins a LEFT JOIN admin_security_pubkeys k ON k.admin_id=a.id ORDER BY a.id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var recipients []AdminSecurityRecipient
	for rows.Next() {
		var recipient AdminSecurityRecipient
		if err := rows.Scan(&recipient.AdminID, &recipient.Username, &recipient.Email, &recipient.PublicKey); err != nil {
			return nil, err
		}
		recipients = append(recipients, recipient)
	}
	return recipients, rows.Err()
}

// GetSecurityPGPMetadata returns the current public-key metadata, if present.
func (s *Store) GetSecurityPGPMetadata(ctx context.Context) (SecurityPGPMetadata, bool, error) {
	var meta SecurityPGPMetadata
	var created, expires string
	var rotated sql.NullString
	var revoked bool
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := s.ServerDB.QueryRowContext(queryCtx, `SELECT fingerprint,created_at,expires_at,last_rotated_at,keyservers_published,revoked FROM security_pgp_key WHERE id=1`).Scan(&meta.Fingerprint, &created, &expires, &rotated, &meta.KeyserversPublished, &revoked)
	if err == sql.ErrNoRows {
		return SecurityPGPMetadata{}, false, nil
	}
	if err != nil {
		return SecurityPGPMetadata{}, false, err
	}
	meta.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return SecurityPGPMetadata{}, false, fmt.Errorf("parse PGP key creation time: %w", err)
	}
	meta.ExpiresAt, err = time.Parse(time.RFC3339Nano, expires)
	if err != nil {
		return SecurityPGPMetadata{}, false, fmt.Errorf("parse PGP key expiry time: %w", err)
	}
	if rotated.Valid {
		v, parseErr := time.Parse(time.RFC3339Nano, rotated.String)
		if parseErr != nil {
			return SecurityPGPMetadata{}, false, fmt.Errorf("parse PGP key rotation time: %w", parseErr)
		}
		meta.LastRotatedAt = &v
	}
	meta.Revoked = revoked
	return meta, true, nil
}

// SaveSecurityPGPMetadata writes key metadata transactionally without storing
// any key material in the database.
func (s *Store) SaveSecurityPGPMetadata(ctx context.Context, meta SecurityPGPMetadata) error {
	return s.WriteServer(ctx, func(tx *sql.Tx) error { return writePGPMetadata(ctx, tx, meta) })
}

// ReserveSecurityPGPExport atomically enforces one private-key download per
// admin per hour across restarts and server instances.
func (s *Store) ReserveSecurityPGPExport(ctx context.Context, adminID int64, now time.Time) error {
	return s.WriteServer(ctx, func(tx *sql.Tx) error {
		var last string
		err := tx.QueryRowContext(ctx, `SELECT last_export_at FROM security_pgp_export_limits WHERE admin_id=?`, adminID).Scan(&last)
		if err == sql.ErrNoRows {
			_, err = tx.ExecContext(ctx, `INSERT INTO security_pgp_export_limits (admin_id,last_export_at) VALUES (?,?)`, adminID, now.UTC().Format(time.RFC3339Nano))
			return err
		}
		if err != nil {
			return err
		}
		lastAt, err := time.Parse(time.RFC3339Nano, last)
		if err != nil {
			return fmt.Errorf("parse PGP export limit time: %w", err)
		}
		if now.Before(lastAt.Add(time.Hour)) {
			return ErrSecurityPGPExportRateLimited
		}
		_, err = tx.ExecContext(ctx, `UPDATE security_pgp_export_limits SET last_export_at=? WHERE admin_id=?`, now.UTC().Format(time.RFC3339Nano), adminID)
		return err
	})
}

// CommitSecurityPGPRotation atomically re-encrypts retained PGP reports and
// writes the fingerprint commit marker and metadata. File I/O belongs after
// this method returns successfully.
func (s *Store) CommitSecurityPGPRotation(ctx context.Context, meta SecurityPGPMetadata, transform func(string) (string, error)) error {
	if transform == nil {
		return fmt.Errorf("PGP report transform is required")
	}
	return s.WriteWithTimeout(ctx, ServerRole, 5*time.Minute, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT tracking_id,body_enc FROM security_reports WHERE body_alg='pgp'`)
		if err != nil {
			return err
		}
		type encryptedReport struct{ id, body string }
		var reports []encryptedReport
		for rows.Next() {
			var report encryptedReport
			if err := rows.Scan(&report.id, &report.body); err != nil {
				_ = rows.Close()
				return err
			}
			reports = append(reports, report)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, report := range reports {
			body, err := transform(report.body)
			if err != nil {
				return fmt.Errorf("re-encrypt security report %s: %w", report.id, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET body_enc=?,updated_at=? WHERE tracking_id=? AND body_alg='pgp'`, body, time.Now().UTC().Format(time.RFC3339Nano), report.id); err != nil {
				return err
			}
		}
		return writePGPMetadata(ctx, tx, meta)
	})
}

func writePGPMetadata(ctx context.Context, tx *sql.Tx, meta SecurityPGPMetadata) error {
	created := meta.CreatedAt.UTC().Format(time.RFC3339Nano)
	expires := meta.ExpiresAt.UTC().Format(time.RFC3339Nano)
	var rotated any
	if meta.LastRotatedAt != nil {
		rotated = meta.LastRotatedAt.UTC().Format(time.RFC3339Nano)
	}
	result, err := tx.ExecContext(ctx, `UPDATE security_pgp_key SET fingerprint=?,created_at=?,expires_at=?,last_rotated_at=?,keyservers_published=?,revoked=? WHERE id=1`, meta.Fingerprint, created, expires, rotated, meta.KeyserversPublished, meta.Revoked)
	if err != nil {
		return err
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if updated > 0 {
		return nil
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO security_pgp_key (id,fingerprint,created_at,expires_at,last_rotated_at,keyservers_published,revoked) VALUES (1,?,?,?,?,?,?)`, meta.Fingerprint, created, expires, rotated, meta.KeyserversPublished, meta.Revoked)
	return err
}
