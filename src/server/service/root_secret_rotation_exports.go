package service

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	"github.com/webappsgo/caslink/src/common/crypto"
)

// ReencryptExports rotates each ready privacy export in place. The request
// database keeps the opaque ID and configured path; payload bytes stay encrypted.
func (s *UserDataService) ReencryptExports(ctx context.Context, previous, next []byte) error {
	if s == nil || s.store == nil {
		return fmt.Errorf("privacy export storage is unavailable")
	}
	exportDir, _ := s.exportStorageSnapshot()
	type export struct{ id, path string }
	return rotateRowsInBatches(ctx, func(ctx context.Context, cursor any) (*sql.Rows, error) {
		if cursor == nil {
			return s.store.UsersDB.QueryContext(ctx, `SELECT id,file_path FROM privacy_requests WHERE kind='export' AND status='ready' AND file_path IS NOT NULL AND file_path<>'' ORDER BY id`)
		}
		return s.store.UsersDB.QueryContext(ctx, `SELECT id,file_path FROM privacy_requests WHERE id>? AND kind='export' AND status='ready' AND file_path IS NOT NULL AND file_path<>'' ORDER BY id`, cursor)
	}, func(item export) any { return item.id }, func(rows *sql.Rows) (export, error) {
		var item export
		err := rows.Scan(&item.id, &item.path)
		return item, err
	}, func(files []export) error {
		for _, item := range files {
			if exportDir == "" {
				return fmt.Errorf("privacy export storage is unavailable")
			}
			expected := filepath.Join(exportDir, item.id+".json.gcm")
			if item.path != expected {
				return fmt.Errorf("privacy export %s path does not match its request ID", item.id)
			}
			info, err := os.Lstat(item.path)
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0600 {
				return fmt.Errorf("privacy export %s is not a private regular file", item.id)
			}
			sealed, err := os.ReadFile(item.path)
			if err != nil {
				return err
			}
			if _, err := crypto.DecryptGCM(next, string(sealed)); err == nil {
				continue
			}
			plain, err := crypto.DecryptGCM(previous, string(sealed))
			if err != nil {
				return fmt.Errorf("decrypt privacy export %s during key rotation", item.id)
			}
			resealed, err := crypto.EncryptGCM(next, plain)
			if err != nil {
				return err
			}
			temp, err := os.CreateTemp(exportDir, ".rotation-*.tmp")
			if err != nil {
				return err
			}
			tempPath := temp.Name()
			if err = temp.Chmod(0600); err == nil {
				_, err = temp.Write([]byte(resealed))
			}
			if err == nil {
				err = temp.Sync()
			}
			closeErr := temp.Close()
			if err == nil {
				err = closeErr
			}
			if err != nil {
				_ = os.Remove(tempPath)
				return err
			}
			if err := os.Rename(tempPath, item.path); err != nil {
				_ = os.Remove(tempPath)
				return err
			}
			dir, err := os.Open(exportDir)
			if err != nil {
				return err
			}
			err = dir.Sync()
			closeErr = dir.Close()
			if err == nil {
				err = closeErr
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}
