package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
)

type privacyCleanupReference struct {
	OwnerColumn string `json:"owner_column,omitempty"`
	OwnerValue  string `json:"owner_value,omitempty"`
	Resource    string `json:"resource,omitempty"`
	ProviderID  string `json:"provider_id,omitempty"`
	Reference   string `json:"reference,omitempty"`
}

func encryptPrivacyCleanupReference(key []byte, reference privacyCleanupReference) (string, error) {
	plain, err := json.Marshal(reference)
	if err != nil {
		return "", fmt.Errorf("encode privacy cleanup reference: %w", err)
	}
	ciphertext, err := appcrypto.EncryptGCM(key, plain)
	if err != nil {
		return "", fmt.Errorf("encrypt privacy cleanup reference: %w", err)
	}
	return "enc:v1:" + ciphertext, nil
}

func decryptPrivacyCleanupReference(key []byte, ciphertext string) (privacyCleanupReference, error) {
	var reference privacyCleanupReference
	if !strings.HasPrefix(ciphertext, "enc:v1:") {
		return reference, errors.New("privacy cleanup reference has an unsupported envelope")
	}
	plain, err := appcrypto.DecryptGCM(key, strings.TrimPrefix(ciphertext, "enc:v1:"))
	if err != nil {
		return reference, fmt.Errorf("decrypt privacy cleanup reference: %w", err)
	}
	if err := json.Unmarshal(plain, &reference); err != nil {
		return reference, fmt.Errorf("decode privacy cleanup reference: %w", err)
	}
	return reference, nil
}

func enqueuePrivacyCleanup(ctx context.Context, tx *sql.Tx, requestID, subjectRef, targetKind, target, action string, key []byte, reference privacyCleanupReference, now int64) error {
	if tx == nil || requestID == "" || subjectRef == "" || target == "" || len(target) > 255 {
		return errors.New("invalid privacy cleanup outbox entry")
	}
	encrypted, err := encryptPrivacyCleanupReference(key, reference)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO privacy_cleanup_outbox(id,request_id,subject_ref,target_kind,target,action,reference_enc,attempts,next_attempt_at,last_error_code,created_at,updated_at) VALUES(?,?,?,?,?,?,?,0,?,NULL,?,?)`, uuid.NewString(), requestID, subjectRef, targetKind, target, action, encrypted, now, now, now)
	if err != nil {
		return fmt.Errorf("insert privacy cleanup outbox entry: %w", err)
	}
	return nil
}

func (s *UserDataService) migrateLegacyPrivacyCleanupOutbox(ctx context.Context) error {
	if s == nil || s.store == nil {
		return errors.New("user data service unavailable")
	}
	hasLegacyColumns := true
	for _, column := range []string{"database_name", "table_name", "owner_column", "owner_value", "resource_path", "run_after", "error_code"} {
		exists, err := s.store.UsersTableHasColumn(ctx, "privacy_cleanup_outbox", column)
		if err != nil {
			return fmt.Errorf("inspect legacy privacy cleanup column %s: %w", column, err)
		}
		hasLegacyColumns = hasLegacyColumns && exists
	}
	if !hasLegacyColumns {
		return nil
	}
	type legacyTask struct {
		id, requestID, subjectRef, action, database, table, ownerColumn, ownerValue, resource string
		attempts                                                                              int
		runAfter                                                                              int64
		errorCode                                                                             string
	}
	var tasks []legacyTask
	rows, err := s.store.UsersDB.QueryContext(ctx, `SELECT id,request_id,subject_ref,action,database_name,table_name,owner_column,owner_value,resource_path,attempts,run_after,error_code FROM privacy_cleanup_outbox WHERE target_kind='' ORDER BY created_at,id LIMIT 100`)
	if err != nil {
		return fmt.Errorf("read legacy privacy cleanup entries: %w", err)
	}
	for rows.Next() {
		var task legacyTask
		if err := rows.Scan(&task.id, &task.requestID, &task.subjectRef, &task.action, &task.database, &task.table, &task.ownerColumn, &task.ownerValue, &task.resource, &task.attempts, &task.runAfter, &task.errorCode); err != nil {
			_ = rows.Close()
			return err
		}
		tasks = append(tasks, task)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("read legacy privacy cleanup entries: %w", err)
	}
	if len(tasks) == 0 {
		return nil
	}
	key := s.exportStorageSnapshotKey()
	if len(key) != appcrypto.KeySize {
		return errors.New("privacy cleanup encryption key is unavailable")
	}
	return s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		for _, task := range tasks {
			entry, ok := privacyOwnershipEntryForTarget(task.database, task.table)
			if !ok || entry.cleanupAction != task.action || task.action != "file" && task.action != "database" && task.action != "provider" {
				return fmt.Errorf("legacy privacy cleanup entry %s does not match the ownership registry", task.id)
			}
			targetKind := task.action
			target := task.database + "." + task.table
			reference := privacyCleanupReference{OwnerColumn: task.ownerColumn, OwnerValue: task.ownerValue, Resource: task.resource}
			if task.action == "provider" {
				plain, err := appcrypto.DecryptGCM(key, strings.TrimPrefix(task.resource, "enc:v1:"))
				if err != nil {
					return fmt.Errorf("decrypt legacy provider reference %s: %w", task.id, err)
				}
				reference = privacyCleanupReference{ProviderID: task.ownerValue, Reference: string(plain)}
			}
			encrypted, err := encryptPrivacyCleanupReference(key, reference)
			if err != nil {
				return err
			}
			var lastError any
			if task.errorCode != "" {
				lastError = task.errorCode
			}
			if _, err := tx.ExecContext(ctx, `UPDATE privacy_cleanup_outbox SET target_kind=?,target=?,reference_enc=?,attempts=?,next_attempt_at=?,last_error_code=?,database_name='',table_name='',owner_column='',owner_value='',resource_path='',run_after=0,error_code='' WHERE id=? AND target_kind=''`, targetKind, target, encrypted, task.attempts, task.runAfter, lastError, task.id); err != nil {
				return fmt.Errorf("migrate legacy privacy cleanup entry %s: %w", task.id, err)
			}
		}
		return nil
	})
}

func (s *UserDataService) exportStorageSnapshotKey() []byte {
	_, key := s.exportStorageSnapshot()
	return key
}
