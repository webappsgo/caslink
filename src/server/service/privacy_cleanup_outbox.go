package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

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

func (s *UserDataService) decryptPrivacyCleanupReferenceForTask(ctx context.Context, id, ciphertext string) (privacyCleanupReference, error) {
	key := s.exportStorageSnapshotKey()
	reference, currentErr := decryptPrivacyCleanupReference(key, ciphertext)
	if currentErr == nil {
		return reference, nil
	}
	logFailure := func() {
		log.Printf("WARN security.decrypt_failed table=privacy_cleanup_outbox row_id=%s", id)
	}
	var wrapped, expires string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 15*time.Second)
	defer cancelQuery()
	err := s.store.ServerDB.QueryRowContext(queryCtx, `SELECT p.value,u.value FROM app_secrets p JOIN app_secrets u ON u.name='encryption_key_previous_until' WHERE p.name='encryption_key_previous'`).Scan(&wrapped, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		logFailure()
		return reference, currentErr
	}
	if err != nil {
		logFailure()
		return reference, err
	}
	until, err := time.Parse(time.RFC3339, expires)
	if err != nil || !time.Now().UTC().Before(until) || !strings.HasPrefix(wrapped, "enc:v1:") {
		logFailure()
		return reference, currentErr
	}
	previous, err := appcrypto.DecryptGCM(key, strings.TrimPrefix(wrapped, "enc:v1:"))
	if err != nil || len(previous) != appcrypto.KeySize {
		logFailure()
		return reference, currentErr
	}
	reference, err = decryptPrivacyCleanupReference(previous, ciphertext)
	if err != nil {
		logFailure()
		return reference, err
	}
	resealed, err := encryptPrivacyCleanupReference(key, reference)
	if err != nil {
		return reference, err
	}
	if _, err := s.store.UsersDB.ExecContext(ctx, `UPDATE privacy_cleanup_outbox SET reference_enc=? WHERE id=? AND reference_enc=?`, resealed, id, ciphertext); err != nil {
		return reference, fmt.Errorf("re-encrypt privacy cleanup reference: %w", err)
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

func (s *UserDataService) exportStorageSnapshotKey() []byte {
	_, key := s.exportStorageSnapshot()
	return key
}
