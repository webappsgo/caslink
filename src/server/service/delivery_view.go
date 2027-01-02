package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/server/store"
)

const DeliveryViewTTL = time.Minute

var ErrDeliveryViewNotFound = errors.New("one-use delivery view not found")

type DeliveryViewService struct {
	store *store.Store
}

func NewDeliveryViewService(st *store.Store) *DeliveryViewService {
	return &DeliveryViewService{store: st}
}

func (s *DeliveryViewService) Create(ctx context.Context, key []byte, ownerType string, ownerID int64, pagePath, value string) (string, error) {
	if len(key) != appcrypto.KeySize || ownerID < 1 || ownerType == "" || pagePath == "" || value == "" {
		return "", errors.New("invalid one-use delivery view")
	}
	opaque := make([]byte, 32)
	if _, err := rand.Read(opaque); err != nil {
		return "", fmt.Errorf("generate delivery id: %w", err)
	}
	cookieValue := base64.RawURLEncoding.EncodeToString(opaque)
	idHash := sha256.Sum256([]byte(cookieValue))
	ciphertext, err := appcrypto.EncryptGCM(key, []byte(value))
	if err != nil {
		return "", fmt.Errorf("encrypt delivery value: %w", err)
	}
	now := time.Now().UTC()
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO delivery_views (id_hash, owner_type, owner_id, value_enc, page_path, expires_at) VALUES (?, ?, ?, ?, ?, ?)`, hex.EncodeToString(idHash[:]), ownerType, ownerID, "enc:v1:"+ciphertext, pagePath, now.Add(DeliveryViewTTL).Unix())
		return err
	})
	if err != nil {
		return "", fmt.Errorf("store one-use delivery view: %w", err)
	}
	return cookieValue, nil
}

func (s *DeliveryViewService) Consume(ctx context.Context, key []byte, cookieValue, ownerType string, ownerID int64, pagePath string) (string, bool, error) {
	if len(key) != appcrypto.KeySize || cookieValue == "" || ownerID < 1 || ownerType == "" || pagePath == "" {
		return "", false, nil
	}
	opaque, err := base64.RawURLEncoding.DecodeString(cookieValue)
	if err != nil || len(opaque) != 32 {
		return "", false, nil
	}
	idHash := sha256.Sum256([]byte(cookieValue))
	var value string
	found := false
	err = s.store.WriteUsers(ctx, func(tx *sql.Tx) error {
		var encrypted string
		var expiresAt int64
		err := tx.QueryRowContext(ctx, `SELECT value_enc, expires_at FROM delivery_views WHERE id_hash = ? AND owner_type = ? AND owner_id = ? AND page_path = ?`, hex.EncodeToString(idHash[:]), ownerType, ownerID, pagePath).Scan(&encrypted, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if expiresAt <= time.Now().UTC().Unix() {
			_, err := tx.ExecContext(ctx, `DELETE FROM delivery_views WHERE id_hash = ? AND owner_type = ? AND owner_id = ? AND page_path = ?`, hex.EncodeToString(idHash[:]), ownerType, ownerID, pagePath)
			return err
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM delivery_views WHERE id_hash = ? AND owner_type = ? AND owner_id = ? AND page_path = ? AND expires_at > ?`, hex.EncodeToString(idHash[:]), ownerType, ownerID, pagePath, time.Now().UTC().Unix())
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return err
		}
		if len(encrypted) < len("enc:v1:") || encrypted[:len("enc:v1:")] != "enc:v1:" {
			return errors.New("delivery value is not encrypted")
		}
		plaintext, err := appcrypto.DecryptGCM(key, encrypted[len("enc:v1:"):])
		if err != nil {
			return fmt.Errorf("decrypt one-use delivery value: %w", err)
		}
		value = string(plaintext)
		found = true
		return nil
	})
	if err != nil {
		return "", false, fmt.Errorf("consume one-use delivery view: %w", err)
	}
	return value, found, nil
}
