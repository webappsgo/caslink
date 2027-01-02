package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
)

type billingPrivacyProvider interface {
	DeleteBillingCustomer(context.Context, string, map[string]string, bool) error
	DeleteBillingPaymentMethod(context.Context, string, map[string]string, bool) error
}

func (s *BillingService) EnqueuePrivacyCleanup(ctx context.Context, tx *sql.Tx, requestID, subjectRef string, userID int64, now int64) error {
	if s == nil || tx == nil || requestID == "" || subjectRef == "" || userID <= 0 {
		return errors.New("invalid billing privacy cleanup request")
	}
	var accountID string
	err := tx.QueryRowContext(ctx, `SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?`, userID).Scan(&accountID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("find user billing account: %w", err)
	}
	type resource struct{ kind, providerID, reference string }
	resources := make(map[string]resource)
	add := func(kind, providerID, reference string) {
		providerID, reference = strings.TrimSpace(providerID), strings.TrimSpace(reference)
		if providerID == "" || reference == "" || providerID == "manual" {
			return
		}
		key := kind + "\x00" + providerID + "\x00" + reference
		resources[key] = resource{kind: kind, providerID: providerID, reference: reference}
	}
	key := s.encryptionKeySnapshot()
	for _, entry := range privacyOwnershipRegistry {
		if entry.database != "provider" || entry.providerSourceQuery == "" {
			continue
		}
		rows, err := tx.QueryContext(ctx, entry.providerSourceQuery, accountID)
		if err != nil {
			return fmt.Errorf("read %s provider references for account deletion: %w", entry.table, err)
		}
		type providerReference struct{ rowID, providerID, reference, state string }
		var references []providerReference
		for rows.Next() {
			var rowID, providerID, reference, state string
			if entry.providerSourceIDColumn != "" {
				if err := rows.Scan(&rowID, &providerID, &reference, &state); err != nil {
					_ = rows.Close()
					return fmt.Errorf("scan %s provider reference: %w", entry.table, err)
				}
			} else if err := rows.Scan(&providerID, &reference, &state); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan %s provider reference: %w", entry.table, err)
			}
			if entry.providerStateColumn && (strings.EqualFold(state, "CANCELLED") || strings.EqualFold(state, "EXPIRED")) {
				continue
			}
			if entry.table == "billing_customer" && providerID != "stripe" && providerID != "paddle" {
				continue
			}
			references = append(references, providerReference{rowID: rowID, providerID: providerID, reference: reference, state: state})
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return fmt.Errorf("read %s provider references for account deletion: %w", entry.table, err)
		}
		for _, item := range references {
			rowID, providerID, reference := item.rowID, item.providerID, item.reference
			if entry.providerReferenceEncrypted {
				plain, err := appcrypto.DecryptGCM(key, reference)
				if err != nil {
					previous := s.previousEncryptionKeySnapshot()
					if len(previous) != appcrypto.KeySize {
						slog.Warn("security.decrypt_failed", "table", "billing_payment_methods", "row_id", rowID)
						return fmt.Errorf("decrypt %s provider reference for account deletion: %w", entry.table, err)
					}
					plain, err = appcrypto.DecryptGCM(previous, reference)
					if err != nil {
						slog.Warn("security.decrypt_failed", "table", "billing_payment_methods", "row_id", rowID)
						return fmt.Errorf("decrypt %s provider reference for account deletion: %w", entry.table, err)
					}
					resealed, sealErr := appcrypto.EncryptGCM(key, plain)
					if sealErr != nil {
						return fmt.Errorf("re-encrypt %s provider reference during account deletion: %w", entry.table, sealErr)
					}
					result, updateErr := tx.ExecContext(ctx, `UPDATE billing_payment_methods SET provider_reference=? WHERE id=? AND provider_reference=?`, resealed, rowID, reference)
					if updateErr != nil {
						return fmt.Errorf("upgrade %s provider reference during account deletion: %w", entry.table, updateErr)
					}
					if changed, changedErr := result.RowsAffected(); changedErr != nil || changed != 1 {
						return fmt.Errorf("upgrade %s provider reference during account deletion: row changed concurrently", entry.table)
					}
					reference = string(plain)
				} else {
					reference = string(plain)
				}
			}
			add(entry.table, providerID, reference)
		}
	}
	for _, item := range resources {
		if err := enqueuePrivacyCleanup(ctx, tx, requestID, subjectRef, "provider", "provider."+item.kind, "provider", s.encryptionKeySnapshot(), privacyCleanupReference{ProviderID: item.providerID, Reference: item.reference}, now); err != nil {
			return fmt.Errorf("queue external provider cleanup: %w", err)
		}
	}
	return nil
}

func (s *BillingService) CleanupPrivacyResource(ctx context.Context, providerID, kind, reference string) error {
	if s == nil || providerID == "" || reference == "" {
		return errors.New("invalid billing provider cleanup resource")
	}
	adapter, ok := s.providers[providerID]
	if !ok {
		return ErrBillingUnsupported
	}
	credentials, err := s.ProviderCredentials(ctx, providerID)
	if err != nil {
		return err
	}
	var testMode bool
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err = s.db.QueryRowContext(queryCtx, `SELECT test_mode FROM billing_providers WHERE id=?`, providerID).Scan(&testMode)
	cancelQuery()
	if err != nil {
		return fmt.Errorf("load billing provider mode for cleanup: %w", err)
	}
	switch kind {
	case "billing_subscription":
		lifecycle, ok := adapter.(BillingProviderLifecycle)
		if !ok {
			return ErrBillingUnsupported
		}
		return lifecycle.CancelProviderSubscription(ctx, reference, credentials, testMode)
	case "billing_customer", "billing_payment_method":
		privacyProvider, ok := adapter.(billingPrivacyProvider)
		if !ok {
			return ErrBillingUnsupported
		}
		if kind == "billing_customer" {
			return privacyProvider.DeleteBillingCustomer(ctx, reference, credentials, testMode)
		}
		return privacyProvider.DeleteBillingPaymentMethod(ctx, reference, credentials, testMode)
	default:
		return errors.New("unknown billing provider cleanup resource")
	}
}
