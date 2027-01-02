package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

// UserConsent is one immutable consent decision recorded for an account.
type UserConsent struct {
	ID            int64     `json:"id"`
	Category      string    `json:"category"`
	Value         bool      `json:"value"`
	PolicyVersion string    `json:"policy_version"`
	Source        string    `json:"source"`
	CreatedAt     time.Time `json:"created_at"`
}

// UserConsentService stores append-only consent history in the users database.
type UserConsentService struct {
	store *store.Store
	audit *AuditService
}

// NewUserConsentService creates the account-consent history service.
func NewUserConsentService(st *store.Store, audit *AuditService) *UserConsentService {
	return &UserConsentService{store: st, audit: audit}
}

// Append records one consent decision per supplied category in one transaction.
func (s *UserConsentService) Append(ctx context.Context, userID int64, consents map[string]bool, policyVersion, source string, at time.Time, ipAddress, userAgent string) error {
	if s == nil || s.store == nil || s.audit == nil || userID <= 0 {
		return fmt.Errorf("user consent service is unavailable")
	}
	if len(consents) == 0 || policyVersion == "" || source != "account_update" && source != "user_import" {
		return fmt.Errorf("invalid user consent record")
	}
	for category := range consents {
		if category != "essential" && category != "preferences" && category != "analytics" {
			return fmt.Errorf("invalid user consent category")
		}
	}
	if at.IsZero() {
		at = time.Now().UTC()
	} else {
		at = at.UTC()
	}
	return s.store.Write(ctx, store.UsersRole, func(tx *sql.Tx) error {
		actorID := userID
		for _, category := range []string{"essential", "preferences", "analytics"} {
			value, ok := consents[category]
			if !ok {
				continue
			}
			if category == "essential" && !value {
				return fmt.Errorf("essential consent must remain enabled")
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO user_consents (user_id, category, value, policy_version, source, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
				userID, category, value, policyVersion, source, at,
			); err != nil {
				return fmt.Errorf("append %s consent: %w", category, err)
			}
			details, err := json.Marshal(map[string]any{"category": category, "value": value, "policy_version": policyVersion})
			if err != nil {
				return fmt.Errorf("encode %s consent audit details: %w", category, err)
			}
			if err := s.audit.RecordEventTx(ctx, tx, &actorID, "user", "compliance.consent_updated", "consent:"+category, string(details), ipAddress, userAgent); err != nil {
				return err
			}
		}
		return nil
	})
}

// List returns a user's append-only consent history in chronological order.
func (s *UserConsentService) List(ctx context.Context, userID int64) ([]UserConsent, error) {
	if s == nil || s.store == nil || userID <= 0 {
		return nil, fmt.Errorf("user consent service is unavailable")
	}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx,
		`SELECT id, category, value, policy_version, source, created_at FROM user_consents WHERE user_id = ? ORDER BY created_at, id`, userID,
	)
	if err != nil {
		return nil, fmt.Errorf("list user consent history: %w", err)
	}
	history := make([]UserConsent, 0)
	for rows.Next() {
		var entry UserConsent
		if err := rows.Scan(&entry.ID, &entry.Category, &entry.Value, &entry.PolicyVersion, &entry.Source, &entry.CreatedAt); err != nil {
			return nil, errors.Join(fmt.Errorf("scan user consent history: %w", err), rows.Close())
		}
		history = append(history, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(fmt.Errorf("iterate user consent history: %w", err), rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close user consent history: %w", err)
	}
	return history, nil
}
