package service

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"testing"

	"github.com/webappsgo/caslink/src/server/store"
)

func TestPrivacyOwnershipRegistryCoversSubjectTables(t *testing.T) {
	st := newSplitSchemaStore(t)
	if _, err := NewBillingService(st, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatalf("initialize billing schema for ownership inventory: %v", err)
	}
	for _, database := range []struct {
		name string
		db   store.DatabaseAccess
	}{{"users", st.UsersDB}, {"server", st.ServerDB}} {
		rows, err := database.db.QueryContext(context.Background(), `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
		if err != nil {
			t.Fatal(err)
		}
		var tables []string
		for rows.Next() {
			var table string
			if err := rows.Scan(&table); err != nil {
				_ = rows.Close()
				t.Fatal(err)
			}
			tables = append(tables, table)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		for _, table := range tables {
			entry, registered := privacyOwnershipEntryFor(table)
			columns, err := database.db.QueryContext(context.Background(), fmt.Sprintf("PRAGMA table_info('%s')", table))
			if err != nil {
				t.Fatalf("inspect %s.%s columns: %v", database.name, table, err)
			}
			var hasUserID bool
			for columns.Next() {
				var cid, notNull, primaryKey int
				var name, declaredType string
				var defaultValue sql.NullString
				if err := columns.Scan(&cid, &name, &declaredType, &notNull, &defaultValue, &primaryKey); err != nil {
					_ = columns.Close()
					t.Fatal(err)
				}
				if name == "user_id" {
					hasUserID = true
				}
			}
			if err := columns.Close(); err != nil {
				t.Fatal(err)
			}
			foreignKeys, err := database.db.QueryContext(context.Background(), fmt.Sprintf("PRAGMA foreign_key_list('%s')", table))
			if err != nil {
				t.Fatalf("inspect %s.%s foreign keys: %v", database.name, table, err)
			}
			var ownsUser bool
			for foreignKeys.Next() {
				var id, seq int
				var referencedTable, fromColumn, toColumn, onUpdate, onDelete, match string
				if err := foreignKeys.Scan(&id, &seq, &referencedTable, &fromColumn, &toColumn, &onUpdate, &onDelete, &match); err != nil {
					_ = foreignKeys.Close()
					t.Fatal(err)
				}
				if referencedTable == "users" {
					ownsUser = true
				}
			}
			if err := foreignKeys.Close(); err != nil {
				t.Fatal(err)
			}
			if (hasUserID || ownsUser) && (!registered || entry.database != database.name) {
				t.Errorf("subject table %s.%s has user_id or a users foreign key but is absent from the matching privacy ownership registry", database.name, table)
				continue
			}
			if registered && entry.exportGroup == "" && entry.exportOmissionReason == "" {
				t.Errorf("registered table %s.%s has neither an export group nor a written export exclusion", database.name, table)
			}
			if registered && entry.cleanupSQL == "" && entry.cleanupAction == "" && entry.deletionExemptionReason == "" {
				t.Errorf("registered table %s.%s has no cleanup action or explicit exemption", database.name, table)
			}
		}
	}
}

func TestBillingProviderTransactionRetentionIsExplicit(t *testing.T) {
	for _, table := range []string{"billing_payment_attempt", "billing_refund"} {
		entry, ok := privacyOwnershipEntryForTarget("provider", table)
		if !ok {
			t.Fatalf("provider transaction %s is absent from the ownership registry", table)
		}
		if entry.deletionExemptionReason == "" || entry.exportOmissionReason == "" {
			t.Errorf("provider transaction %s must declare its deletion and export treatment", table)
		}
		if entry.providerSourceQuery != "" || entry.cleanupAction == "provider" {
			t.Errorf("provider transaction %s must not be queued as a deletable resource", table)
		}
	}
	for _, table := range []string{"billing_payment_attempts", "billing_refunds"} {
		entry, ok := privacyOwnershipEntryForTarget("users", table)
		if !ok || entry.cleanupSQL == "" {
			t.Errorf("local billing table %s must be deleted with the account", table)
		}
	}
}
