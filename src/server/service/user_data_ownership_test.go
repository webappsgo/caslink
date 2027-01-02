package service

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"strings"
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

func TestProfileAssetOwnershipUsesStoredUserReferenceColumn(t *testing.T) {
	entry, ok := privacyOwnershipEntryForTarget("users", "users")
	if !ok || entry.referenceColumn != "avatar_paths" || entry.referenceAction != "file" || !entry.referenceJSON {
		t.Fatalf("profile asset ownership entry = %+v, found %v", entry, ok)
	}
	for _, registered := range privacyOwnershipRegistry {
		if registered.database == "files" && registered.table == "profile_assets" {
			t.Fatal("profile assets remain registered as a synthetic file store")
		}
	}
}

func TestProviderOwnershipRegistryDeclaresStoredReferenceColumns(t *testing.T) {
	st := newFullSchemaStore(t)
	if _, err := NewBillingService(st, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatalf("initialize billing schema: %v", err)
	}
	for _, entry := range privacyOwnershipRegistry {
		if entry.database != "provider" || entry.providerSourceQuery == "" {
			continue
		}
		if entry.referenceTable == "" || entry.referenceOwnerColumn == "" || entry.providerIDColumn == "" || entry.referenceColumn == "" {
			t.Errorf("provider registry entry %s lacks its stored ownership reference declaration", entry.table)
			continue
		}
		for _, column := range []string{entry.referenceOwnerColumn, entry.providerIDColumn, entry.referenceColumn} {
			exists, err := st.UsersTableHasColumn(context.Background(), entry.referenceTable, column)
			if err != nil || !exists {
				t.Errorf("provider registry source users.%s.%s exists=%t err=%v", entry.referenceTable, column, exists, err)
			}
			if !strings.Contains(entry.providerSourceQuery, column) {
				t.Errorf("provider cleanup query for %s does not read declared column %s", entry.table, column)
			}
		}
		if !strings.Contains(entry.providerSourceQuery, entry.referenceTable) {
			t.Errorf("provider cleanup query for %s does not read declared source table %s", entry.table, entry.referenceTable)
		}
	}
}
