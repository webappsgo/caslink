package service

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/webappsgo/caslink/src/common/crypto"
)

func TestBillingPrivacyCleanupIsEnqueuedBeforeLocalRowsAreRemoved(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	billing, err := NewBillingService(st, make([]byte, crypto.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_accounts(id,owner_type,owner_id,created_at,updated_at) VALUES('account-privacy','user',41,1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_subscriptions(id,account_id,plan_id,state,cycle,currency,period_start,period_end,provider_id,provider_reference,idempotency_key,created_at,updated_at) VALUES('sub-local','account-privacy','plan','ACTIVE','monthly','USD',1,2,'stripe','sub_remote','sub-idem',1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_payment_method_setups(id,account_id,provider_id,customer_reference,state,idempotency_key,created_at,updated_at) VALUES('setup-local','account-privacy','stripe','cus_remote','PENDING','setup-idem',1,1)`); err != nil {
		t.Fatal(err)
	}
	encryptedMethod, err := crypto.EncryptGCM(make([]byte, crypto.KeySize), []byte("cus_remote:pm_remote"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_payment_methods(id,account_id,provider_id,provider_reference,method_type,created_at) VALUES('method-local','account-privacy','stripe',?,'card',1)`, encryptedMethod); err != nil {
		t.Fatal(err)
	}
	if err := st.WriteUsers(ctx, func(tx *sql.Tx) error {
		return billing.EnqueuePrivacyCleanup(ctx, tx, "request-privacy", "subject-privacy", 41, 100)
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.UsersDB.QueryContext(ctx, `SELECT target,reference_enc FROM privacy_cleanup_outbox WHERE request_id=? ORDER BY target`, "request-privacy")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	got := map[string]string{}
	for rows.Next() {
		var target, encrypted string
		if err := rows.Scan(&target, &encrypted); err != nil {
			t.Fatal(err)
		}
		reference, err := decryptPrivacyCleanupReference(make([]byte, crypto.KeySize), encrypted)
		if err != nil {
			t.Fatal(err)
		}
		got[target] = reference.ProviderID + ":" + reference.Reference
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got["provider.billing_subscription"] != "stripe:sub_remote" || got["provider.billing_customer"] != "stripe:cus_remote" || got["provider.billing_payment_method"] != "stripe:cus_remote:pm_remote" {
		t.Fatalf("queued provider cleanup = %#v", got)
	}
	if err := st.WriteUsers(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM billing_subscriptions WHERE account_id='account-privacy'`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM billing_payment_method_setups WHERE account_id='account-privacy'`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM billing_payment_methods WHERE account_id='account-privacy'`); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM privacy_cleanup_outbox WHERE request_id=?`, "request-privacy").Scan(&remaining); err != nil || remaining != 3 {
		t.Fatalf("outbox rows after local billing deletion = %d, err %v", remaining, err)
	}
}

func TestPrivacyCleanupOutboxSchemaUsesOpaqueEncryptedReferences(t *testing.T) {
	st := newFullSchemaStore(t)
	rows, err := st.UsersDB.QueryContext(context.Background(), `PRAGMA table_info("privacy_cleanup_outbox")`)
	if err != nil {
		t.Fatal(err)
	}
	columns := map[string]bool{}
	for rows.Next() {
		var index, notNull, primary int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&index, &name, &columnType, &notNull, &defaultValue, &primary); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		columns[name] = true
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		t.Fatal(err)
	}
	for _, column := range []string{"target_kind", "target", "action", "reference_enc", "attempts", "next_attempt_at", "last_error_code"} {
		if !columns[column] {
			t.Errorf("canonical privacy cleanup column %q is missing", column)
		}
	}
	for _, column := range []string{"user_id", "email", "name", "owner_value", "resource_path", "database_name", "table_name"} {
		if columns[column] {
			t.Errorf("privacy cleanup outbox exposes forbidden identity or legacy column %q", column)
		}
	}
}

func TestPrivacyCleanupOutboxMigrationEncryptsAndScrubsLegacyReferences(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	if _, err := st.UsersDB.ExecContext(ctx, `DROP TABLE privacy_cleanup_outbox`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `CREATE TABLE privacy_cleanup_outbox (
		id TEXT PRIMARY KEY, request_id TEXT NOT NULL, subject_ref TEXT NOT NULL, action TEXT NOT NULL,
		database_name TEXT NOT NULL DEFAULT '', table_name TEXT NOT NULL DEFAULT '', owner_column TEXT NOT NULL DEFAULT '',
		owner_value TEXT NOT NULL DEFAULT '', resource_path TEXT NOT NULL DEFAULT '', attempts INTEGER NOT NULL DEFAULT 0,
		run_after INTEGER NOT NULL, error_code TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
	)`); err != nil {
		t.Fatal(err)
	}
	for _, column := range []struct{ name, definition string }{
		{"target_kind", "TEXT NOT NULL DEFAULT ''"},
		{"target", "TEXT NOT NULL DEFAULT ''"},
		{"reference_enc", "TEXT NOT NULL DEFAULT ''"},
		{"next_attempt_at", "INTEGER NOT NULL DEFAULT 0"},
		{"last_error_code", "TEXT"},
	} {
		if err := st.EnsureColumn(ctx, st.UsersDB, "privacy_cleanup_outbox", column.name, column.definition); err != nil {
			t.Fatal(err)
		}
	}
	key := make([]byte, crypto.KeySize)
	providerCiphertext, err := crypto.EncryptGCM(key, []byte("cus_legacy"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct {
		id, action, database, table, ownerColumn, ownerValue, resource string
	}{
		{"legacy-file", "file", "files", "profile_assets", "filename user_<user_id>_*", "83", "/srv/data/user_83.png"},
		{"legacy-provider", "provider", "provider", "billing_customer", "provider_id", "stripe", providerCiphertext},
	} {
		if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO privacy_cleanup_outbox(id,request_id,subject_ref,action,database_name,table_name,owner_column,owner_value,resource_path,attempts,run_after,error_code,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,2,42,'provider_cleanup_failed',1,1)`, entry.id, "request", "opaque-subject", entry.action, entry.database, entry.table, entry.ownerColumn, entry.ownerValue, entry.resource); err != nil {
			t.Fatal(err)
		}
	}
	data := NewUserDataService(st)
	data.ConfigureExportStorage(filepath.Join(t.TempDir(), "exports"), key)
	if err := data.migrateLegacyPrivacyCleanupOutbox(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := st.UsersDB.QueryContext(ctx, `SELECT id,target_kind,target,action,reference_enc,owner_value,resource_path,database_name,table_name,attempts,next_attempt_at,last_error_code FROM privacy_cleanup_outbox ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, kind, target, action, encrypted, ownerValue, resourcePath, database, table, errorCode string
		var attempts int
		var nextAttempt int64
		if err := rows.Scan(&id, &kind, &target, &action, &encrypted, &ownerValue, &resourcePath, &database, &table, &attempts, &nextAttempt, &errorCode); err != nil {
			t.Fatal(err)
		}
		if ownerValue != "" || resourcePath != "" || database != "" || table != "" {
			t.Errorf("legacy row %s retained plaintext cleanup data", id)
		}
		if attempts != 2 || nextAttempt != 42 || errorCode != "provider_cleanup_failed" {
			t.Errorf("legacy retry state = %d/%d/%q", attempts, nextAttempt, errorCode)
		}
		decrypted, err := decryptPrivacyCleanupReference(key, encrypted)
		if err != nil {
			t.Fatal(err)
		}
		switch id {
		case "legacy-file":
			if kind != "file" || target != "files.profile_assets" || action != "file" || decrypted.OwnerValue != "83" || decrypted.Resource != "/srv/data/user_83.png" {
				t.Errorf("migrated file cleanup = %q/%q/%q/%+v", kind, target, action, decrypted)
			}
		case "legacy-provider":
			if kind != "provider" || target != "provider.billing_customer" || action != "provider" || decrypted.ProviderID != "stripe" || decrypted.Reference != "cus_legacy" {
				t.Errorf("migrated provider cleanup = %q/%q/%q/%+v", kind, target, action, decrypted)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestAccountDeletionDrainsProviderCleanupOutbox(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	key := make([]byte, crypto.KeySize)
	billing, err := NewBillingService(st, key)
	if err != nil {
		t.Fatal(err)
	}
	var operations []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		operations = append(operations, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/v1/subscriptions/sub_remote":
			w.WriteHeader(http.StatusOK)
		case "/v1/payment_methods/pm_remote/detach":
			w.WriteHeader(http.StatusOK)
		case "/v1/customers/cus_remote":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	stripe := billing.providers["stripe"].(*StripeProvider)
	stripe.client = billingProviderClient(server)
	credentialCiphertext, err := crypto.EncryptGCM(key, []byte(`{"api_key":"sk_test_key"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE billing_providers SET credentials_ciphertext=?,test_mode=?,enabled=? WHERE id='stripe'`, credentialCiphertext, true, true); err != nil {
		t.Fatal(err)
	}
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES('billing-delete','billing-delete@example.test','hash')`)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_accounts(id,owner_type,owner_id,created_at,updated_at) VALUES('account-delete','user',?,1,1)`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_subscriptions(id,account_id,plan_id,state,cycle,currency,period_start,period_end,provider_id,provider_reference,idempotency_key,created_at,updated_at) VALUES('local-sub','account-delete','plan','ACTIVE','monthly','USD',1,2,'stripe','sub_remote','local-sub-idem',1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_payment_method_setups(id,account_id,provider_id,customer_reference,state,idempotency_key,created_at,updated_at) VALUES('local-setup','account-delete','stripe','cus_remote','PENDING','local-setup-idem',1,1)`); err != nil {
		t.Fatal(err)
	}
	methodCiphertext, err := crypto.EncryptGCM(key, []byte("cus_remote:pm_remote"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_payment_methods(id,account_id,provider_id,provider_reference,method_type,created_at) VALUES('local-method','account-delete','stripe',?,'card',1)`, methodCiphertext); err != nil {
		t.Fatal(err)
	}
	data := NewUserDataService(st)
	data.SetBillingService(billing)
	data.ConfigureExportStorage(filepath.Join(t.TempDir(), "exports"), key)
	request, _, err := data.CreateRequest(ctx, userID, "deletion")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET run_after=0 WHERE id=?`, request.ID); err != nil {
		t.Fatal(err)
	}
	if err := data.ProcessNextDeletion(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"DELETE /v1/subscriptions/sub_remote",
		"POST /v1/payment_methods/pm_remote/detach",
		"DELETE /v1/customers/cus_remote",
	}
	if len(operations) != len(want) {
		t.Fatalf("provider cleanup operations = %#v, want %#v", operations, want)
	}
	for index := range want {
		if operations[index] != want[index] {
			t.Fatalf("provider cleanup operations = %#v, want %#v", operations, want)
		}
	}
	var userCount, outboxCount int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id=?`, userID).Scan(&userCount); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM privacy_cleanup_outbox WHERE request_id=?`, request.ID).Scan(&outboxCount); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT status FROM privacy_requests WHERE id=?`, request.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if userCount != 0 || outboxCount != 0 || status != "completed" {
		t.Fatalf("deletion result user=%d outbox=%d status=%q, want 0/0/completed", userCount, outboxCount, status)
	}
}

func TestAccountDeletionWithoutBillingServiceRemovesLocalRows(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	if _, err := NewBillingService(st, make([]byte, crypto.KeySize)); err != nil {
		t.Fatal(err)
	}
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES('billing-local-delete','billing-local-delete@example.test','hash')`)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_accounts(id,owner_type,owner_id,created_at,updated_at) VALUES('account-local-delete','user',?,1,1)`, userID); err != nil {
		t.Fatal(err)
	}
	data := NewUserDataService(st)
	request, _, err := data.CreateRequest(ctx, userID, "deletion")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET run_after=0 WHERE id=?`, request.ID); err != nil {
		t.Fatal(err)
	}
	if err := data.ProcessNextDeletion(ctx); err != nil {
		t.Fatal(err)
	}
	var users, accounts int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id=?`, userID).Scan(&users); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM billing_accounts WHERE owner_type='user' AND owner_id=?`, userID).Scan(&accounts); err != nil {
		t.Fatal(err)
	}
	if users != 0 || accounts != 0 {
		t.Fatalf("deleted user rows=%d billing accounts=%d; want both removed", users, accounts)
	}
}

func TestAccountDeletionWithoutBillingServiceWaitsForProviderCleanup(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	if _, err := NewBillingService(st, make([]byte, crypto.KeySize)); err != nil {
		t.Fatal(err)
	}
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES('billing-external-delete','billing-external-delete@example.test','hash')`)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_accounts(id,owner_type,owner_id,created_at,updated_at) VALUES('account-external-delete','user',?,1,1)`, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_subscriptions(id,account_id,plan_id,state,cycle,currency,period_start,period_end,provider_id,provider_reference,idempotency_key,created_at,updated_at) VALUES('sub-external-delete','account-external-delete','plan','ACTIVE','monthly','USD',1,2,'stripe','sub_remote','sub-external-delete-idem',1,1)`); err != nil {
		t.Fatal(err)
	}
	data := NewUserDataService(st)
	request, _, err := data.CreateRequest(ctx, userID, "deletion")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET run_after=0 WHERE id=?`, request.ID); err != nil {
		t.Fatal(err)
	}
	if err := data.ProcessNextDeletion(ctx); err == nil {
		t.Fatal("deletion completed without an available provider cleanup service")
	}
	var users, subscriptions int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id=?`, userID).Scan(&users); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM billing_subscriptions WHERE id='sub-external-delete'`).Scan(&subscriptions); err != nil {
		t.Fatal(err)
	}
	if users != 1 || subscriptions != 1 {
		t.Fatalf("pending deletion retained users=%d subscriptions=%d; want both retained", users, subscriptions)
	}
}

func TestProviderPrivacyCleanupAdaptersUseProviderDeletionOperations(t *testing.T) {
	var stripeCustomer, stripeSubscription, paypalSubscriptionRead, paypalToken bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/customers/cus_remote":
			stripeCustomer = r.Method == http.MethodDelete
			w.WriteHeader(http.StatusOK)
		case "/v1/subscriptions/sub_remote":
			stripeSubscription = r.Method == http.MethodDelete
			w.WriteHeader(http.StatusNotFound)
		case "/v1/oauth2/token":
			_, _ = io.WriteString(w, `{"access_token":"test-token"}`)
		case "/v1/billing/subscriptions/sub_paypal":
			paypalSubscriptionRead = r.Method == http.MethodGet
			_, _ = io.WriteString(w, `{"status":"CANCELLED"}`)
		case "/v3/vault/payment-tokens/token_paypal":
			paypalToken = r.Method == http.MethodDelete
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	stripe := newStripeProvider(nil)
	stripe.client = billingProviderClient(server)
	if err := stripe.DeleteBillingCustomer(context.Background(), "cus_remote", map[string]string{"api_key": "sk_test_key"}, true); err != nil {
		t.Fatal(err)
	}
	if err := stripe.CancelProviderSubscription(context.Background(), "sub_remote", map[string]string{"api_key": "sk_test_key"}, true); err != nil {
		t.Fatal(err)
	}
	paypal := newPayPalProvider(nil, nil)
	paypal.client = billingProviderClient(server)
	credentials := map[string]string{"client_id": "client", "client_secret": "secret"}
	if err := paypal.CancelProviderSubscription(context.Background(), "sub_paypal", credentials, true); err != nil {
		t.Fatal(err)
	}
	if err := paypal.DeleteBillingPaymentMethod(context.Background(), "token_paypal", credentials, true); err != nil {
		t.Fatal(err)
	}
	if !stripeCustomer || !stripeSubscription || !paypalSubscriptionRead || !paypalToken {
		t.Fatalf("cleanup calls: stripe customer=%t subscription=%t; PayPal subscription lookup=%t token=%t", stripeCustomer, stripeSubscription, paypalSubscriptionRead, paypalToken)
	}
}

func TestPaddlePrivacyCleanupArchivesCustomersAndCancelsSubscriptions(t *testing.T) {
	var archivedCustomer, subscriptionRead, subscriptionCancelled, paymentMethodDeleted bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/customers/ctm_remote":
			archivedCustomer = r.Method == http.MethodPatch
			body, _ := io.ReadAll(r.Body)
			if string(body) != `{"status":"archived"}` {
				t.Errorf("Paddle archive body = %s", body)
			}
			w.WriteHeader(http.StatusOK)
		case "/subscriptions/sub_remote":
			subscriptionRead = r.Method == http.MethodGet
			_, _ = io.WriteString(w, `{"data":{"status":"active"}}`)
		case "/subscriptions/sub_remote/cancel":
			subscriptionCancelled = r.Method == http.MethodPost
			body, _ := io.ReadAll(r.Body)
			if string(body) != `{"effective_from":"immediately"}` {
				t.Errorf("Paddle cancellation body = %s", body)
			}
			w.WriteHeader(http.StatusOK)
		case "/customers/ctm_remote/payment-methods/paym_remote":
			paymentMethodDeleted = r.Method == http.MethodDelete
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	provider := newPaddleProvider(nil, nil)
	provider.client = billingProviderClient(server)
	credentials := map[string]string{"api_key": "paddle-key"}
	if err := provider.DeleteBillingCustomer(context.Background(), "ctm_remote", credentials, true); err != nil {
		t.Fatal(err)
	}
	if err := provider.CancelProviderSubscription(context.Background(), "sub_remote", credentials, true); err != nil {
		t.Fatal(err)
	}
	if err := provider.DeleteBillingPaymentMethod(context.Background(), "ctm_remote:paym_remote", credentials, true); err != nil {
		t.Fatal(err)
	}
	if !archivedCustomer || !subscriptionRead || !subscriptionCancelled || !paymentMethodDeleted {
		t.Fatalf("Paddle cleanup calls: archived=%t subscription read=%t cancelled=%t payment method deleted=%t", archivedCustomer, subscriptionRead, subscriptionCancelled, paymentMethodDeleted)
	}
}
