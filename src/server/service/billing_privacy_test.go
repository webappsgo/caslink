package service

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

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

func TestPrivacyCleanupGraceReadReencryptsReference(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	previous := bytes.Repeat([]byte{0x31}, crypto.KeySize)
	current := bytes.Repeat([]byte{0x72}, crypto.KeySize)
	wrapped, err := crypto.EncryptGCM(current, previous)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('encryption_key_previous',?,1,?),('encryption_key_previous_until',?,1,?)`, "enc:v1:"+wrapped, time.Now().UTC().Format(time.RFC3339Nano), time.Now().UTC().Add(time.Hour).Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := st.WriteUsers(ctx, func(tx *sql.Tx) error {
		return enqueuePrivacyCleanup(ctx, tx, "request-grace", "subject-grace", "provider", "provider.billing_customer", "provider", previous, privacyCleanupReference{ProviderID: "stripe", Reference: "cus_grace"}, time.Now().Unix())
	}); err != nil {
		t.Fatal(err)
	}
	data := NewUserDataService(st)
	data.encryptionKey = current
	var id, ciphertext string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT id,reference_enc FROM privacy_cleanup_outbox WHERE request_id='request-grace'`).Scan(&id, &ciphertext); err != nil {
		t.Fatal(err)
	}
	reference, err := data.decryptPrivacyCleanupReferenceForTask(ctx, id, ciphertext)
	if err != nil || reference.ProviderID != "stripe" || reference.Reference != "cus_grace" {
		t.Fatalf("grace cleanup read = %+v, %v", reference, err)
	}
	var migrated string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT reference_enc FROM privacy_cleanup_outbox WHERE id=?`, id).Scan(&migrated); err != nil {
		t.Fatal(err)
	}
	if migrated == ciphertext {
		t.Fatal("cleanup reference was not re-encrypted after grace read")
	}
	if _, err := decryptPrivacyCleanupReference(current, migrated); err != nil {
		t.Fatalf("cleanup reference is not encrypted under the current key: %v", err)
	}
}

func TestBillingGraceReadsReencryptEveryCiphertextReader(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	previous := bytes.Repeat([]byte{0x22}, crypto.KeySize)
	current := bytes.Repeat([]byte{0x66}, crypto.KeySize)
	wrapped, err := crypto.EncryptGCM(current, previous)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('encryption_key_previous',?,1,?),('encryption_key_previous_until',?,1,?)`, "enc:v1:"+wrapped, time.Now().UTC().Format(time.RFC3339Nano), time.Now().UTC().Add(time.Hour).Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	service, err := NewBillingService(st, current)
	if err != nil {
		t.Fatal(err)
	}
	type encryptedRow struct{ table, column, keyColumn, id string }
	rows := []encryptedRow{
		{table: "billing_providers", column: "credentials_ciphertext", keyColumn: "id", id: "grace-provider"},
		{table: "billing_tax_provider_credentials", column: "credentials_ciphertext", keyColumn: "provider_id", id: "tax-test"},
		{table: "billing_payment_methods", column: "provider_reference", keyColumn: "id", id: "method-grace"},
		{table: "billing_webhook_events", column: "payload_ciphertext", keyColumn: "id", id: "webhook-grace"},
	}
	for _, row := range rows {
		ciphertext, err := crypto.EncryptGCM(previous, []byte(`{"secret":"grace"}`))
		if err != nil {
			t.Fatal(err)
		}
		switch row.table {
		case "billing_providers":
			_, err = st.UsersDB.ExecContext(ctx, `INSERT INTO billing_providers(id,category,credentials_ciphertext,created_at,updated_at) VALUES(?,'payment',?,1,1)`, row.id, ciphertext)
		case "billing_tax_provider_credentials":
			_, err = st.UsersDB.ExecContext(ctx, `INSERT INTO billing_tax_provider_credentials(provider_id,credentials_ciphertext,updated_at) VALUES(?,?,1)`, row.id, ciphertext)
		case "billing_payment_methods":
			_, err = st.UsersDB.ExecContext(ctx, `INSERT INTO billing_payment_methods(id,account_id,provider_id,provider_reference,method_type,created_at) VALUES(?,'account-grace','stripe',?,'card',1)`, row.id, ciphertext)
		case "billing_webhook_events":
			_, err = st.UsersDB.ExecContext(ctx, `INSERT INTO billing_webhook_events(id,provider_id,provider_event_id,event_type,payload_ciphertext,received_at) VALUES(?,'stripe',?,'invoice.paid',?,1)`, row.id, row.id, ciphertext)
		}
		if err != nil {
			t.Fatalf("insert %s grace value: %v", row.table, err)
		}
		plain, err := service.decryptStoredBillingValue(ctx, row.table, row.column, row.id, ciphertext)
		if err != nil || string(plain) != `{"secret":"grace"}` {
			t.Fatalf("grace read %s = %q, %v", row.table, plain, err)
		}
		var migrated string
		if err := st.UsersDB.QueryRowContext(ctx, `SELECT `+row.column+` FROM `+row.table+` WHERE `+row.keyColumn+`=?`, row.id).Scan(&migrated); err != nil {
			t.Fatal(err)
		}
		if migrated == ciphertext {
			t.Errorf("%s was not re-encrypted after grace read", row.table)
		}
		decrypted, err := crypto.DecryptGCM(current, migrated)
		if err != nil || string(decrypted) != `{"secret":"grace"}` {
			t.Errorf("%s is not encrypted under the current key: %q, %v", row.table, decrypted, err)
		}
	}
}

func TestBillingDeletionGraceReadReencryptsPaymentReferenceBeforeQueue(t *testing.T) {
	ctx := context.Background()
	st := newFullSchemaStore(t)
	previous := bytes.Repeat([]byte{0x19}, crypto.KeySize)
	current := bytes.Repeat([]byte{0x48}, crypto.KeySize)
	wrapped, err := crypto.EncryptGCM(current, previous)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('encryption_key_previous',?,1,?),('encryption_key_previous_until',?,1,?)`, "enc:v1:"+wrapped, time.Now().UTC().Format(time.RFC3339Nano), time.Now().UTC().Add(time.Hour).Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	billing, err := NewBillingService(st, current)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_accounts(id,owner_type,owner_id,created_at,updated_at) VALUES('account-grace-delete','user',73,1,1)`); err != nil {
		t.Fatal(err)
	}
	oldReference, err := crypto.EncryptGCM(previous, []byte("cus_old:pm_old"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_payment_methods(id,account_id,provider_id,provider_reference,method_type,created_at) VALUES('method-grace-delete','account-grace-delete','stripe',?,'card',1)`, oldReference); err != nil {
		t.Fatal(err)
	}
	if err := st.WriteUsers(ctx, func(tx *sql.Tx) error {
		return billing.EnqueuePrivacyCleanup(ctx, tx, "request-grace-delete", "subject-grace-delete", 73, time.Now().Unix())
	}); err != nil {
		t.Fatal(err)
	}
	var migrated string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT provider_reference FROM billing_payment_methods WHERE id='method-grace-delete'`).Scan(&migrated); err != nil {
		t.Fatal(err)
	}
	if migrated == oldReference {
		t.Fatal("payment reference was not upgraded in the deletion transaction")
	}
	if _, err := crypto.DecryptGCM(current, migrated); err != nil {
		t.Fatalf("payment reference is not encrypted under current key: %v", err)
	}
	var queued string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT reference_enc FROM privacy_cleanup_outbox WHERE request_id='request-grace-delete' AND target='provider.billing_payment_method'`).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	reference, err := decryptPrivacyCleanupReference(current, queued)
	if err != nil || reference.Reference != "cus_old:pm_old" {
		t.Fatalf("queued payment cleanup reference = %+v, %v", reference, err)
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
