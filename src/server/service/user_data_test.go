package service

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
)

func TestExportStorageSnapshotIsConcurrentSafe(t *testing.T) {
	service := NewUserDataService(nil)
	service.ConfigureExportStorage("privacy/exports", make([]byte, 32))
	var group sync.WaitGroup
	for worker := 0; worker < 6; worker++ {
		group.Add(1)
		go func(worker int) {
			defer group.Done()
			for iteration := 0; iteration < 200; iteration++ {
				if worker == 0 {
					key := make([]byte, 32)
					for index := range key {
						key[index] = byte(iteration%255 + 1)
					}
					service.ConfigureExportStorage(filepath.Join("privacy", "exports", strconv.Itoa(iteration)), key)
					continue
				}
				path, key := service.exportStorageSnapshot()
				if path == "" || len(key) != 32 {
					t.Errorf("exportStorageSnapshot() = %q, %d-byte key", path, len(key))
					return
				}
			}
		}(worker)
	}
	group.Wait()
}

func TestUserDataRequestsReuseActiveRequestAndEnforceOwner(t *testing.T) {
	st := newFullSchemaStore(t)
	service := NewUserDataService(st)
	service.SetAuditService(NewAuditService(st))
	ctx := context.Background()
	first, reused, err := service.CreateRequest(ctx, 42, "export")
	if err != nil || reused {
		t.Fatalf("CreateRequest first = reused %v, err %v", reused, err)
	}
	second, reused, err := service.CreateRequest(ctx, 42, "export")
	if err != nil || !reused || second.ID != first.ID {
		t.Fatalf("CreateRequest duplicate = %+v, reused %v, err %v", second, reused, err)
	}
	if _, err := service.GetRequest(ctx, 43, first.ID); !errors.Is(err, ErrUserDataRequestNotFound) {
		t.Fatalf("foreign request lookup err = %v, want not found", err)
	}
	owned, err := service.GetRequest(ctx, 42, first.ID)
	if err != nil || owned.ID != first.ID || owned.Status != "queued" {
		t.Fatalf("owned request = %+v, err %v", owned, err)
	}
	events, _, err := NewAuditService(st).ListComplianceEvents(ctx, 1, 20)
	var details map[string]any
	if err == nil && len(events) == 1 {
		err = json.Unmarshal([]byte(events[0].Details), &details)
	}
	if err != nil || len(events) != 1 || events[0].UserID != nil || details["subject_id"] != first.SubjectID || details["request_id"] != first.ID {
		t.Fatalf("data request audit event = %+v, err %v", events, err)
	}
}

func TestUserDataRequestsShareOpaqueSubjectMapping(t *testing.T) {
	st := newFullSchemaStore(t)
	service := NewUserDataService(st)
	ctx := context.Background()
	export, _, err := service.CreateRequest(ctx, 4242, "export")
	if err != nil {
		t.Fatal(err)
	}
	deletion, _, err := service.CreateRequest(ctx, 4242, "deletion")
	if err != nil {
		t.Fatal(err)
	}
	if export.SubjectID == "" || deletion.SubjectID != export.SubjectID {
		t.Fatalf("request subjects differ: export=%q deletion=%q", export.SubjectID, deletion.SubjectID)
	}
	var subjectRef string
	var createdAt int64
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT subject_ref,created_at FROM privacy_subjects WHERE user_id=?`, 4242).Scan(&subjectRef, &createdAt); err != nil {
		t.Fatal(err)
	}
	if subjectRef != export.SubjectID || createdAt <= 0 {
		t.Fatalf("subject mapping = (%q,%d), want (%q, positive timestamp)", subjectRef, createdAt, export.SubjectID)
	}
}

func TestUserDataSubjectMappingRollsBackWithFailedRequest(t *testing.T) {
	st := newFullSchemaStore(t)
	service := NewUserDataService(st)
	ctx := context.Background()
	if _, err := st.UsersDB.ExecContext(ctx, `CREATE TRIGGER reject_user_data_request BEFORE INSERT ON privacy_requests BEGIN SELECT RAISE(ABORT,'test request rollback'); END`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.CreateRequest(ctx, 4343, "export"); err == nil {
		t.Fatal("CreateRequest succeeded despite request insert trigger")
	}
	var count int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM privacy_subjects WHERE user_id=?`, 4343).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("subject mappings after failed request = %d, want 0", count)
	}
}

func TestUserDataDeletionCoolingOffAndCancellation(t *testing.T) {
	service := NewUserDataService(newFullSchemaStore(t))
	ctx := context.Background()
	request, reused, err := service.CreateRequest(ctx, 51, "deletion")
	if err != nil || reused {
		t.Fatalf("CreateRequest deletion = reused %v, err %v", reused, err)
	}
	if request.CoolingUntil == nil || request.CoolingUntil.Sub(request.CreatedAt) < 24*60*60*1e9 {
		t.Fatalf("cooling period = %v, want at least 24 hours", request.CoolingUntil)
	}
	if err := service.CancelDeletion(ctx, 51, request.ID); err != nil {
		t.Fatal(err)
	}
	updated, err := service.GetRequest(ctx, 51, request.ID)
	if err != nil || updated.Status != "cancelled" {
		t.Fatalf("cancelled request = %+v, err %v", updated, err)
	}
	if err := service.CancelDeletion(ctx, 51, request.ID); !errors.Is(err, ErrUserDataRequestNotFound) {
		t.Fatalf("second cancellation err = %v, want not found", err)
	}
}

func TestReauthenticationProofIsSessionBoundAndSingleUse(t *testing.T) {
	service := NewUserDataService(newFullSchemaStore(t))
	ctx := context.Background()
	fingerprint := strings.Repeat("a", 64)
	otherFingerprint := strings.Repeat("b", 64)
	if _, err := service.IssueReauthenticationProof(ctx, 61, fingerprint); err != nil {
		t.Fatal(err)
	}
	if err := service.ConsumeReauthenticationProof(ctx, 61, otherFingerprint); err == nil {
		t.Fatal("proof transferred to a different credential")
	}
	if err := service.ConsumeReauthenticationProof(ctx, 61, fingerprint); err != nil {
		t.Fatal(err)
	}
	if err := service.ConsumeReauthenticationProof(ctx, 61, fingerprint); err == nil {
		t.Fatal("proof replay succeeded")
	}
}

func TestUserDataWorkersClaimQueuedRequestsOnce(t *testing.T) {
	st := newFullSchemaStore(t)
	service := NewUserDataService(st)
	ctx := context.Background()
	export, _, err := service.CreateRequest(ctx, 71, "export")
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := service.ClaimNextExport(ctx)
	if err != nil || claimed != export.ID {
		t.Fatalf("ClaimNextExport = %q, err %v", claimed, err)
	}
	if _, err := service.ClaimNextExport(ctx); !errors.Is(err, ErrNoPendingUserDataRequest) {
		t.Fatalf("second ClaimNextExport err = %v, want no pending request", err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "deletion-worker", "deletion-worker@example.test", "test-password-hash"); err != nil {
		t.Fatal(err)
	}
	var deletionUserID int64
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT id FROM users WHERE username=?`, "deletion-worker").Scan(&deletionUserID); err != nil {
		t.Fatal(err)
	}
	deletion, _, err := service.CreateRequest(ctx, deletionUserID, "deletion")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ClaimNextDeletion(ctx); !errors.Is(err, ErrNoPendingUserDataRequest) {
		t.Fatalf("early ClaimNextDeletion err = %v, want no pending request", err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET run_after=? WHERE id=?`, int64(946684800), deletion.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = service.ClaimNextDeletion(ctx)
	if err != nil || claimed != deletion.ID {
		t.Fatalf("ClaimNextDeletion = %q, err %v", claimed, err)
	}
}

func TestPrivacyWorkerRestartRequeuesStaleClaimsAndFailsAfterThreeAttempts(t *testing.T) {
	st := newFullSchemaStore(t)
	ctx := context.Background()
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES('privacy-restart','privacy-restart@example.test','hash')`)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	data := NewUserDataService(st)
	request, _, err := data.CreateRequest(ctx, userID, "export")
	if err != nil {
		t.Fatal(err)
	}
	staleAt := time.Now().UTC().Add(-16 * time.Minute).Unix()
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET status='processing',attempts=1,claimed_at=?,claimed_by='stopped-worker' WHERE id=?`, staleAt, request.ID); err != nil {
		t.Fatal(err)
	}
	data = NewUserDataService(st)
	claimed, err := data.ClaimNextExport(ctx)
	if err != nil || claimed != request.ID {
		t.Fatalf("claim stale export after restart = %q, err %v", claimed, err)
	}
	var attempts int
	var claimedBy string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT attempts,claimed_by FROM privacy_requests WHERE id=?`, request.ID).Scan(&attempts, &claimedBy); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 || claimedBy != "privacy-worker" {
		t.Fatalf("recovered export attempts/owner = %d/%q, want 2/privacy-worker", attempts, claimedBy)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET attempts=3,claimed_at=?,claimed_by='stopped-worker' WHERE id=?`, staleAt, request.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := data.ClaimNextExport(ctx); !errors.Is(err, ErrNoPendingUserDataRequest) {
		t.Fatalf("claim after retry exhaustion = %v, want no pending request", err)
	}
	var status, errorCode string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT status,error_code FROM privacy_requests WHERE id=?`, request.ID).Scan(&status, &errorCode); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || errorCode != "worker_lost" {
		t.Fatalf("exhausted request state = %q/%q, want failed/worker_lost", status, errorCode)
	}
	deletion, _, err := data.CreateRequest(ctx, userID, "deletion")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET status='processing',attempts=1,claimed_at=?,claimed_by='stopped-worker' WHERE id=?`, staleAt, deletion.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = data.ClaimNextDeletion(ctx)
	if err != nil || claimed != deletion.ID {
		t.Fatalf("claim stale deletion after restart = %q, err %v", claimed, err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET attempts=3,claimed_at=?,claimed_by='stopped-worker' WHERE id=?`, staleAt, deletion.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := data.ClaimNextDeletion(ctx); !errors.Is(err, ErrNoPendingUserDataRequest) {
		t.Fatalf("claim after deletion retry exhaustion = %v, want no pending request", err)
	}
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT status,error_code FROM privacy_requests WHERE id=?`, deletion.ID).Scan(&status, &errorCode); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || errorCode != "worker_lost" {
		t.Fatalf("exhausted deletion state = %q/%q, want failed/worker_lost", status, errorCode)
	}
}

func TestPrivacyRequestTransientRetryUsesPersistedBackoff(t *testing.T) {
	st := newFullSchemaStore(t)
	service := NewUserDataService(st)
	ctx := context.Background()
	request, _, err := service.CreateRequest(ctx, 81, "export")
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 15; attempt++ {
		claimed, err := service.ClaimNextExport(ctx)
		if err != nil || claimed != request.ID {
			t.Fatalf("ClaimNextExport attempt %d = %q, err %v", attempt, claimed, err)
		}
		before := time.Now().UTC()
		if err := service.RetryTransientRequest(ctx, request.ID, "export"); err != nil {
			t.Fatal(err)
		}
		var count int
		var retryAfter int64
		if err := st.UsersDB.QueryRowContext(ctx, `SELECT attempts,run_after FROM privacy_requests WHERE id=?`, request.ID).Scan(&count, &retryAfter); err != nil {
			t.Fatal(err)
		}
		retryTime := time.Unix(retryAfter, 0).UTC()
		if count != attempt {
			t.Fatalf("retry metadata = count %d, want %d", count, attempt)
		}
		if retryTime.After(before.Add(24*time.Hour+time.Second)) || !retryTime.After(before) {
			t.Fatalf("retry %d scheduled at %s outside (now, now+24h]", attempt, retryTime)
		}
		if _, err := service.ClaimNextExport(ctx); !errors.Is(err, ErrNoPendingUserDataRequest) {
			t.Fatalf("request claimed before retry_after: %v", err)
		}
		if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET run_after=946684800 WHERE id=?`, request.ID); err != nil {
			t.Fatal(err)
		}
		service = NewUserDataService(st)
	}
}

func TestBuildUserDataExportPayloadIncludesAccountDataAndAvatarAssets(t *testing.T) {
	st := newFullSchemaStore(t)
	ctx := context.Background()
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash,email_verified,display_name,bio,avatar_type,visibility,created_at) VALUES(?,?,?,?,?,?,?,?,?)`, "export-owner", "export-owner@example.test", "password-hash-secret", true, "Export Owner", "Profile bio", "upload", "private", "2026-01-02T03:04:05Z")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "other-export-owner", "other-export@example.test", "other-password-hash"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state,created_at) VALUES('user',?,?,'active',1)`, userID, "totp-secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO passkeys(id,user_type,user_id,credential_id,public_key,name,rp_id,credential_json,state,created_at,last_used) VALUES(?,?,?,?,?,?,?,?,'active',?,?)`, "passkey-export", "user", userID, "credential-id-secret", "passkey-public-key-secret", "Laptop key", "caslink.test", "{}", time.Date(2026, time.February, 1, 0, 0, 0, 0, time.UTC).Unix(), time.Date(2026, time.February, 2, 0, 0, 0, 0, time.UTC).Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO passkeys(id,user_type,user_id,credential_id,public_key,name,rp_id,credential_json,state) VALUES(?,?,?,?,?,?,?, ?,'active')`, "passkey-other", "user", userID+1, "other-credential-id", "other-public-key", "Other key", "caslink.test", "{}"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO user_preferences(user_id,preferences) VALUES(?,?)`, userID, `{"locale":"fr"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO user_consents(user_id,category,value,policy_version,source,created_at) VALUES(?,?,?,?,?,?)`, userID, "analytics", false, "v2", "account_update", "2026-02-03T04:05:06Z"); err != nil {
		t.Fatal(err)
	}
	linkResult, err := st.UsersDB.ExecContext(ctx, `INSERT INTO urls(short_code,long_url,title,user_id,password_hash,visibility,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`, "owned-export", "https://destination.example.test/path", "Owned link", userID, "hashed-link-password", "private", "2026-02-04T05:06:07Z", "2026-02-04T05:06:07Z")
	if err != nil {
		t.Fatal(err)
	}
	linkID, err := linkResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO clicks(url_id,ip_hash,country,user_agent,referrer,clicked_at) VALUES(?,?,?,?,?,?)`, linkID, "opaque-ip-hash", "US", "visitor-agent-secret", "https://visitor-referrer.example.test/", "2026-02-05T06:07:08Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO click_daily_stats(url_id,date,clicks,unique_ips) VALUES(?,?,?,?)`, linkID, "2026-02-05", 3, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO qr_codes(url_id,format,size,style,data) VALUES(?,?,?,?,?)`, linkID, "png", 256, "square", []byte("qr-image")); err != nil {
		t.Fatal(err)
	}
	orgResult, err := st.UsersDB.ExecContext(ctx, `INSERT INTO organizations(name,slug,owner_id) VALUES(?,?,?)`, "Export Org", "export-org", userID)
	if err != nil {
		t.Fatal(err)
	}
	orgID, err := orgResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO org_members(org_id,user_id,role) VALUES(?,?,?)`, orgID, userID, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO custom_domains(owner_type,owner_id,domain,web_enabled,cover_subdomains,verification_token,ssl_key_pem) VALUES(?,?,?,?,?,?,?)`, "user", userID, "links.example.test", false, false, "verification-secret", "private-key-secret"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO user_notifications(id,user_id,type,title,message,link,is_read,created_at) VALUES(?,?,?,?,?,?,?,?)`, "notice-export", userID, "info", "Profile saved", "Profile update completed", "/users/profile", false, "2026-02-06T07:08:09Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO privacy_requests(id,kind,user_id,subject_ref,status,active_key,created_at,updated_at,run_after) VALUES(?,?,?,?,?,?,?,?,?)`, "request-export", "delete", userID, "opaque-subject", "cancelled", "opaque-subject:delete:request-export", 1770451750, 1770451751, 1770451751); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO user_sessions(id,token_hash,user_id,ip_address,user_agent,created_at,expires_at,last_active) VALUES(?,?,?,?,?,?,?,?)`, "session-export", hashToken("session-export-token"), userID, "192.0.2.1", "Example Browser", 1770450000, 1770453600, 1770450300); err != nil {
		t.Fatal(err)
	}
	billingKeyText, err := appcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	billingKey, err := appcrypto.DecodeKey(billingKeyText)
	if err != nil {
		t.Fatal(err)
	}
	billing, err := NewBillingService(st, billingKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_accounts(id,owner_type,owner_id,legal_name,email,address_json,currency,locale,tax_id,tax_id_verified,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, "billing-owner", "user", userID, "Export Legal Name", "billing@example.test", `{"country":"US","postal_code":"10001"}`, "USD", "en", "tax-id-export", true, 1770450000, 1770450001); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_accounts(id,owner_type,owner_id,legal_name,email,tax_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`, "billing-other", "user", userID+1, "Other Legal Name", "other-billing@example.test", "other-tax-id", 1770450000, 1770450001); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_subscriptions(id,account_id,plan_id,state,cycle,currency,period_start,period_end,trial_end,cancel_at_period_end,cancelled_at,provider_id,provider_reference,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, "sub-export", "billing-owner", "plan-basic", "ACTIVE", "monthly", "USD", 1770450000, 1773042000, 0, false, 0, "test", "subscription-provider-secret", "subscription-idempotency-secret", 1770450000, 1770450001); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_invoices(id,account_id,subscription_id,invoice_number,state,currency,subtotal_minor,tax_minor,total_minor,paid_minor,credited_minor,due_at,issued_at,snapshot_json,needs_tax_review,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, "invoice-export", "billing-owner", "sub-export", "INV-EXPORT", "PAID", "USD", 1000, 80, 1080, 1080, 0, 1773042000, 1770450000, `{"billing_email":"billing@example.test","line_items":[{"description":"Monthly plan"}],"provider_reference":"invoice-provider-secret"}`, false, 1770450000); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_invoice_items(id,invoice_id,description,quantity,unit_minor,total_minor,tax_minor) VALUES(?,?,?,?,?,?,?)`, "item-export", "invoice-export", "Monthly plan", 1, 1000, 1000, 80); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_payment_methods(id,account_id,provider_id,provider_reference,method_type,display_label,is_default,created_at) VALUES(?,?,?,?,?,?,?,?)`, "method-export", "billing-owner", "test", "payment-provider-token-secret", "card", "Visa ending 4242", true, 1770450000); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_events(id,subscription_id,account_id,event_type,old_state,new_state,payload_json,idempotency_key,created_at) VALUES(?,?,?,?,?,?,?,?,?)`, "event-export", "sub-export", "billing-owner", "activated", "PENDING", "ACTIVE", `{"invoice_id":"invoice-export","idempotency_key":"event-idempotency-secret"}`, "event-idempotency-secret", 1770450000); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_payment_attempts(id,account_id,subscription_id,invoice_id,provider_id,provider_reference,amount_minor,currency,state,error_code,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, "attempt-export", "billing-owner", "sub-export", "invoice-export", "test", "attempt-provider-secret", 1080, "USD", "SUCCEEDED", "", "attempt-idempotency-secret", 1770450000, 1770450001); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_refunds(id,invoice_id,payment_attempt_id,provider_id,provider_reference,amount_minor,currency,reason,state,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, "refund-export", "invoice-export", "attempt-export", "test", "refund-provider-secret", 100, "USD", "Customer refund", "SUCCEEDED", "refund-idempotency-secret", 1770450000, 1770450001); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_credit_notes(id,invoice_id,credit_number,amount_minor,currency,reason,state,created_by,idempotency_key,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`, "credit-export", "invoice-export", "CN-EXPORT", 100, "USD", "Price correction", "ISSUED", "admin-id", "credit-idempotency-secret", 1770450000); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_usage_records(id,account_id,meter_id,value_micros,period_start,period_end,state,dimensions_json,idempotency_key,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`, "usage-export", "billing-owner", "meter-requests", 1230000, 1770450000, 1773042000, "included", `{"region":"us-east","access_token":"usage-token-secret"}`, "usage-idempotency-secret", 1770450000); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_tax_records(id,invoice_id,country,region,service_type,rate_bps,taxable_minor,tax_minor,tax_id,reverse_charge,rule_snapshot,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, "tax-export", "invoice-export", "US", "NY", "digital_service", 800, 1000, 80, "tax-id-export", false, `{"jurisdiction":"NY"}`, 1770450000); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_notification_events(id,account_id,event_type,reference,idempotency_key,state,attempts,created_at,delivered_at) VALUES(?,?,?,?,?,?,?,?,?)`, "billing-notice-export", "billing-owner", "invoice_issued", "invoice-export", "billing-notice-idempotency-secret", "DELIVERED", 1, 1770450000, 1770450001); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO billing_usage_snapshots(id,account_id,meter_id,period_kind,period_start,period_end,value_micros,created_at,idempotency_key) VALUES(?,?,?,?,?,?,?,?,?)`, "usage-snapshot-export", "billing-owner", "meter-requests", "monthly", 1770450000, 1773042000, 1230000, 1770450000, "snapshot-idempotency-secret"); err != nil {
		t.Fatal(err)
	}
	otherLink, err := st.UsersDB.ExecContext(ctx, `INSERT INTO urls(short_code,long_url,user_id) VALUES(?,?,?)`, "other-export", "https://other.example.test/", userID+1)
	if err != nil {
		t.Fatal(err)
	}
	otherLinkID, err := otherLink.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO clicks(url_id,ip_hash) VALUES(?,?)`, otherLinkID, "other-subject-hash"); err != nil {
		t.Fatal(err)
	}
	assetsDir := t.TempDir()
	assetReferences := []string{}
	for _, name := range []string{"original", "256", "128", "64", "32"} {
		assetName := "user_" + strconv.FormatInt(userID, 10) + "_" + name + ".png"
		assetReferences = append(assetReferences, assetName)
		assetPath := filepath.Join(assetsDir, assetName)
		if err := os.WriteFile(assetPath, []byte("avatar-"+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	assetJSON, err := json.Marshal(assetReferences)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE users SET avatar_paths=? WHERE id=?`, string(assetJSON), userID); err != nil {
		t.Fatal(err)
	}
	data := NewUserDataService(st)
	data.SetBillingService(billing)
	data.ConfigureProfileAssetDirectory(assetsDir)
	payload, err := data.BuildExportPayload(ctx, userID)
	if err != nil {
		t.Fatalf("BuildExportPayload() error = %v", err)
	}
	var export map[string]any
	if err := json.Unmarshal(payload, &export); err != nil {
		t.Fatal(err)
	}
	if export["format"] != float64(1) || strings.Contains(string(payload), "password-hash-secret") || strings.Contains(string(payload), "hashed-link-password") || strings.Contains(string(payload), "totp-secret") || strings.Contains(string(payload), "verification-secret") || strings.Contains(string(payload), "private-key-secret") || strings.Contains(string(payload), "credential-id-secret") || strings.Contains(string(payload), "passkey-public-key-secret") || strings.Contains(string(payload), "other-credential-id") || strings.Contains(string(payload), "other-public-key") || strings.Contains(string(payload), "opaque-subject") || strings.Contains(string(payload), "session-export") || strings.Contains(string(payload), "payment-provider-token-secret") || strings.Contains(string(payload), "subscription-provider-secret") || strings.Contains(string(payload), "subscription-idempotency-secret") || strings.Contains(string(payload), "invoice-provider-secret") || strings.Contains(string(payload), "event-idempotency-secret") || strings.Contains(string(payload), "attempt-provider-secret") || strings.Contains(string(payload), "attempt-idempotency-secret") || strings.Contains(string(payload), "refund-provider-secret") || strings.Contains(string(payload), "refund-idempotency-secret") || strings.Contains(string(payload), "credit-idempotency-secret") || strings.Contains(string(payload), "usage-token-secret") || strings.Contains(string(payload), "usage-idempotency-secret") || strings.Contains(string(payload), "billing-notice-idempotency-secret") || strings.Contains(string(payload), "snapshot-idempotency-secret") || strings.Contains(string(payload), "Other Legal Name") || strings.Contains(string(payload), "other-billing@example.test") {
		t.Fatalf("export format or credential exclusion failed: %s", payload)
	}
	billingExport, ok := export["billing"].(map[string]any)
	if !ok {
		t.Fatalf("export billing = %#v", export["billing"])
	}
	billingAccount, ok := billingExport["account"].(map[string]any)
	if !ok || billingAccount["legal_name"] != "Export Legal Name" || billingAccount["tax_id"] != "tax-id-export" {
		t.Fatalf("export billing account = %#v", billingExport["account"])
	}
	for collection, want := range map[string]int{"subscriptions": 1, "invoices": 1, "invoice_items": 1, "payment_methods": 1, "events": 1, "payment_attempts": 1, "refunds": 1, "credit_notes": 1, "usage_records": 1, "tax_records": 1, "notification_events": 1, "usage_snapshots": 1} {
		items, ok := billingExport[collection].([]any)
		if !ok || len(items) != want {
			t.Fatalf("export billing %s = %#v, want %d owned row", collection, billingExport[collection], want)
		}
	}
	invoice := billingExport["invoices"].([]any)[0].(map[string]any)
	snapshot := invoice["snapshot_json"].(map[string]any)
	if snapshot["billing_email"] != "billing@example.test" {
		t.Fatalf("export invoice snapshot = %#v", snapshot)
	}
	links, ok := export["links"].([]any)
	if !ok || len(links) != 1 {
		t.Fatalf("export links = %#v, want only the subject's link", export["links"])
	}
	link, ok := links[0].(map[string]any)
	if !ok || link["short_code"] != "owned-export" || link["long_url"] != "https://destination.example.test/path" || link["password_protected"] != true {
		t.Fatalf("export link = %#v", links[0])
	}
	if strings.Contains(string(payload), "hashed-link-password") || strings.Contains(string(payload), "other-export") {
		t.Fatalf("export contains a link credential or another subject's link: %s", payload)
	}
	if _, ok := export["clicks"]; ok {
		t.Fatalf("export includes other visitors' click records: %#v", export["clicks"])
	}
	for _, visitorField := range []string{"opaque-ip-hash", "visitor-agent-secret", "https://visitor-referrer.example.test/"} {
		if strings.Contains(string(payload), visitorField) {
			t.Fatalf("export includes another subject's click data %q: %s", visitorField, payload)
		}
	}
	for _, collection := range []string{"daily_stats", "qr_codes", "organization_memberships", "custom_domains", "notifications", "data_requests", "sessions", "passkeys"} {
		items, ok := export[collection].([]any)
		if !ok || len(items) != 1 {
			t.Fatalf("export %s = %#v, want one owned record", collection, export[collection])
		}
	}
	domains := export["custom_domains"].([]any)
	domain, ok := domains[0].(map[string]any)
	if !ok || domain["web_enabled"] != false || domain["cover_subdomains"] != false {
		t.Fatalf("export custom-domain settings = %#v, want disabled web and subdomain coverage", domains[0])
	}
	passkeys := export["passkeys"].([]any)
	passkey, ok := passkeys[0].(map[string]any)
	if !ok || passkey["name"] != "Laptop key" || passkey["created_at"] != "2026-02-01T00:00:00Z" || passkey["last_used"] != "2026-02-02T00:00:00Z" {
		t.Fatalf("export passkeys = %#v", export["passkeys"])
	}
	profile, ok := export["profile"].(map[string]any)
	if !ok || profile["username"] != "export-owner" || profile["bio"] != "Profile bio" || profile["visibility"] != "private" {
		t.Fatalf("export profile = %#v", export["profile"])
	}
	preferences, ok := export["preferences"].(map[string]any)
	if !ok || preferences["locale"] != "fr" {
		t.Fatalf("export preferences = %#v", export["preferences"])
	}
	consents, ok := export["consents"].([]any)
	if !ok || len(consents) != 1 || consents[0].(map[string]any)["category"] != "analytics" {
		t.Fatalf("export consents = %#v", export["consents"])
	}
	assets, ok := export["profile_assets"].([]any)
	if !ok || len(assets) != 5 {
		t.Fatalf("export profile assets = %#v", export["profile_assets"])
	}
	keyText, err := appcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := appcrypto.DecodeKey(keyText)
	if err != nil {
		t.Fatal(err)
	}
	data.ConfigureExportStorage(filepath.Join(t.TempDir(), "privacy", "exports"), key)
	request, _, err := data.CreateRequest(ctx, userID, "export")
	if err != nil {
		t.Fatal(err)
	}
	if err := data.ProcessNextExport(ctx); err != nil {
		t.Fatalf("ProcessNextExport() error = %v", err)
	}
	ready, err := data.GetRequest(ctx, userID, request.ID)
	if err != nil || ready.Status != "ready" {
		t.Fatalf("processed export = %+v, err %v", ready, err)
	}
	download, err := data.DownloadExport(ctx, userID, request.ID)
	if err != nil || !strings.Contains(string(download), `"profile_assets"`) || !strings.Contains(string(download), `"links"`) || !strings.Contains(string(download), `"clicks"`) {
		t.Fatalf("downloaded processed export = %q, err %v", download, err)
	}
}

func TestUserDataExportIsEncryptedPrivateAndExpires(t *testing.T) {
	st := newFullSchemaStore(t)
	service := NewUserDataService(st)
	keyText, err := appcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := appcrypto.DecodeKey(keyText)
	if err != nil {
		t.Fatal(err)
	}
	exportDir := filepath.Join(t.TempDir(), "privacy", "exports")
	service.ConfigureExportStorage(exportDir, key)
	ctx := context.Background()
	request, _, err := service.CreateRequest(ctx, 81, "export")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ClaimNextExport(ctx); err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"format":1,"profile":{"username":"sample"}}`)
	if err := service.CompleteExport(ctx, request.ID, payload); err != nil {
		t.Fatal(err)
	}
	filePath := filepath.Join(exportDir, request.ID+".json.gcm")
	info, err := os.Stat(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("export mode = %04o, want 0600", info.Mode().Perm())
	}
	sealed, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(sealed) == string(payload) {
		t.Fatal("export payload was stored without encryption")
	}
	currentText, err := appcrypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	currentKey, err := appcrypto.DecodeKey(currentText)
	if err != nil {
		t.Fatal(err)
	}
	wrappedPrevious, err := appcrypto.EncryptGCM(currentKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ServerDB.ExecContext(ctx, `INSERT INTO app_secrets(name,value,version,updated_at) VALUES('encryption_key_previous',?,1,?),('encryption_key_previous_until',?,1,?)`, "enc:v1:"+wrappedPrevious, time.Now().UTC().Format(time.RFC3339Nano), time.Now().UTC().Add(time.Hour).Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filePath, sealed, 0600); err != nil {
		t.Fatal(err)
	}
	service.ConfigureExportStorage(exportDir, currentKey)
	got, err := service.DownloadExport(ctx, 81, request.ID)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("DownloadExport = %q, err %v", got, err)
	}
	migrated, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := appcrypto.DecryptGCM(currentKey, string(migrated)); err != nil {
		t.Fatalf("export file was not re-encrypted under current key: %v", err)
	}
	if _, err := service.DownloadExport(ctx, 82, request.ID); !errors.Is(err, ErrUserDataExportUnavailable) {
		t.Fatalf("foreign download err = %v, want unavailable", err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET run_after=? WHERE id=?`, int64(946684800), request.ID); err != nil {
		t.Fatal(err)
	}
	if err := service.CleanupRetention(ctx); err != nil {
		t.Fatalf("CleanupRetention() error = %v", err)
	}
	if err := service.ProcessPrivacyCleanupOutbox(ctx, request.ID); err != nil {
		t.Fatalf("ProcessPrivacyCleanupOutbox() error = %v", err)
	}
	if _, err := os.Stat(filePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired export file remains: stat err %v", err)
	}
	expiredRequest, err := service.GetRequest(ctx, 81, request.ID)
	if err != nil || expiredRequest.Status != "expired" {
		t.Fatalf("expired request = %+v, err %v", expiredRequest, err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE privacy_requests SET finished_at=? WHERE id=?`, int64(946684800), request.ID); err != nil {
		t.Fatal(err)
	}
	if err := service.CleanupRetention(ctx); err != nil {
		t.Fatalf("CleanupRetention() metadata purge error = %v", err)
	}
	if _, err := service.GetRequest(ctx, 81, request.ID); !errors.Is(err, ErrUserDataRequestNotFound) {
		t.Fatalf("GetRequest() after metadata retention = %v, want not found", err)
	}
}
