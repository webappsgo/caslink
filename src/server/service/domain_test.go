package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/model"
	"github.com/webappsgo/caslink/src/server/store"
	_ "modernc.org/sqlite"
)

// newTestDomainStore creates an in-memory SQLite store with just the
// custom_domains table needed by DomainService tests.
func newTestDomainStore(t *testing.T) *store.Store {
	t.Helper()

	dsn := fmt.Sprintf("file:%s_domain?mode=memory&cache=shared&_fk=1", t.Name())

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("failed to open in-memory DB: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	schema := `CREATE TABLE IF NOT EXISTS custom_domains (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		owner_type TEXT NOT NULL,
		owner_id INTEGER NOT NULL,
		domain TEXT NOT NULL UNIQUE,
		target_type TEXT NOT NULL DEFAULT '',
		target_id TEXT,
		is_apex BOOLEAN DEFAULT 0,
		is_wildcard BOOLEAN DEFAULT 0,
		web_enabled BOOLEAN NOT NULL DEFAULT 1,
		cover_subdomains BOOLEAN NOT NULL DEFAULT 1,
		parent_id INTEGER,
		verification_status TEXT NOT NULL DEFAULT 'pending',
		verification_token TEXT NOT NULL DEFAULT '',
		verified_at DATETIME,
		verified_ip TEXT,
		last_check_at DATETIME,
		check_count INTEGER DEFAULT 0,
		ssl_enabled BOOLEAN DEFAULT 0,
		ssl_status TEXT NOT NULL DEFAULT 'none',
		ssl_challenge TEXT,
		ssl_provider TEXT,
		ssl_credentials TEXT,
		ssl_cert_pem TEXT,
		ssl_key_pem TEXT,
		ssl_issued_at DATETIME,
		ssl_expires_at DATETIME,
		ssl_last_error TEXT,
		status TEXT NOT NULL DEFAULT 'pending',
		suspended_reason TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`
	if _, err := db.Exec(schema); err != nil {
		t.Fatalf("failed to create schema: %v", err)
	}

	auditSchema := `CREATE TABLE IF NOT EXISTS custom_domain_audit (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain_id INTEGER REFERENCES custom_domains(id) ON DELETE NO ACTION,
		domain_name TEXT NOT NULL DEFAULT '',
		action TEXT NOT NULL,
		actor_type TEXT NOT NULL,
		actor_id INTEGER,
		details TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`
	if _, err := db.Exec(auditSchema); err != nil {
		t.Fatalf("failed to create audit schema: %v", err)
	}

	return &store.Store{ServerDB: db, UsersDB: db}
}

func TestSetDomainTargetReturnsToMainNamespaceAndAudits(t *testing.T) {
	st := newTestDomainStore(t)
	ctx := context.Background()
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO custom_domains(owner_type,owner_id,domain,target_type,target_id) VALUES('user',7,'target.example.test','profile',42)`)
	if err != nil {
		t.Fatal(err)
	}
	domainID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	svc := NewDomainService(st, config.CustomDomainsConfig{})
	svc.resolveCacheSet("target.example.test", &CustomDomain{ID: domainID})
	if _, ok := svc.resolveCacheGet("target.example.test"); !ok {
		t.Fatal("expected preloaded resolver cache entry")
	}
	domain, err := svc.SetDomainTarget(ctx, "user", 7, "target.example.test", nil)
	if err != nil {
		t.Fatalf("SetDomainTarget: %v", err)
	}
	if domain.TargetType != "" || domain.TargetID != nil || domain.Target != nil {
		t.Fatalf("target after reset = %#v, type=%q id=%v", domain.Target, domain.TargetType, domain.TargetID)
	}
	if _, ok := svc.resolveCacheGet("target.example.test"); ok {
		t.Fatal("target change did not invalidate resolver cache")
	}
	var domainName, action, actorType, details string
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT domain_name,action,actor_type,details FROM custom_domain_audit WHERE domain_id=?`, domainID).Scan(&domainName, &action, &actorType, &details); err != nil {
		t.Fatal(err)
	}
	if domainName != "target.example.test" || action != "target_changed" || actorType != "user" || details != `{"target":null}` {
		t.Fatalf("audit = (%q,%q,%q,%q)", domainName, action, actorType, details)
	}
	if _, err := svc.SetDomainTarget(ctx, "user", 8, "target.example.test", nil); !errors.Is(err, model.ErrDomainNotFound) {
		t.Fatalf("wrong-owner target error = %v, want not found", err)
	}
}

func TestDomainTargetIDPreservesOpaqueTextAndSerializesAsString(t *testing.T) {
	st := newTestDomainStore(t)
	_, err := st.UsersDB.Exec(`INSERT INTO custom_domains(owner_type,owner_id,domain,target_type,target_id) VALUES('user',7,'opaque.example.test','profile','user/01HX9')`)
	if err != nil {
		t.Fatal(err)
	}
	var domain CustomDomain
	if err := scanCustomDomain(st.UsersDB.QueryRow(`SELECT `+standardDomainColumns+` FROM custom_domains WHERE domain='opaque.example.test'`), &domain); err != nil {
		t.Fatal(err)
	}
	if domain.Target == nil || domain.Target.ID != "user/01HX9" {
		t.Fatalf("target = %#v, want opaque string ID", domain.Target)
	}
	encoded, err := json.Marshal(domain.Target)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"type":"profile","id":"user/01HX9"}` {
		t.Fatalf("target JSON = %s", encoded)
	}
}

func TestSetDomainWebAndSubdomainUsesPersistsAndAudits(t *testing.T) {
	st := newTestDomainStore(t)
	ctx := context.Background()
	parentResult, err := st.UsersDB.ExecContext(ctx,
		`INSERT INTO custom_domains(owner_type,owner_id,domain,verification_status,status) VALUES('user',7,'example.test','verified','active')`)
	if err != nil {
		t.Fatal(err)
	}
	parentID, err := parentResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	childResult, err := st.UsersDB.ExecContext(ctx,
		`INSERT INTO custom_domains(owner_type,owner_id,domain,parent_id,target_type,target_id,verification_status,status,verification_token) VALUES('user',7,'repo.example.test',?,'profile',42,'verified','active','')`, parentID)
	if err != nil {
		t.Fatal(err)
	}
	childID, err := childResult.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	svc := NewDomainService(st, config.CustomDomainsConfig{})

	parent, err := svc.SetDomainCoverSubdomains(ctx, "user", 7, "example.test", false)
	if err != nil {
		t.Fatalf("disable covered subdomains: %v", err)
	}
	if parent.CoverSubdomains {
		t.Fatal("cover_subdomains remained enabled in returned domain")
	}
	var childStatus, suspendedReason, targetType string
	var retainedParentID, targetID int64
	if err := st.UsersDB.QueryRowContext(ctx,
		`SELECT status,suspended_reason,parent_id,target_type,target_id FROM custom_domains WHERE id=?`, childID).
		Scan(&childStatus, &suspendedReason, &retainedParentID, &targetType, &targetID); err != nil {
		t.Fatal(err)
	}
	if childStatus != "suspended" || suspendedReason != "covering_off" || retainedParentID != parentID || targetType != "profile" || targetID != 42 {
		t.Fatalf("covered child after disable = status %q, reason %q, parent %d, target %s/%d", childStatus, suspendedReason, retainedParentID, targetType, targetID)
	}

	parent, err = svc.SetDomainCoverSubdomains(ctx, "user", 7, "example.test", true)
	if err != nil {
		t.Fatalf("enable covered subdomains: %v", err)
	}
	if !parent.CoverSubdomains {
		t.Fatal("cover_subdomains remained disabled in returned domain")
	}
	if err := st.UsersDB.QueryRowContext(ctx,
		`SELECT status,COALESCE(suspended_reason,'') FROM custom_domains WHERE id=?`, childID).
		Scan(&childStatus, &suspendedReason); err != nil {
		t.Fatal(err)
	}
	if childStatus != "active" || suspendedReason != "" {
		t.Fatalf("covered child after enable = status %q, reason %q", childStatus, suspendedReason)
	}

	parent, err = svc.SetDomainWebEnabled(ctx, "user", 7, "example.test", false)
	if err != nil {
		t.Fatalf("disable web use: %v", err)
	}
	if parent.WebEnabled {
		t.Fatal("web_enabled remained enabled in returned domain")
	}
	if eligible, err := svc.IsDomainVerifiedActive(ctx, "example.test"); err != nil || eligible {
		t.Fatalf("web-disabled domain SSL eligibility = %t, err=%v", eligible, err)
	}

	var actions int
	if err := st.UsersDB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM custom_domain_audit WHERE domain_id=? AND action IN ('subdomains_changed','web_changed')`, parentID).Scan(&actions); err != nil {
		t.Fatal(err)
	}
	if actions != 3 {
		t.Fatalf("domain-use audit event count = %d, want 3", actions)
	}
	if _, err := svc.SetDomainWebEnabled(ctx, "user", 8, "example.test", true); !errors.Is(err, model.ErrDomainNotFound) {
		t.Fatalf("wrong-owner web change error = %v, want not found", err)
	}
}

func TestDeleteOwnedDomainPreservesAuditHistory(t *testing.T) {
	st := newTestDomainStore(t)
	ctx := context.Background()
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO custom_domains(owner_type,owner_id,domain) VALUES('user',7,'audit.example.test')`)
	if err != nil {
		t.Fatal(err)
	}
	domainID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO custom_domain_audit(domain_id,action,actor_type) VALUES(?,'created','user')`, domainID); err != nil {
		t.Fatal(err)
	}
	svc := NewDomainService(st, config.CustomDomainsConfig{})
	if err := svc.DeleteOwnedDomain(ctx, "user", 8, domainID); !errors.Is(err, model.ErrDomainNotFound) {
		t.Fatalf("wrong-owner deletion error = %v, want not found", err)
	}
	var auditDomainID sql.NullInt64
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT domain_id FROM custom_domain_audit WHERE domain_id=?`, domainID).Scan(&auditDomainID); err != nil || !auditDomainID.Valid {
		t.Fatalf("wrong-owner request changed audit history: domain_id=%+v err=%v", auditDomainID, err)
	}
	if err := svc.DeleteOwnedDomain(ctx, "user", 7, domainID); err != nil {
		t.Fatalf("DeleteOwnedDomain: %v", err)
	}
	var count int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM custom_domain_audit WHERE domain_id IS NULL`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("audit rows detached after deletion = %d, want 1", count)
	}
}

// domainAuditActions returns the ordered action strings recorded in
// custom_domain_audit for a given domain, for lifecycle-audit assertions.
func domainAuditActions(t *testing.T, st *store.Store, domainID int64) []string {
	t.Helper()
	rows, err := st.UsersDB.Query(
		`SELECT action FROM custom_domain_audit WHERE domain_id = ? ORDER BY id`, domainID)
	if err != nil {
		t.Fatalf("query custom_domain_audit: %v", err)
	}
	t.Cleanup(func() {
		if err := rows.Close(); err != nil {
			t.Errorf("close domain audit rows: %v", err)
		}
	})
	var actions []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			t.Fatalf("scan audit action: %v", err)
		}
		actions = append(actions, a)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate audit actions: %v", err)
	}
	return actions
}

func TestAddDomainIsApexDetection(t *testing.T) {
	st := newTestDomainStore(t)
	s := NewDomainService(st, config.CustomDomainsConfig{})
	ctx := context.Background()

	cases := []struct {
		domain   string
		wantApex bool
	}{
		{"caslink.test", true},
		{"www.caslink.test", false},
		{"api.mycompany.com", false},
		{"localhost", false}, // single label, not a usable apex either way
	}

	for _, tc := range cases {
		cd, err := s.AddDomain(ctx, "user", 1, tc.domain)
		if err != nil {
			t.Fatalf("AddDomain(%q) failed: %v", tc.domain, err)
		}
		if cd.IsApex != tc.wantApex {
			t.Errorf("AddDomain(%q).IsApex = %v, want %v", tc.domain, cd.IsApex, tc.wantApex)
		}
	}
}

func TestAddDomainEnforcement(t *testing.T) {
	ctx := context.Background()
	cfg := config.CustomDomainsConfig{
		MaxDomainsPerUser: 2,
		MaxDomainsPerOrg:  20,
		Reserved:          []string{"localhost", "*.local", "*.test", "*.invalid"},
		BlockedPatterns:   []string{".*\\.(gov|mil|edu)$"},
	}

	t.Run("reserved rejected", func(t *testing.T) {
		s := NewDomainService(newTestDomainStore(t), cfg)
		for _, d := range []string{"localhost", "foo.local", "bar.test", "acme.invalid", "x.invalid"} {
			if _, err := s.AddDomain(ctx, "user", 1, d); err != model.ErrDomainReserved {
				t.Errorf("AddDomain(%q) err = %v, want ErrDomainReserved", d, err)
			}
		}
	})

	t.Run("blocked pattern rejected", func(t *testing.T) {
		s := NewDomainService(newTestDomainStore(t), cfg)
		for _, d := range []string{"agency.gov", "base.mil", "school.edu"} {
			if _, err := s.AddDomain(ctx, "user", 1, d); err != model.ErrDomainBlockedPattern {
				t.Errorf("AddDomain(%q) err = %v, want ErrDomainBlockedPattern", d, err)
			}
		}
	})

	t.Run("per-user limit enforced", func(t *testing.T) {
		s := NewDomainService(newTestDomainStore(t), cfg)
		if _, err := s.AddDomain(ctx, "user", 1, "one.com"); err != nil {
			t.Fatalf("AddDomain(one.com) unexpected err: %v", err)
		}
		if _, err := s.AddDomain(ctx, "user", 1, "two.com"); err != nil {
			t.Fatalf("AddDomain(two.com) unexpected err: %v", err)
		}
		if _, err := s.AddDomain(ctx, "user", 1, "three.com"); err != model.ErrDomainLimitReached {
			t.Errorf("AddDomain(three.com) err = %v, want ErrDomainLimitReached", err)
		}
		// A different owner is unaffected by the first owner's count.
		if _, err := s.AddDomain(ctx, "user", 2, "other.com"); err != nil {
			t.Errorf("AddDomain for second user unexpected err: %v", err)
		}
	})

	t.Run("zero limit is unlimited", func(t *testing.T) {
		s := NewDomainService(newTestDomainStore(t), config.CustomDomainsConfig{MaxDomainsPerUser: 0})
		for i := 0; i < 5; i++ {
			if _, err := s.AddDomain(ctx, "user", 1, fmt.Sprintf("d%d.com", i)); err != nil {
				t.Fatalf("AddDomain unexpected err with unlimited quota: %v", err)
			}
		}
	})
}

func TestAddCoveredDomainSkipsVerificationAndOwnerQuota(t *testing.T) {
	st := newTestDomainStore(t)
	svc := NewDomainService(st, config.CustomDomainsConfig{MaxDomainsPerUser: 1})
	ctx := context.Background()

	parent, err := svc.AddDomain(ctx, "user", 9, "example.com")
	if err != nil {
		t.Fatalf("add parent domain: %v", err)
	}
	if _, err := st.UsersDB.ExecContext(ctx,
		`UPDATE custom_domains SET verification_status='verified', status='active' WHERE id=?`, parent.ID); err != nil {
		t.Fatalf("verify parent domain: %v", err)
	}

	child, err := svc.AddDomain(ctx, "user", 9, "repo.example.com")
	if err != nil {
		t.Fatalf("add covered domain: %v", err)
	}
	if child.ParentID == nil || *child.ParentID != parent.ID || child.VerificationStatus != "verified" || child.Status != "active" || child.VerificationToken != "" {
		t.Fatalf("covered domain state = parent %v, verification %q, status %q, token %q", child.ParentID, child.VerificationStatus, child.Status, child.VerificationToken)
	}
	if _, err := svc.AddDomain(ctx, "user", 9, "other.com"); !errors.Is(err, model.ErrDomainLimitReached) {
		t.Fatalf("second independent domain error = %v, want domain limit", err)
	}
}

func TestIsDomainVerifiedActive(t *testing.T) {
	st := newTestDomainStore(t)
	s := NewDomainService(st, config.CustomDomainsConfig{})
	ctx := context.Background()

	cd, err := s.AddDomain(ctx, "user", 1, "caslink.test")
	if err != nil {
		t.Fatalf("AddDomain failed: %v", err)
	}

	// Not verified yet — must not be eligible for automatic ACME issuance.
	ok, err := s.IsDomainVerifiedActive(ctx, "caslink.test")
	if err != nil {
		t.Fatalf("IsDomainVerifiedActive failed: %v", err)
	}
	if ok {
		t.Fatal("expected unverified domain to be ineligible for SSL")
	}

	now := time.Now()
	if _, err := st.UsersDB.ExecContext(ctx,
		`UPDATE custom_domains SET verification_status = 'verified', status = 'active', updated_at = ? WHERE id = ?`,
		now, cd.ID); err != nil {
		t.Fatalf("failed to mark domain verified: %v", err)
	}

	ok, err = s.IsDomainVerifiedActive(ctx, "caslink.test")
	if err != nil {
		t.Fatalf("IsDomainVerifiedActive failed: %v", err)
	}
	if !ok {
		t.Fatal("expected verified, active, non-wildcard domain to be eligible for SSL")
	}

	// A wildcard domain is not eligible for autocert's HTTP-01/TLS-ALPN-01
	// policy; DNS-01 issuance has its own provider-configured path.
	if _, err := st.UsersDB.ExecContext(ctx,
		`UPDATE custom_domains SET is_wildcard = 1 WHERE id = ?`, cd.ID); err != nil {
		t.Fatalf("failed to mark domain wildcard: %v", err)
	}
	ok, err = s.IsDomainVerifiedActive(ctx, "caslink.test")
	if err != nil {
		t.Fatalf("IsDomainVerifiedActive failed: %v", err)
	}
	if ok {
		t.Fatal("expected wildcard domain to be ineligible for automatic SSL")
	}

	// Unknown domain.
	ok, err = s.IsDomainVerifiedActive(ctx, "not-registered.invalid")
	if err != nil {
		t.Fatalf("IsDomainVerifiedActive failed: %v", err)
	}
	if ok {
		t.Fatal("expected unregistered domain to be ineligible")
	}
}

// insertDomainRow inserts a custom_domains row directly (bypassing AddDomain's
// validation) so a test can control created_at, status, and verification_status
// precisely.
func insertDomainRow(t *testing.T, st *store.Store, domain, verStatus, status string, createdAt time.Time) int64 {
	t.Helper()
	res, err := st.UsersDB.ExecContext(context.Background(),
		`INSERT INTO custom_domains (owner_type, owner_id, domain, verification_status, verification_token, status, created_at, updated_at)
		 VALUES ('user', 1, ?, ?, 'tok-'||?, ?, ?, ?)`,
		domain, verStatus, domain, status, createdAt, createdAt,
	)
	if err != nil {
		t.Fatalf("insert domain %q: %v", domain, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("LastInsertId: %v", err)
	}
	return id
}

func countDomains(t *testing.T, st *store.Store) int {
	t.Helper()
	var n int
	if err := st.UsersDB.QueryRow("SELECT COUNT(*) FROM custom_domains").Scan(&n); err != nil {
		t.Fatalf("count domains: %v", err)
	}
	return n
}

func TestVerifyDomainBoundsTXTLookupAndRecordsFailure(t *testing.T) {
	st := newTestDomainStore(t)
	s := NewDomainService(st, config.CustomDomainsConfig{})
	id := insertDomainRow(t, st, "bounded-lookup.invalid", "pending", "pending", time.Now())
	s.lookupTXT = func(ctx context.Context, _ string) ([]string, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}

	started := time.Now()
	err := s.VerifyDomain(context.Background(), id)
	if err == nil || !strings.Contains(err.Error(), "DNS_LOOKUP_FAILED") {
		t.Fatalf("VerifyDomain error = %v, want DNS_LOOKUP_FAILED", err)
	}
	if elapsed := time.Since(started); elapsed < domainTXTLookupTimeout || elapsed > domainTXTLookupTimeout+time.Second {
		t.Fatalf("VerifyDomain took %s, want bounded lookup near %s", elapsed, domainTXTLookupTimeout)
	}
	var status string
	var checks int
	if err := st.UsersDB.QueryRow(`SELECT verification_status, check_count FROM custom_domains WHERE id = ?`, id).Scan(&status, &checks); err != nil {
		t.Fatalf("read failed verification state: %v", err)
	}
	if status != "failed" || checks != 1 {
		t.Fatalf("verification state = %q with %d checks, want failed with one check", status, checks)
	}
}

func TestCleanupExpiredPendingVerifications(t *testing.T) {
	st := newTestDomainStore(t)
	// 1h verification window.
	s := NewDomainService(st, config.CustomDomainsConfig{VerificationTTL: time.Hour})
	ctx := context.Background()

	now := time.Now()
	old := now.Add(-2 * time.Hour) // outside the 1h window
	fresh := now.Add(-10 * time.Minute)

	expiredPending := insertDomainRow(t, st, "expired-pending.invalid", "pending", "pending", old)
	insertDomainRow(t, st, "expired-failed.invalid", "failed", "pending", old)
	freshPending := insertDomainRow(t, st, "fresh-pending.invalid", "pending", "pending", fresh)
	activeOld := insertDomainRow(t, st, "active-old.invalid", "verified", "active", old)

	removed, err := s.CleanupExpiredPendingVerifications(ctx)
	if err != nil {
		t.Fatalf("CleanupExpiredPendingVerifications: %v", err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2 (the two expired non-active domains)", removed)
	}
	if countDomains(t, st) != 2 {
		t.Fatalf("remaining domains = %d, want 2", countDomains(t, st))
	}

	// The fresh pending and the old-but-active domains must survive.
	for _, id := range []int64{freshPending, activeOld} {
		var one int
		if err := st.UsersDB.QueryRow("SELECT COUNT(*) FROM custom_domains WHERE id = ?", id).Scan(&one); err != nil {
			t.Fatalf("survivor lookup: %v", err)
		}
		if one != 1 {
			t.Errorf("domain id %d should have survived cleanup", id)
		}
	}
	_ = expiredPending
}

func TestRetryPendingVerifications(t *testing.T) {
	st := newTestDomainStore(t)
	s := NewDomainService(st, config.CustomDomainsConfig{VerificationTTL: time.Hour})
	ctx := context.Background()

	now := time.Now()
	old := now.Add(-2 * time.Hour)
	fresh := now.Add(-10 * time.Minute)

	// Only the fresh, not-yet-active domain is in the retry window.
	freshPending := insertDomainRow(t, st, "retry-fresh.example.test", "pending", "pending", fresh)
	insertDomainRow(t, st, "retry-expired.example.test", "pending", "pending", old)
	insertDomainRow(t, st, "retry-active.example.test", "verified", "active", fresh)

	retried, err := s.RetryPendingVerifications(ctx)
	if err != nil {
		t.Fatalf("RetryPendingVerifications: %v", err)
	}
	if retried != 1 {
		t.Fatalf("retried = %d, want 1 (only the fresh pending domain)", retried)
	}

	// VerifyDomain ran against a domain with no real TXT record, so it must
	// have recorded a failed check on the fresh pending row.
	var verStatus string
	var checkCount int
	if err := st.UsersDB.QueryRow(
		"SELECT verification_status, check_count FROM custom_domains WHERE id = ?", freshPending,
	).Scan(&verStatus, &checkCount); err != nil {
		t.Fatalf("post-retry lookup: %v", err)
	}
	if verStatus != "failed" {
		t.Errorf("fresh pending verification_status = %q, want failed after unresolvable retry", verStatus)
	}
	if checkCount != 1 {
		t.Errorf("fresh pending check_count = %d, want 1 after one retry", checkCount)
	}
}

// insertWildcardDomain inserts a verified+active wildcard domain directly,
// since AddDomain/insertDomainRow do not set is_wildcard.
func insertWildcardDomain(t *testing.T, st *store.Store, domain string) {
	t.Helper()
	now := time.Now()
	_, err := st.UsersDB.ExecContext(context.Background(),
		`INSERT INTO custom_domains (owner_type, owner_id, domain, is_wildcard, verification_status, verification_token, status, created_at, updated_at)
		 VALUES ('user', 1, ?, 1, 'verified', 'tok', 'active', ?, ?)`,
		domain, now, now,
	)
	if err != nil {
		t.Fatalf("insert wildcard domain %q: %v", domain, err)
	}
}

func TestResolve(t *testing.T) {
	st := newTestDomainStore(t)
	s := NewDomainService(st, config.CustomDomainsConfig{})
	ctx := context.Background()
	now := time.Now()

	insertDomainRow(t, st, "links.acme.com", "verified", "active", now)
	insertDomainRow(t, st, "pending.acme.com", "pending", "pending", now)
	insertDomainRow(t, st, "suspended.acme.com", "verified", "suspended", now)
	insertWildcardDomain(t, st, "wild.caslink.test")

	t.Run("verified active resolves with owner", func(t *testing.T) {
		cd, err := s.Resolve(ctx, "links.acme.com")
		if err != nil {
			t.Fatalf("Resolve: unexpected err: %v", err)
		}
		if cd == nil || cd.Domain != "links.acme.com" {
			t.Fatalf("Resolve returned %+v, want domain links.acme.com", cd)
		}
		if cd.OwnerType != "user" || cd.OwnerID != 1 {
			t.Errorf("owner = %s/%d, want user/1", cd.OwnerType, cd.OwnerID)
		}
	})

	t.Run("host normalization (port, case, trailing dot)", func(t *testing.T) {
		for _, host := range []string{"links.acme.com:8080", "LINKS.ACME.COM", "links.acme.com."} {
			cd, err := s.Resolve(ctx, host)
			if err != nil || cd == nil || cd.Domain != "links.acme.com" {
				t.Errorf("Resolve(%q) = (%+v, %v), want links.acme.com", host, cd, err)
			}
		}
	})

	t.Run("unknown host is not found", func(t *testing.T) {
		if _, err := s.Resolve(ctx, "nope.invalid"); err != ErrDomainNotFound {
			t.Errorf("Resolve(unknown) err = %v, want ErrDomainNotFound", err)
		}
	})

	t.Run("pending is known inactive", func(t *testing.T) {
		if domain, err := s.Resolve(ctx, "pending.acme.com"); !errors.Is(err, ErrDomainInactive) || domain == nil {
			t.Errorf("Resolve(pending) = (%+v, %v), want known inactive domain", domain, err)
		}
	})

	t.Run("suspended is known inactive", func(t *testing.T) {
		if domain, err := s.Resolve(ctx, "suspended.acme.com"); !errors.Is(err, ErrDomainInactive) || domain == nil {
			t.Errorf("Resolve(suspended) = (%+v, %v), want known inactive domain", domain, err)
		}
	})

	t.Run("wildcard is excluded", func(t *testing.T) {
		if _, err := s.Resolve(ctx, "wild.caslink.test"); err != ErrDomainNotFound {
			t.Errorf("Resolve(wildcard) err = %v, want ErrDomainNotFound", err)
		}
	})
}

func TestResolveCoveredRowRequiresMostSpecificParentToBeActive(t *testing.T) {
	st := newTestDomainStore(t)
	ctx := context.Background()
	parentResult, err := st.UsersDB.Exec(`INSERT INTO custom_domains(owner_type,owner_id,domain,verification_status,status,cover_subdomains) VALUES('user',7,'example.test','verified','active',1)`)
	if err != nil {
		t.Fatal(err)
	}
	parentID, _ := parentResult.LastInsertId()
	_, err = st.UsersDB.Exec(`INSERT INTO custom_domains(owner_type,owner_id,domain,parent_id,verification_status,status,verification_token) VALUES('user',7,'repo.example.test',?,'verified','active','')`, parentID)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewDomainService(st, config.CustomDomainsConfig{})
	if domain, err := svc.Resolve(ctx, "repo.example.test"); err != nil || domain == nil {
		t.Fatalf("active covered resolution = (%v, %v)", domain, err)
	}
	if _, err := st.UsersDB.Exec(`UPDATE custom_domains SET status='suspended' WHERE id=?`, parentID); err != nil {
		t.Fatal(err)
	}
	svc.invalidateResolveCache()
	domain, err := svc.Resolve(ctx, "repo.example.test")
	if !errors.Is(err, ErrDomainInactive) || domain == nil {
		t.Fatalf("inactive parent resolution = (%v, %v), want known inactive domain", domain, err)
	}
}

func TestSuspendParentSuspendsCoveredRowsAndUnsuspendRestoresOnlyParentSuspensions(t *testing.T) {
	st := newTestDomainStore(t)
	ctx := context.Background()
	parentResult, err := st.UsersDB.Exec(`INSERT INTO custom_domains(owner_type,owner_id,domain,verification_status,status,cover_subdomains) VALUES('user',7,'example.test','verified','active',1)`)
	if err != nil {
		t.Fatal(err)
	}
	parentID, _ := parentResult.LastInsertId()
	_, err = st.UsersDB.Exec(`INSERT INTO custom_domains(owner_type,owner_id,domain,parent_id,verification_status,status) VALUES('user',7,'one.example.test',?,'verified','active')`, parentID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.UsersDB.Exec(`INSERT INTO custom_domains(owner_type,owner_id,domain,parent_id,verification_status,status,suspended_reason) VALUES('user',7,'off.example.test',?,'verified','suspended','covering_off')`, parentID)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewDomainService(st, config.CustomDomainsConfig{})
	if err := svc.SuspendDomain(ctx, parentID, nil); err != nil {
		t.Fatal(err)
	}
	var status, reason string
	if err := st.UsersDB.QueryRow(`SELECT status,COALESCE(suspended_reason,'') FROM custom_domains WHERE domain='one.example.test'`).Scan(&status, &reason); err != nil {
		t.Fatal(err)
	}
	if status != "suspended" || reason != "parent_suspended" {
		t.Fatalf("child suspension = %q/%q", status, reason)
	}
	if err := svc.UnsuspendDomain(ctx, parentID, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.UsersDB.QueryRow(`SELECT status,COALESCE(suspended_reason,'') FROM custom_domains WHERE domain='one.example.test'`).Scan(&status, &reason); err != nil {
		t.Fatal(err)
	}
	if status != "active" || reason != "" {
		t.Fatalf("child restoration = %q/%q", status, reason)
	}
	if err := st.UsersDB.QueryRow(`SELECT status,COALESCE(suspended_reason,'') FROM custom_domains WHERE domain='off.example.test'`).Scan(&status, &reason); err != nil {
		t.Fatal(err)
	}
	if status != "suspended" || reason != "covering_off" {
		t.Fatalf("covering-off child changed = %q/%q", status, reason)
	}
}

func TestDeleteParentDeletesCoveredRowsAndPreservesAuditSnapshots(t *testing.T) {
	st := newTestDomainStore(t)
	ctx := context.Background()
	parentResult, err := st.UsersDB.Exec(`INSERT INTO custom_domains(owner_type,owner_id,domain,verification_status,status) VALUES('user',7,'example.test','verified','active')`)
	if err != nil {
		t.Fatal(err)
	}
	parentID, _ := parentResult.LastInsertId()
	childResult, err := st.UsersDB.Exec(`INSERT INTO custom_domains(owner_type,owner_id,domain,parent_id,verification_status,status) VALUES('user',7,'child.example.test',?,'verified','active')`, parentID)
	if err != nil {
		t.Fatal(err)
	}
	childID, _ := childResult.LastInsertId()
	_, err = st.UsersDB.Exec(`INSERT INTO custom_domain_audit(domain_id,domain_name,action,actor_type) VALUES(?,'child.example.test','created','user')`, childID)
	if err != nil {
		t.Fatal(err)
	}
	if err := NewDomainService(st, config.CustomDomainsConfig{}).DeleteOwnedDomain(ctx, "user", 7, parentID); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM custom_domains WHERE id IN (?,?)`, parentID, childID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("parent/child rows remaining = %d", count)
	}
	var detached int
	if err := st.UsersDB.QueryRow(`SELECT COUNT(*) FROM custom_domain_audit WHERE domain_id IS NULL AND domain_name='child.example.test'`).Scan(&detached); err != nil {
		t.Fatal(err)
	}
	if detached != 1 {
		t.Fatalf("detached child audit snapshots = %d", detached)
	}
}

func TestResolveCacheInvalidation(t *testing.T) {
	st := newTestDomainStore(t)
	s := NewDomainService(st, config.CustomDomainsConfig{})
	ctx := context.Background()
	now := time.Now()

	id := insertDomainRow(t, st, "fresh.acme.com", "pending", "pending", now)

	// A known pending domain is distinguished from an unknown host so the
	// server can render its status page.
	if domain, err := s.Resolve(ctx, "fresh.acme.com"); err != ErrDomainInactive || domain == nil || domain.Status != "pending" {
		t.Fatalf("Resolve(pending) = (%+v, %v), want known inactive domain", domain, err)
	}

	// Inactive results are not cached, so a successful verification is visible
	// immediately after its transaction commits.
	if _, err := st.UsersDB.ExecContext(ctx,
		`UPDATE custom_domains SET verification_status = 'verified', status = 'active' WHERE id = ?`, id); err != nil {
		t.Fatalf("promote domain: %v", err)
	}
	if domain, err := s.Resolve(ctx, "fresh.acme.com"); err != nil || domain == nil || domain.Status != "active" {
		t.Fatalf("Resolve after promote = (%+v, %v), want active domain", domain, err)
	}

	// Active results are cached until the lifecycle operation invalidates them.
	if _, err := st.UsersDB.ExecContext(ctx, `UPDATE custom_domains SET status='suspended' WHERE id=?`, id); err != nil {
		t.Fatalf("suspend domain: %v", err)
	}
	if domain, err := s.Resolve(ctx, "fresh.acme.com"); err != nil || domain == nil || domain.Status != "active" {
		t.Errorf("Resolve before invalidation = (%+v, %v), want cached active domain", domain, err)
	}
	s.invalidateResolveCache()
	cd, err := s.Resolve(ctx, "fresh.acme.com")
	if err != ErrDomainInactive || cd == nil || cd.Domain != "fresh.acme.com" || cd.Status != "suspended" {
		t.Errorf("Resolve after invalidate = (%+v, %v), want suspended domain", cd, err)
	}
}

func TestDomainAuditTrail(t *testing.T) {
	st := newTestDomainStore(t)
	s := NewDomainService(st, config.CustomDomainsConfig{
		MaxDomainsPerUser: 10,
		MaxDomainsPerOrg:  20,
	})
	ctx := context.Background()

	// AddDomain records a "created" lifecycle event owned by the caller.
	cd, err := s.AddDomain(ctx, "user", 7, "audit.caslink.test")
	if err != nil {
		t.Fatalf("AddDomain: %v", err)
	}
	if got := domainAuditActions(t, st, cd.ID); len(got) != 1 || got[0] != "created" {
		t.Fatalf("after AddDomain actions = %v, want [created]", got)
	}

	// Confirm the created row carries the owner as actor.
	var actorType string
	var actorID sql.NullInt64
	if err := st.UsersDB.QueryRow(
		`SELECT actor_type, actor_id FROM custom_domain_audit WHERE domain_id = ? AND action = 'created'`,
		cd.ID).Scan(&actorType, &actorID); err != nil {
		t.Fatalf("query created audit row: %v", err)
	}
	if actorType != "user" || !actorID.Valid || actorID.Int64 != 7 {
		t.Errorf("created audit actor = (%q, %v/%d), want (user, valid/7)", actorType, actorID.Valid, actorID.Int64)
	}

	// SuspendDomain then UnsuspendDomain append the admin lifecycle events.
	adminID := int64(1)
	if err := s.SuspendDomain(ctx, cd.ID, &adminID); err != nil {
		t.Fatalf("SuspendDomain: %v", err)
	}
	if err := s.UnsuspendDomain(ctx, cd.ID, &adminID); err != nil {
		t.Fatalf("UnsuspendDomain: %v", err)
	}

	got := domainAuditActions(t, st, cd.ID)
	want := []string{"created", "suspended", "unsuspended"}
	if len(got) != len(want) {
		t.Fatalf("full audit trail = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("audit[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestDiscoverPublicIPsUsesOrderedFamilySpecificServices(t *testing.T) {
	var calls []string
	ips, err := discoverPublicIPsWith(context.Background(), func(_ context.Context, url, network string) net.IP {
		calls = append(calls, network+" "+url)
		if network == "tcp4" && url == ipLookupServices[1] {
			return net.ParseIP("198.51.100.9")
		}
		if network == "tcp6" && url == ipLookupServices[0] {
			return net.ParseIP("2001:db8::9")
		}
		return nil
	}, func() net.IP {
		t.Fatal("local IPv6 fallback used despite successful external lookup")
		return nil
	})
	if err != nil {
		t.Fatalf("discoverPublicIPsWith: %v", err)
	}
	if len(ips) != 2 || !ips[0].Equal(net.ParseIP("198.51.100.9")) || !ips[1].Equal(net.ParseIP("2001:db8::9")) {
		t.Fatalf("discovered IPs = %v, want IPv4 then IPv6", ips)
	}
	wantCalls := []string{
		"tcp4 " + ipLookupServices[0], "tcp4 " + ipLookupServices[1],
		"tcp6 " + ipLookupServices[0],
	}
	if len(calls) != len(wantCalls) {
		t.Fatalf("lookup calls = %v, want %v", calls, wantCalls)
	}
	for i := range wantCalls {
		if calls[i] != wantCalls[i] {
			t.Errorf("lookup call %d = %q, want %q", i, calls[i], wantCalls[i])
		}
	}
}

func TestDiscoverPublicIPsUsesLocalIPv6OnlyAsFallback(t *testing.T) {
	want := net.ParseIP("2001:db8::42")
	ips, err := discoverPublicIPsWith(context.Background(), func(_ context.Context, _, network string) net.IP {
		if network == "tcp4" {
			return net.ParseIP("203.0.113.7")
		}
		return nil
	}, func() net.IP { return want })
	if err != nil {
		t.Fatalf("discoverPublicIPsWith: %v", err)
	}
	if len(ips) != 2 || !ips[1].Equal(want) {
		t.Fatalf("discovered IPs = %v, want IPv4 and local IPv6 fallback %s", ips, want)
	}
}

func TestDiscoverPublicIPsSkipsNonPublicLookupAndFallbackAddresses(t *testing.T) {
	var calls int
	ips, err := discoverPublicIPsWith(context.Background(), func(_ context.Context, _ string, network string) net.IP {
		calls++
		if network == "tcp4" {
			if calls == 1 {
				return net.ParseIP("10.0.0.8")
			}
			return net.ParseIP("198.51.100.8")
		}
		if calls == 3 {
			return net.ParseIP("fd00::8")
		}
		return net.ParseIP("2001:db8::8")
	}, func() net.IP {
		t.Fatal("local IPv6 fallback used despite a public external IPv6 result")
		return nil
	})
	if err != nil {
		t.Fatalf("discoverPublicIPsWith: %v", err)
	}
	if calls != 4 || len(ips) != 2 || !ips[0].Equal(net.ParseIP("198.51.100.8")) || !ips[1].Equal(net.ParseIP("2001:db8::8")) {
		t.Fatalf("discovered IPs = %v after %d lookups, want only public-family results", ips, calls)
	}

	ips, err = discoverPublicIPsWith(context.Background(), func(_ context.Context, _ string, network string) net.IP {
		if network == "tcp4" {
			return net.ParseIP("203.0.113.8")
		}
		return nil
	}, func() net.IP { return net.ParseIP("fd00::9") })
	if err != nil {
		t.Fatalf("discoverPublicIPsWith local fallback: %v", err)
	}
	if len(ips) != 1 || !ips[0].Equal(net.ParseIP("203.0.113.8")) {
		t.Fatalf("discovered IPs with private IPv6 fallback = %v, want only IPv4", ips)
	}
}

func TestFetchIPRequiresHTTP200AndBareAddress(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("203.0.113.8"))
		case "/not-bare":
			_, _ = w.Write([]byte("Your IP is 203.0.113.8"))
		case "/redirect":
			http.Redirect(w, r, "/valid", http.StatusFound)
		case "/private":
			_, _ = w.Write([]byte("10.0.0.8\n"))
		case "/loopback":
			_, _ = w.Write([]byte("127.0.0.1\n"))
		case "/link-local":
			_, _ = w.Write([]byte("169.254.1.8\n"))
		default:
			_, _ = w.Write([]byte("203.0.113.8\n"))
		}
	}))
	defer server.Close()

	for path, want := range map[string]net.IP{
		"/forbidden":  nil,
		"/not-bare":   nil,
		"/redirect":   nil,
		"/private":    nil,
		"/loopback":   nil,
		"/link-local": nil,
		"/valid":      net.ParseIP("203.0.113.8"),
	} {
		got := fetchIP(context.Background(), server.URL+path, "tcp4")
		if (got == nil) != (want == nil) || (got != nil && !got.Equal(want)) {
			t.Errorf("fetchIP(%s) = %v, want %v", path, got, want)
		}
	}
}

func TestBuildDNSInstructionsUsesResolvedTargetAndDeduplicatedPublicIPs(t *testing.T) {
	service := NewDomainService(nil, config.CustomDomainsConfig{})
	service.resolveDNSRoutingTarget = func() string { return "links.example.test" }
	service.lookupDNSRoutingTarget = func(_ context.Context, target string) ([]net.IP, error) {
		if target != "links.example.test" {
			t.Fatalf("DNS lookup target = %q, want resolved server FQDN", target)
		}
		return []net.IP{
			net.ParseIP("8.8.8.8"),
			net.ParseIP("2001:4860:4860::8888"),
			net.ParseIP("203.0.113.50"),
			net.ParseIP("10.0.0.8"),
			net.ParseIP("8.8.8.8"),
		}, nil
	}
	if err := service.refreshPublicIPsWith(context.Background(), func(context.Context) ([]net.IP, error) {
		return []net.IP{
			net.ParseIP("8.8.8.8"),
			net.ParseIP("1.1.1.1"),
			net.ParseIP("2001:db8::1"),
		}, nil
	}); err != nil {
		t.Fatalf("seed cached public IPs: %v", err)
	}

	got := service.BuildDNSInstructions(context.Background(), &CustomDomain{Domain: "app.example.test", VerificationToken: "verify_token"})
	if got.Routing.Target != "links.example.test" {
		t.Fatalf("routing target = %q, want resolved FQDN", got.Routing.Target)
	}
	wantIPs := []string{"8.8.8.8", "2001:4860:4860::8888", "1.1.1.1"}
	if len(got.Routing.TargetIPs) != len(wantIPs) {
		t.Fatalf("routing target IPs = %v, want %v", got.Routing.TargetIPs, wantIPs)
	}
	for i := range wantIPs {
		if got.Routing.TargetIPs[i] != wantIPs[i] {
			t.Errorf("routing target IP %d = %q, want %q", i, got.Routing.TargetIPs[i], wantIPs[i])
		}
	}
	if !strings.Contains(got.Routing.Instructions, "links.example.test") {
		t.Fatalf("routing instructions do not name the target: %q", got.Routing.Instructions)
	}
}

func TestBuildDNSInstructionsOmitsUnavailableRoutingValues(t *testing.T) {
	service := NewDomainService(nil, config.CustomDomainsConfig{})
	service.resolveDNSRoutingTarget = func() string { return "" }
	service.lookupDNSRoutingTarget = func(context.Context, string) ([]net.IP, error) {
		t.Fatal("DNS lookup ran without a resolved target")
		return nil, nil
	}
	got := service.BuildDNSInstructions(context.Background(), &CustomDomain{Domain: "app.example.test", VerificationToken: "verify_token"})
	if got.Routing.Target != "" || len(got.Routing.TargetIPs) != 0 {
		t.Fatalf("unavailable routing values = target %q, IPs %v", got.Routing.Target, got.Routing.TargetIPs)
	}
	if !strings.Contains(got.Routing.Instructions, "cannot be shown yet") {
		t.Fatalf("unavailable routing instructions = %q", got.Routing.Instructions)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal DNS instructions: %v", err)
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatalf("decode DNS instructions: %v", err)
	}
	var routing map[string]json.RawMessage
	if err := json.Unmarshal(payload["routing"], &routing); err != nil {
		t.Fatalf("decode routing instructions: %v", err)
	}
	if _, ok := routing["target"]; ok {
		t.Fatalf("unavailable target was serialized: %s", encoded)
	}
	if _, ok := routing["target_ips"]; ok {
		t.Fatalf("unavailable target IPs were serialized: %s", encoded)
	}
}

func TestBuildDNSInstructionsDoesNotExposeReservedResolvedIP(t *testing.T) {
	service := NewDomainService(nil, config.CustomDomainsConfig{})
	service.resolveDNSRoutingTarget = func() string { return "203.0.113.50" }
	service.lookupDNSRoutingTarget = func(context.Context, string) ([]net.IP, error) {
		t.Fatal("DNS lookup ran for a reserved resolved IP")
		return nil, nil
	}
	got := service.BuildDNSInstructions(context.Background(), &CustomDomain{Domain: "app.example.test"})
	if got.Routing.Target != "" || len(got.Routing.TargetIPs) != 0 {
		t.Fatalf("reserved resolved IP appeared in routing: %+v", got.Routing)
	}
}

func TestDomainServicePublicIPCachePreservesLastGoodAndReturnsCopies(t *testing.T) {
	service := NewDomainService(nil, config.CustomDomainsConfig{})
	first := net.ParseIP("198.51.100.9")
	if err := service.refreshPublicIPsWith(context.Background(), func(context.Context) ([]net.IP, error) {
		return []net.IP{first}, nil
	}); err != nil {
		t.Fatalf("initial public IP refresh: %v", err)
	}
	got := service.PublicIPs()
	if len(got) != 1 || !got[0].Equal(first) {
		t.Fatalf("PublicIPs() = %v, want [%s]", got, first)
	}
	got[0][0] = 0
	if !service.PublicIPs()[0].Equal(first) {
		t.Fatal("PublicIPs returned mutable cached storage")
	}
	if err := service.refreshPublicIPsWith(context.Background(), func(context.Context) ([]net.IP, error) {
		return nil, errors.New("lookup unavailable")
	}); err == nil {
		t.Fatal("failed refresh returned nil")
	}
	if cached := service.PublicIPs(); len(cached) != 1 || !cached[0].Equal(first) {
		t.Fatalf("failed refresh replaced last known-good IPs: %v", cached)
	}
}
