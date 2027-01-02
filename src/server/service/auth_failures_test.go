package service

import (
	"context"
	"testing"
	"time"
)

func TestAccountLockoutEscalationAndAdminUnlock(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	svc.SetAccountLockoutPolicy(AccountLockoutPolicy{SoftAttempts: 2, SoftWindow: time.Hour, SoftDuration: time.Minute, HardAttempts: 3, HardWindow: time.Hour, HardDuration: 2 * time.Minute, PermanentAttempts: 4, PermanentWindow: time.Hour})
	ctx := context.Background()
	var status AccountLockoutStatus
	for attempt := 1; attempt <= 4; attempt++ {
		var err error
		status, err = svc.RecordAuthenticationFailure(ctx, "user", 91, "127.0.0.1", "test", "invalid_2fa_code")
		if err != nil {
			t.Fatalf("record failure %d: %v", attempt, err)
		}
		switch attempt {
		case 1:
			if status.Locked {
				t.Fatalf("account locked after %d failures", attempt)
			}
		case 2:
			if !status.Locked || status.Permanent {
				t.Fatalf("soft lock status = %+v", status)
			}
			locked, listErr := svc.ListLockedAccounts(ctx)
			if listErr != nil || len(locked) != 1 || locked[0].LockedUntil <= time.Now().Unix() || locked[0].LockedUntilRFC3339 == "" {
				t.Fatalf("temporary lock timestamp = %+v, err=%v", locked, listErr)
			}
		case 3:
			if !status.Locked || status.Permanent || status.RetryAfter < time.Minute {
				t.Fatalf("hard lock status = %+v", status)
			}
		case 4:
			if !status.Locked || !status.Permanent {
				t.Fatalf("permanent lock status = %+v", status)
			}
		}
	}
	var lockoutID int64
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT id FROM account_auth_lockouts WHERE user_type='user' AND user_id=91`).Scan(&lockoutID); err != nil {
		t.Fatal(err)
	}
	if err := svc.UnlockAccount(ctx, lockoutID, 7, "127.0.0.1", "test"); err != nil {
		t.Fatalf("admin unlock: %v", err)
	}
	status, err := svc.AuthenticationLockout(ctx, "user", 91)
	if err != nil || status.Locked {
		t.Fatalf("status after admin unlock = %+v, err=%v", status, err)
	}
	var failures int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_auth_failures WHERE user_type='user' AND user_id=91`).Scan(&failures); err != nil || failures != 0 {
		t.Fatalf("failure count after unlock = %d, err=%v", failures, err)
	}
}

func TestAllowlistedIPBypassesAccountLockoutButStillAuditsFailures(t *testing.T) {
	st := newFullSchemaStore(t)
	if _, err := st.ServerDB.Exec(`INSERT INTO security_allowlist(cidr,description,added_at,added_by) VALUES(?,?,?,?)`, "10.20.0.0/16", "test allowlist", time.Now().UTC().Format(time.RFC3339), "test"); err != nil {
		t.Fatal(err)
	}
	svc := NewAuthService(st)
	ctx := context.Background()
	for attempt := 0; attempt < 20; attempt++ {
		status, err := svc.RecordAuthenticationFailure(ctx, "user", 92, "10.20.1.5", "test", "invalid_password")
		if err != nil {
			t.Fatalf("record trusted-IP failure: %v", err)
		}
		if status.Locked {
			t.Fatalf("trusted IP was locked on attempt %d", attempt+1)
		}
	}
	status, err := svc.AuthenticationLockoutForIP(ctx, "user", 92, "10.20.1.5")
	if err != nil || status.Locked {
		t.Fatalf("trusted-IP lockout = %+v, err=%v", status, err)
	}
	var failures int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_auth_failures WHERE user_type='user' AND user_id=92`).Scan(&failures); err != nil || failures != 0 {
		t.Fatalf("trusted-IP failure count = %d, err=%v", failures, err)
	}
	var auditCount int
	if err := st.ServerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action='auth_failure'`).Scan(&auditCount); err != nil || auditCount != 20 {
		t.Fatalf("audited trusted-IP failures = %d, err=%v", auditCount, err)
	}
}

func TestIPBruteForceBlocksAndEscalatesRepeatOffenders(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	ip := "203.0.113.22"
	for attempt := 0; attempt < 10; attempt++ {
		if _, err := svc.RecordAuthenticationFailure(ctx, "user", 91, ip, "test", "invalid_password"); err != nil {
			t.Fatal(err)
		}
	}
	blocked, err := svc.IPBlocked(ctx, ip)
	if err != nil || !blocked {
		t.Fatalf("first brute-force block = %v, err=%v", blocked, err)
	}
	var blockID int64
	if err = st.UsersDB.QueryRowContext(ctx, `SELECT id FROM security_ip_blocks WHERE ip=?`, ip).Scan(&blockID); err != nil {
		t.Fatal(err)
	}
	if _, err = st.UsersDB.ExecContext(ctx, `UPDATE security_ip_blocks SET expires_at=? WHERE id=?`, time.Now().Add(-time.Second).Unix(), blockID); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 10; attempt++ {
		if _, err := svc.RecordAuthenticationFailure(ctx, "user", 91, ip, "test", "invalid_password"); err != nil {
			t.Fatal(err)
		}
	}
	var duration int64
	if err = st.UsersDB.QueryRowContext(ctx, `SELECT expires_at-blocked_at FROM security_ip_blocks WHERE ip=? ORDER BY id DESC LIMIT 1`, ip).Scan(&duration); err != nil {
		t.Fatal(err)
	}
	if duration != int64((4 * time.Hour).Seconds()) {
		t.Fatalf("second offense block duration=%d seconds", duration)
	}
}
