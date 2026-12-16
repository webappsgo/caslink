package service

import (
	"context"
	"testing"
	"time"
)

func TestUnblockIPRetainsHistoryAndStopsBlocking(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	if err := svc.BlockIP(ctx, "203.0.113.21", "", "manual", 7, "198.51.100.2", "test"); err != nil {
		t.Fatalf("BlockIP: %v", err)
	}
	blocked, err := svc.IPBlocked(ctx, "203.0.113.21")
	if err != nil || !blocked {
		t.Fatalf("IPBlocked before release = %v, err=%v", blocked, err)
	}
	var id int64
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT id FROM security_ip_blocks WHERE ip=?`, "203.0.113.21").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := svc.UnblockIP(ctx, id, 7, "198.51.100.2", "test"); err != nil {
		t.Fatalf("UnblockIP: %v", err)
	}
	blocked, err = svc.IPBlocked(ctx, "203.0.113.21")
	if err != nil || blocked {
		t.Fatalf("IPBlocked after release = %v, err=%v", blocked, err)
	}
	blocks, err := svc.ListIPBlocks(ctx)
	if err != nil || len(blocks) != 1 || blocks[0].ReleasedAt == nil {
		t.Fatalf("released history = %+v, err=%v", blocks, err)
	}
}

func TestReleaseExpiredIPBlocksAndCleanupHistory(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	now := time.Now().UTC()
	rows := []struct {
		ip, blockType string
		blockedAt     time.Time
		expiresAt     *time.Time
		releasedAt    *time.Time
	}{
		{ip: "203.0.113.31", blockType: "temporary", blockedAt: now.Add(-91 * 24 * time.Hour), expiresAt: timePtr(now.Add(-91 * 24 * time.Hour))},
		{ip: "203.0.113.32", blockType: "temporary", blockedAt: now.Add(-91 * 24 * time.Hour), expiresAt: timePtr(now.Add(-91 * 24 * time.Hour)), releasedAt: timePtr(now.Add(-91 * 24 * time.Hour))},
		{ip: "203.0.113.33", blockType: "temporary", blockedAt: now.Add(-24 * time.Hour), expiresAt: timePtr(now.Add(-24 * time.Hour))},
		{ip: "203.0.113.34", blockType: "permanent", blockedAt: now.Add(-400 * 24 * time.Hour), releasedAt: timePtr(now.Add(-400 * 24 * time.Hour))},
		{ip: "203.0.113.35", blockType: "temporary", blockedAt: now.Add(-24 * time.Hour), expiresAt: timePtr(now.Add(24 * time.Hour))},
	}
	for _, row := range rows {
		if _, err := st.UsersDB.ExecContext(ctx, `INSERT INTO security_ip_blocks(ip,cidr,type,reason,blocked_at,expires_at,offense_count,auto_blocked,released_at) VALUES(?,'',?,'test',?,?,0,0,?)`, row.ip, row.blockType, row.blockedAt.Unix(), unixOrNil(row.expiresAt), unixOrNil(row.releasedAt)); err != nil {
			t.Fatalf("insert block %s: %v", row.ip, err)
		}
	}
	if _, err := svc.ReleaseExpiredIPBlocks(ctx, now); err != nil {
		t.Fatalf("ReleaseExpiredIPBlocks: %v", err)
	}
	removed, err := svc.CleanupIPBlockHistory(ctx, now, 90)
	if err != nil || removed != 2 {
		t.Fatalf("CleanupIPBlockHistory = %d, err=%v; want 2", removed, err)
	}
	var count int
	if err := st.UsersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_ip_blocks WHERE ip IN (?,?,?,?,?)`, "203.0.113.31", "203.0.113.32", "203.0.113.33", "203.0.113.34", "203.0.113.35").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("remaining block history = %d rows, want 3", count)
	}
}

func TestIPBlockCanBeExtendedMadePermanentAndBulkReleased(t *testing.T) {
	st := newFullSchemaStore(t)
	svc := NewAuthService(st)
	ctx := context.Background()
	if err := svc.BlockIP(ctx, "203.0.113.41", "", "manual", 7, "198.51.100.2", "test"); err != nil {
		t.Fatal(err)
	}
	extended, err := svc.ExtendIPBlock(ctx, "203.0.113.41", "2d", 7, "198.51.100.2", "test")
	if err != nil || extended.Type != "extended" || extended.ExpiresAt == nil || time.Until(*extended.ExpiresAt) < 47*time.Hour {
		t.Fatalf("extended block = %+v, err=%v", extended, err)
	}
	permanent, err := svc.MakeIPBlockPermanent(ctx, "203.0.113.41", 7, "198.51.100.2", "test")
	if err != nil || permanent.Type != "permanent" || permanent.ExpiresAt != nil {
		t.Fatalf("permanent block = %+v, err=%v", permanent, err)
	}
	if err := svc.BlockIP(ctx, "203.0.113.42", "", "manual", 7, "198.51.100.2", "test"); err != nil {
		t.Fatal(err)
	}
	unblocked, notFound, err := svc.UnblockIPAddresses(ctx, []string{"203.0.113.42", "203.0.113.99"}, 7, "198.51.100.2", "test")
	if err != nil || unblocked != 1 || len(notFound) != 1 || notFound[0] != "203.0.113.99" {
		t.Fatalf("bulk unblock = (%d, %v), err=%v", unblocked, notFound, err)
	}
	if _, err := parseIPBlockExtension("30s"); err == nil {
		t.Fatal("seconds duration unexpectedly accepted")
	}
	if _, err := parseIPBlockExtension("366d"); err == nil {
		t.Fatal("duration over 365 days unexpectedly accepted")
	}
}

func timePtr(value time.Time) *time.Time { return &value }

func unixOrNil(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.Unix()
}
