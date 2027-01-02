package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/caslink/src/notify"
	"github.com/webappsgo/caslink/src/server/store"
)

type IPBlock struct {
	ID           int64      `json:"id"`
	IP           string     `json:"ip"`
	CIDR         string     `json:"cidr,omitempty"`
	Type         string     `json:"type"`
	Reason       string     `json:"reason"`
	BlockedAt    time.Time  `json:"blocked_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	ReleasedAt   *time.Time `json:"released_at,omitempty"`
	OffenseCount int        `json:"offense_count"`
	AutoBlocked  bool       `json:"auto_blocked"`
	BlockedBy    string     `json:"blocked_by,omitempty"`
}

var ErrIPBlockAlreadyActive = errors.New("IP address or range is already blocked")

func (s *AuthService) execIPSecurityWrite(ctx context.Context, timeout time.Duration, query string, args ...any) (sql.Result, error) {
	if writer, ok := s.store.UsersDB.(interface {
		ExecContextWithTimeout(context.Context, time.Duration, string, ...any) (sql.Result, error)
	}); ok {
		return writer.ExecContextWithTimeout(ctx, timeout, query, args...)
	}
	var result sql.Result
	writeCtx, cancelWrite := context.WithTimeout(ctx, timeout)
	defer cancelWrite()
	err := s.store.WriteWithTimeout(writeCtx, store.UsersRole, timeout, func(tx *sql.Tx) error {
		var err error
		result, err = tx.ExecContext(writeCtx, query, args...)
		return err
	})
	return result, err
}

func (s *AuthService) IPBlocked(ctx context.Context, rawIP string) (bool, error) {
	allowlisted, err := s.IsAllowlistedIP(ctx, rawIP)
	if err != nil || allowlisted {
		return false, err
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return false, nil
	}
	addr = addr.Unmap()
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT ip,cidr,expires_at FROM security_ip_blocks WHERE released_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, time.Now().UTC().Unix())
	if err != nil {
		return false, fmt.Errorf("load IP blocks: %w", err)
	}
	blocked := false
	for rows.Next() {
		var ip, cidr string
		var expires sql.NullInt64
		if err := rows.Scan(&ip, &cidr, &expires); err != nil {
			return false, errors.Join(err, rows.Close())
		}
		if a, e := netip.ParseAddr(ip); e == nil && a.Unmap() == addr {
			blocked = true
			break
		}
		if p, e := netip.ParsePrefix(cidr); e == nil && p.Contains(addr) {
			blocked = true
			break
		}
	}
	if err := rows.Err(); err != nil {
		return false, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return false, fmt.Errorf("close IP block rows: %w", err)
	}
	return blocked, nil
}

func (s *AuthService) RecordIPAuthenticationFailure(ctx context.Context, rawIP, agent string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return nil
	}
	ip := addr.Unmap().String()
	allowlisted, err := s.IsAllowlistedIP(ctx, ip)
	if err != nil || allowlisted {
		return err
	}
	if value, ok, e := s.store.GetConfigValue("security.ip_block.enabled"); e != nil {
		return e
	} else if ok && strings.EqualFold(value, "false") {
		return nil
	}
	now := time.Now().UTC()
	if _, err = s.execIPSecurityWrite(ctx, 10*time.Second, `INSERT INTO security_ip_auth_failures(ip,failed_at) VALUES(?,?)`, ip, now.Unix()); err != nil {
		return err
	}
	if _, err = s.execIPSecurityWrite(ctx, 10*time.Second, `DELETE FROM security_ip_auth_failures WHERE ip=? AND failed_at<?`, ip, now.Add(-5*time.Minute).Unix()); err != nil {
		return err
	}
	var attempts int
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx, `SELECT COUNT(*) FROM security_ip_auth_failures WHERE ip=? AND failed_at>=?`, ip, now.Add(-5*time.Minute).Unix()).Scan(&attempts)
	cancelQuery()
	if err != nil {
		return err
	}
	if attempts < 10 {
		return nil
	}
	var active int
	queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx, `SELECT COUNT(*) FROM security_ip_blocks WHERE ip=? AND released_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, ip, now.Unix()).Scan(&active)
	cancelQuery()
	if err != nil {
		return err
	}
	if active > 0 {
		return nil
	}
	var offenses int
	queryCtx, cancelQuery = context.WithTimeout(ctx, 5*time.Second)
	err = s.store.UsersDB.QueryRowContext(queryCtx, `SELECT COUNT(*) FROM security_ip_blocks WHERE ip=? AND blocked_at>=? AND auto_blocked=1`, ip, now.Add(-7*24*time.Hour).Unix()).Scan(&offenses)
	cancelQuery()
	if err != nil {
		return err
	}
	offenses++
	duration := time.Hour
	blockType := "temporary"
	if value, ok, e := s.store.GetConfigValue("security.ip_block.first_duration"); e != nil {
		return e
	} else if ok {
		if parsed, parseErr := time.ParseDuration(value); parseErr == nil && parsed > 0 {
			duration = parsed
		}
	}
	escalation := true
	if value, ok, e := s.store.GetConfigValue("security.ip_block.escalation"); e != nil {
		return e
	} else if ok && strings.EqualFold(value, "false") {
		escalation = false
	}
	if escalation {
		switch {
		case offenses >= 4:
			duration = 7 * 24 * time.Hour
			blockType = "extended"
		case offenses == 3:
			duration = 24 * time.Hour
			blockType = "extended"
		case offenses == 2:
			duration = 4 * time.Hour
			blockType = "extended"
		}
	}
	if value, ok, e := s.store.GetConfigValue("security.ip_block.max_duration"); e != nil {
		return e
	} else if ok {
		if max, parseErr := time.ParseDuration(value); parseErr == nil && max > 0 && duration > max {
			duration = max
		}
	}
	expires := now.Add(duration).Unix()
	if _, err = s.execIPSecurityWrite(ctx, 10*time.Second, `INSERT INTO security_ip_blocks(ip,type,reason,blocked_at,expires_at,offense_count,auto_blocked) VALUES(?,?,?,?,?,?,1)`, ip, blockType, "brute_force", now.Unix(), expires, offenses); err != nil {
		return err
	}
	if err = NewAuditService(s.store).RecordEvent(ctx, nil, "system", "security.ip_blocked", ip, fmt.Sprintf("reason=brute_force duration=%s offense=%d auto=true", duration, offenses), ip, agent); err != nil {
		return err
	}
	if offenses >= 4 {
		if err := NewAuditService(s.store).RecordEvent(ctx, nil, "system", "security.breach_detected", ip, "type=repeat_ip_offender severity=high", ip, agent); err != nil {
			return err
		}
		if s.webhooks != nil {
			return s.webhooks.Dispatch(ctx, "admin", notify.WebhookEvent{
				Event:     "security.breach_detected",
				Subject:   "Repeated IP offense blocked",
				Body:      fmt.Sprintf("IP %s triggered offense %d and was blocked for %s.", ip, offenses, duration),
				Severity:  "critical",
				Timestamp: now,
			})
		}
	}
	return nil
}

func (s *AuthService) ListIPBlocks(ctx context.Context) ([]IPBlock, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	rows, err := s.store.UsersDB.QueryContext(queryCtx, `SELECT id,ip,cidr,type,reason,blocked_at,expires_at,released_at,offense_count,auto_blocked,blocked_by FROM security_ip_blocks ORDER BY blocked_at DESC`)
	if err != nil {
		return nil, err
	}
	result := []IPBlock{}
	for rows.Next() {
		var b IPBlock
		var blocked int64
		var expires, released sql.NullInt64
		var auto int
		if err := rows.Scan(&b.ID, &b.IP, &b.CIDR, &b.Type, &b.Reason, &blocked, &expires, &released, &b.OffenseCount, &auto, &b.BlockedBy); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		b.BlockedAt = time.Unix(blocked, 0).UTC()
		b.AutoBlocked = auto != 0
		if expires.Valid {
			t := time.Unix(expires.Int64, 0).UTC()
			b.ExpiresAt = &t
		}
		if released.Valid {
			t := time.Unix(released.Int64, 0).UTC()
			b.ReleasedAt = &t
		}
		result = append(result, b)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close IP block rows: %w", err)
	}
	return result, nil
}

func (s *AuthService) GetIPBlock(ctx context.Context, address string) (IPBlock, error) {
	address = strings.ReplaceAll(address, "_", "/")
	if prefix, err := netip.ParsePrefix(address); err == nil {
		address = prefix.Masked().String()
	} else if addr, err := netip.ParseAddr(address); err == nil {
		address = addr.Unmap().String()
	}
	var b IPBlock
	var blocked int64
	var expires, released sql.NullInt64
	var auto int
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT id,ip,cidr,type,reason,blocked_at,expires_at,released_at,offense_count,auto_blocked,blocked_by FROM security_ip_blocks WHERE ip=? OR cidr=? ORDER BY blocked_at DESC LIMIT 1`, address, address).Scan(&b.ID, &b.IP, &b.CIDR, &b.Type, &b.Reason, &blocked, &expires, &released, &b.OffenseCount, &auto, &b.BlockedBy)
	cancelQuery()
	if err != nil {
		return b, err
	}
	b.BlockedAt = time.Unix(blocked, 0).UTC()
	b.AutoBlocked = auto != 0
	if expires.Valid {
		v := time.Unix(expires.Int64, 0).UTC()
		b.ExpiresAt = &v
	}
	if released.Valid {
		v := time.Unix(released.Int64, 0).UTC()
		b.ReleasedAt = &v
	}
	return b, nil
}

func (s *AuthService) PurgeExpiredIPBlocks(ctx context.Context) (int64, error) {
	result, err := s.execIPSecurityWrite(ctx, 60*time.Second, `DELETE FROM security_ip_blocks WHERE type='temporary' AND released_at IS NULL AND expires_at IS NOT NULL AND expires_at<=?`, time.Now().UTC().Unix())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *AuthService) ReleaseExpiredIPBlocks(ctx context.Context, now time.Time) (int64, error) {
	result, err := s.execIPSecurityWrite(ctx, 60*time.Second, `UPDATE security_ip_blocks SET released_at=expires_at WHERE released_at IS NULL AND expires_at IS NOT NULL AND expires_at<=?`, now.UTC().Unix())
	if err != nil {
		return 0, fmt.Errorf("release expired IP blocks: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count released IP blocks: %w", err)
	}
	return count, nil
}

func (s *AuthService) CleanupIPBlockHistory(ctx context.Context, now time.Time, retentionDays int) (int64, error) {
	if retentionDays < 1 || retentionDays > 3650 {
		return 0, fmt.Errorf("IP block history retention must be between 1 and 3650 days")
	}
	cutoff := now.UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour).Unix()
	result, err := s.execIPSecurityWrite(ctx, 60*time.Second, `DELETE FROM security_ip_blocks WHERE type<>'permanent' AND ((released_at IS NOT NULL AND released_at<=?) OR (released_at IS NULL AND expires_at IS NOT NULL AND expires_at<=?))`, cutoff, cutoff)
	if err != nil {
		return 0, fmt.Errorf("clean up IP block history: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count cleaned IP block history: %w", err)
	}
	return count, nil
}

func (s *AuthService) UnblockIPByAddress(ctx context.Context, address string, adminID int64, ip, agent string) error {
	var id int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT id FROM security_ip_blocks WHERE released_at IS NULL AND (ip=? OR cidr=?) ORDER BY blocked_at DESC LIMIT 1`, address, address).Scan(&id)
	cancelQuery()
	if err != nil {
		return err
	}
	return s.UnblockIP(ctx, id, adminID, ip, agent)
}

func (s *AuthService) UnblockIP(ctx context.Context, id, adminID int64, ip, agent string) error {
	var address, cidr string
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT ip,cidr FROM security_ip_blocks WHERE id=?`, id).Scan(&address, &cidr)
	cancelQuery()
	if err != nil {
		return err
	}
	if address == "" {
		address = cidr
	}
	result, err := s.execIPSecurityWrite(ctx, 10*time.Second, `UPDATE security_ip_blocks SET released_at=? WHERE id=? AND released_at IS NULL`, time.Now().UTC().Unix(), id)
	if err != nil {
		return err
	}
	if affected, err := result.RowsAffected(); err != nil {
		return err
	} else if affected == 0 {
		return sql.ErrNoRows
	}
	return NewAuditService(s.store).RecordEvent(ctx, &adminID, "admin", "security.ip_unblocked", address, "unblocked_by=admin", ip, agent)
}

func (s *AuthService) ExtendIPBlock(ctx context.Context, address, duration string, adminID int64, ip, agent string) (IPBlock, error) {
	delta, err := parseIPBlockExtension(duration)
	if err != nil {
		return IPBlock{}, fmt.Errorf("invalid IP block extension duration")
	}
	address = strings.ReplaceAll(address, "_", "/")
	block, err := s.GetIPBlock(ctx, address)
	if err != nil {
		return IPBlock{}, err
	}
	if block.ReleasedAt != nil {
		return IPBlock{}, sql.ErrNoRows
	}
	now := time.Now().UTC()
	base := now
	if block.ExpiresAt != nil && block.ExpiresAt.After(base) {
		base = *block.ExpiresAt
	}
	expires := base.Add(delta)
	result, err := s.execIPSecurityWrite(ctx, 10*time.Second, `UPDATE security_ip_blocks SET type='extended',expires_at=? WHERE id=? AND released_at IS NULL`, expires.Unix(), block.ID)
	if err != nil {
		return IPBlock{}, err
	}
	if changed, err := result.RowsAffected(); err != nil || changed == 0 {
		if err != nil {
			return IPBlock{}, err
		}
		return IPBlock{}, sql.ErrNoRows
	}
	block.Type = "extended"
	block.ExpiresAt = &expires
	if err := NewAuditService(s.store).RecordEvent(ctx, &adminID, "admin", "security.ip_block_extended", address, "new_expiry="+expires.Format(time.RFC3339), ip, agent); err != nil {
		return IPBlock{}, err
	}
	return block, nil
}

func parseIPBlockExtension(value string) (time.Duration, error) {
	if len(value) < 2 {
		return 0, fmt.Errorf("invalid duration")
	}
	unit := value[len(value)-1]
	amount, err := strconv.ParseInt(value[:len(value)-1], 10, 32)
	if err != nil || amount <= 0 {
		return 0, fmt.Errorf("invalid duration")
	}
	var multiplier time.Duration
	switch unit {
	case 'm':
		multiplier = time.Minute
	case 'h':
		multiplier = time.Hour
	case 'd':
		multiplier = 24 * time.Hour
	default:
		return 0, fmt.Errorf("invalid duration unit")
	}
	if amount > int64((365*24*time.Hour)/multiplier) {
		return 0, fmt.Errorf("duration exceeds maximum")
	}
	delta := time.Duration(amount) * multiplier
	if delta < time.Minute {
		return 0, fmt.Errorf("duration is too short")
	}
	return delta, nil
}

func (s *AuthService) MakeIPBlockPermanent(ctx context.Context, address string, adminID int64, ip, agent string) (IPBlock, error) {
	address = strings.ReplaceAll(address, "_", "/")
	block, err := s.GetIPBlock(ctx, address)
	if err != nil {
		return IPBlock{}, err
	}
	if block.ReleasedAt != nil {
		return IPBlock{}, sql.ErrNoRows
	}
	result, err := s.execIPSecurityWrite(ctx, 10*time.Second, `UPDATE security_ip_blocks SET type='permanent',expires_at=NULL WHERE id=? AND released_at IS NULL`, block.ID)
	if err != nil {
		return IPBlock{}, err
	}
	if changed, err := result.RowsAffected(); err != nil || changed == 0 {
		if err != nil {
			return IPBlock{}, err
		}
		return IPBlock{}, sql.ErrNoRows
	}
	block.Type = "permanent"
	block.ExpiresAt = nil
	if err := NewAuditService(s.store).RecordEvent(ctx, &adminID, "admin", "security.ip_block_extended", address, "new_expiry=never", ip, agent); err != nil {
		return IPBlock{}, err
	}
	return block, nil
}

func (s *AuthService) UnblockIPAddresses(ctx context.Context, addresses []string, adminID int64, ip, agent string) (int, []string, error) {
	unblocked := 0
	notFound := make([]string, 0)
	for _, address := range addresses {
		address = strings.TrimSpace(strings.ReplaceAll(address, "_", "/"))
		if address == "" {
			return unblocked, notFound, fmt.Errorf("empty IP block address")
		}
		err := s.UnblockIPByAddress(ctx, address, adminID, ip, agent)
		if errors.Is(err, sql.ErrNoRows) {
			notFound = append(notFound, address)
			continue
		}
		if err != nil {
			return unblocked, notFound, err
		}
		unblocked++
	}
	return unblocked, notFound, nil
}

func (s *AuthService) BlockIP(ctx context.Context, ip, cidr, reason string, adminID int64, actorIP, agent string) error {
	return s.BlockIPForDuration(ctx, ip, cidr, reason, "", adminID, actorIP, agent)
}

func (s *AuthService) BlockIPForDuration(ctx context.Context, ip, cidr, reason, duration string, adminID int64, actorIP, agent string) error {
	ip = strings.TrimSpace(ip)
	cidr = strings.TrimSpace(cidr)
	if utf8.RuneCountInString(reason) > 500 || (ip == "" && cidr == "") || (ip != "" && cidr != "") {
		return fmt.Errorf("invalid IP block input")
	}
	var expires any
	blockType := "permanent"
	if duration != "" {
		delta, err := parseIPBlockExtension(duration)
		if err != nil {
			return fmt.Errorf("invalid IP block duration")
		}
		expires = time.Now().UTC().Add(delta).Unix()
		blockType = "temporary"
	}
	if cidr == "" {
		a, err := netip.ParseAddr(ip)
		if err == nil {
			ip = a.Unmap().String()
		} else {
			prefix, prefixErr := netip.ParsePrefix(ip)
			if prefixErr != nil {
				return fmt.Errorf("invalid IP address or CIDR")
			}
			cidr = prefix.Masked().String()
			ip = ""
		}
	} else {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return fmt.Errorf("invalid IP range")
		}
		cidr = p.Masked().String()
		ip = ""
	}
	var active int
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	err := s.store.UsersDB.QueryRowContext(queryCtx, `SELECT COUNT(*) FROM security_ip_blocks WHERE released_at IS NULL AND (expires_at IS NULL OR expires_at>?) AND ((?<>'' AND ip=?) OR (?<>'' AND cidr=?))`, time.Now().UTC().Unix(), ip, ip, cidr, cidr).Scan(&active)
	cancelQuery()
	if err != nil {
		return err
	}
	if active > 0 {
		return ErrIPBlockAlreadyActive
	}
	if _, err := s.execIPSecurityWrite(ctx, 10*time.Second, `INSERT INTO security_ip_blocks(ip,cidr,type,reason,blocked_at,expires_at,offense_count,auto_blocked,blocked_by) VALUES(?,?,?,?,?,?,0,0,?)`, ip, cidr, blockType, reason, time.Now().UTC().Unix(), expires, strconv.FormatInt(adminID, 10)); err != nil {
		return err
	}
	target := ip
	if target == "" {
		target = cidr
	}
	return NewAuditService(s.store).RecordEvent(ctx, &adminID, "admin", "security.ip_blocked", target, fmt.Sprintf("reason=%s auto=false", reason), actorIP, agent)
}
