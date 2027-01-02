package service

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/model"
	"github.com/webappsgo/caslink/src/server/store"
)

type BreachStatus = model.BreachStatus

const (
	BreachDetected      = model.BreachDetected
	BreachInvestigating = model.BreachInvestigating
	BreachContained     = model.BreachContained
	BreachNotifying     = model.BreachNotifying
	BreachRemediated    = model.BreachRemediated
	BreachResolved      = model.BreachResolved
)

var ErrBreachNotFound = errors.New("breach not found")
var ErrBreachInvalid = errors.New("invalid breach")
var ErrBreachTransition = errors.New("invalid breach transition")

type Breach struct {
	ID              string        `json:"id"`
	Status          BreachStatus  `json:"status"`
	Severity        string        `json:"severity"`
	Type            string        `json:"type"`
	Summary         string        `json:"summary"`
	Description     string        `json:"description"`
	OccurredAt      time.Time     `json:"occurred_at"`
	DiscoveredAt    time.Time     `json:"discovered_at"`
	DetectedBy      string        `json:"detected_by"`
	DetectionMethod string        `json:"detection_method"`
	AffectedData    []string      `json:"affected_data"`
	AffectedCount   int           `json:"affected_count"`
	Compliance      []string      `json:"compliance"`
	NotifyDeadline  time.Time     `json:"notify_deadline"`
	ContainedAt     *time.Time    `json:"contained_at,omitempty"`
	NotifiedAt      *time.Time    `json:"notified_at,omitempty"`
	ResolvedAt      *time.Time    `json:"resolved_at,omitempty"`
	Containment     string        `json:"containment,omitempty"`
	RootCause       string        `json:"root_cause"`
	Remediation     string        `json:"remediation"`
	Timeline        []BreachEvent `json:"timeline"`
	CreatedAt       time.Time     `json:"created_at"`
	UpdatedAt       time.Time     `json:"updated_at"`
}

type BreachEvent struct {
	ID        string       `json:"id"`
	Event     string       `json:"event"`
	OldStatus BreachStatus `json:"old_status,omitempty"`
	NewStatus BreachStatus `json:"new_status,omitempty"`
	Details   string       `json:"details,omitempty"`
	Actor     string       `json:"actor"`
	CreatedAt time.Time    `json:"created_at"`
}

type BreachCreate struct {
	Severity        string
	Type            string
	Summary         string
	Description     string
	OccurredAt      time.Time
	DiscoveredAt    time.Time
	DetectedBy      string
	DetectionMethod string
	AffectedData    []string
	AffectedCount   int
	Compliance      config.ComplianceConfig
	Containment     string
}

type BreachNotificationCounts struct {
	Queued int `json:"queued"`
	Sent   int `json:"sent"`
	Failed int `json:"failed"`
}

type BreachService struct {
	store *store.Store
	audit *AuditService
}

func NewBreachService(st *store.Store, audit *AuditService) *BreachService {
	return &BreachService{store: st, audit: audit}
}

func (s *BreachService) Create(ctx context.Context, input BreachCreate, actorID *int64, actor, ip, userAgent string) (Breach, error) {
	if s == nil || s.store == nil || !validBreachCreate(input) {
		return Breach{}, ErrBreachInvalid
	}
	id, err := opaqueBreachID()
	if err != nil {
		return Breach{}, err
	}
	now := time.Now().UTC()
	data, _ := json.Marshal(input.AffectedData)
	compliance, _ := json.Marshal(enabledComplianceStandards(input.Compliance))
	deadline := input.DiscoveredAt.UTC().Add(breachNotificationWindow(input.Severity, input.Compliance))
	breach := Breach{ID: id, Status: BreachDetected, Severity: input.Severity, Type: input.Type, Summary: input.Summary,
		Description: input.Description, OccurredAt: input.OccurredAt.UTC(), DiscoveredAt: input.DiscoveredAt.UTC(),
		DetectedBy: actor, DetectionMethod: input.DetectionMethod, AffectedData: input.AffectedData,
		AffectedCount: input.AffectedCount, Compliance: enabledComplianceStandards(input.Compliance), NotifyDeadline: deadline,
		Containment: input.Containment, CreatedAt: now, UpdatedAt: now}
	err = s.store.Write(ctx, store.ServerRole, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO compliance_breaches
			(id,status,severity,type,summary,description,occurred_at,discovered_at,detected_by,detection_method,affected_data,affected_count,compliance,notify_deadline,containment,created_at,updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, breach.Status, input.Severity, input.Type, input.Summary, input.Description,
			breach.OccurredAt.Format(time.RFC3339Nano), breach.DiscoveredAt.Format(time.RFC3339Nano), actor, input.DetectionMethod,
			string(data), input.AffectedCount, string(compliance), deadline.Format(time.RFC3339Nano), input.Containment, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
		if err != nil {
			return err
		}
		if err := s.appendEvent(ctx, tx, id, "breach.detected", "", BreachDetected, "", actor, now); err != nil {
			return err
		}
		if s.audit != nil {
			return s.audit.RecordEventTx(ctx, tx, actorID, "admin", "compliance.breach_detected", id,
				"severity="+input.Severity+" detection_method="+input.DetectionMethod, ip, userAgent)
		}
		return nil
	})
	return breach, err
}

func enabledComplianceStandards(c config.ComplianceConfig) []string {
	var standards []string
	for _, item := range []struct {
		name    string
		enabled bool
	}{
		{"gdpr", c.GDPR}, {"ccpa", c.CCPA}, {"hipaa", c.HIPAA}, {"soc2", c.SOC2},
		{"pci_dss", c.PCIDSS}, {"iso27001", c.ISO27001}, {"fedramp", c.FedRAMP},
		{"lgpd", c.LGPD}, {"pipeda", c.PIPEDA}, {"appi", c.APPI}, {"pdpa", c.PDPA},
	} {
		if item.enabled {
			standards = append(standards, item.name)
		}
	}
	return standards
}

func breachNotificationWindow(severity string, compliance config.ComplianceConfig) time.Duration {
	window := 7 * 24 * time.Hour
	switch severity {
	case "critical":
		window = 0
	case "high":
		window = 24 * time.Hour
	case "medium":
		window = 72 * time.Hour
	}
	if (compliance.GDPR || compliance.PDPA) && 72*time.Hour < window {
		window = 72 * time.Hour
	}
	if compliance.HIPAA && 60*24*time.Hour < window {
		window = 60 * 24 * time.Hour
	}
	return window
}

func breachNotificationWindowLabel(window time.Duration) string {
	switch window {
	case 0:
		return "immediately"
	case 24 * time.Hour:
		return "24 hours"
	case 72 * time.Hour:
		return "72 hours"
	case 7 * 24 * time.Hour:
		return "7 days"
	case 60 * 24 * time.Hour:
		return "60 days"
	default:
		return window.String()
	}
}

func validBreachCreate(in BreachCreate) bool {
	if !oneOf(in.Severity, "critical", "high", "medium", "low") || !oneOf(in.DetectionMethod, "automated", "manual", "external") ||
		strings.TrimSpace(in.Type) == "" || len(in.Type) > 120 || strings.TrimSpace(in.Summary) == "" || len(in.Summary) > 500 ||
		strings.TrimSpace(in.Description) == "" || len(in.Description) > 10000 || in.AffectedCount < 0 || len(in.AffectedData) == 0 || len(in.AffectedData) > 30 || len(in.Containment) > 5000 ||
		in.OccurredAt.IsZero() || in.DiscoveredAt.IsZero() || in.OccurredAt.After(in.DiscoveredAt) {
		return false
	}
	for _, category := range in.AffectedData {
		if strings.TrimSpace(category) == "" || len(category) > 80 {
			return false
		}
	}
	return true
}

func oneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if value == choice {
			return true
		}
	}
	return false
}

func opaqueBreachID() (string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (s *BreachService) List(ctx context.Context) ([]Breach, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	var out []Breach
	err := s.store.ReadServer(queryCtx, func(q store.ReadQuerier) error {
		rows, err := q.QueryContext(queryCtx, `SELECT id,status,severity,type,summary,description,occurred_at,discovered_at,detected_by,detection_method,affected_data,affected_count,compliance,notify_deadline,containment,root_cause,remediation,contained_at,notified_at,resolved_at,created_at,updated_at FROM compliance_breaches ORDER BY discovered_at DESC,id`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			item, err := scanBreach(rows)
			if err != nil {
				return err
			}
			out = append(out, item)
		}
		return rows.Err()
	})
	return out, err
}

func (s *BreachService) Get(ctx context.Context, id string) (Breach, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	var item Breach
	err := s.store.ReadServer(queryCtx, func(q store.ReadQuerier) error {
		row := q.QueryRowContext(queryCtx, `SELECT id,status,severity,type,summary,description,occurred_at,discovered_at,detected_by,detection_method,affected_data,affected_count,compliance,notify_deadline,containment,root_cause,remediation,contained_at,notified_at,resolved_at,created_at,updated_at FROM compliance_breaches WHERE id=?`, id)
		var err error
		item, err = scanBreach(row)
		return err
	})
	cancelQuery()
	if errors.Is(err, sql.ErrNoRows) {
		return Breach{}, ErrBreachNotFound
	}
	if err != nil {
		return Breach{}, err
	}
	item.Timeline, err = s.Timeline(ctx, id)
	return item, err
}

type breachScanner interface{ Scan(...any) error }

func scanBreach(row breachScanner) (Breach, error) {
	var b Breach
	var status, occurred, discovered, data, compliance, deadline, created, updated string
	var contained, notified, resolved sql.NullString
	err := row.Scan(&b.ID, &status, &b.Severity, &b.Type, &b.Summary, &b.Description, &occurred, &discovered, &b.DetectedBy, &b.DetectionMethod, &data, &b.AffectedCount, &compliance, &deadline, &b.Containment, &b.RootCause, &b.Remediation, &contained, &notified, &resolved, &created, &updated)
	if err != nil {
		return b, err
	}
	b.Status = BreachStatus(status)
	if err = json.Unmarshal([]byte(data), &b.AffectedData); err != nil {
		return b, fmt.Errorf("decode breach categories: %w", err)
	}
	if err = json.Unmarshal([]byte(compliance), &b.Compliance); err != nil {
		return b, fmt.Errorf("decode breach compliance standards: %w", err)
	}
	for raw, target := range map[string]*time.Time{occurred: &b.OccurredAt, discovered: &b.DiscoveredAt, created: &b.CreatedAt, updated: &b.UpdatedAt} {
		*target, err = time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return b, err
		}
	}
	if deadline != "" {
		b.NotifyDeadline, err = time.Parse(time.RFC3339Nano, deadline)
		if err != nil {
			return b, err
		}
	} else {
		b.NotifyDeadline = b.DiscoveredAt.Add(breachNotificationWindow(b.Severity, config.ComplianceConfig{}))
	}
	for raw, target := range map[sql.NullString]**time.Time{contained: &b.ContainedAt, notified: &b.NotifiedAt, resolved: &b.ResolvedAt} {
		if raw.Valid {
			parsed, e := time.Parse(time.RFC3339Nano, raw.String)
			if e != nil {
				return b, e
			}
			*target = &parsed
		}
	}
	return b, nil
}

func (s *BreachService) Update(ctx context.Context, id string, status *BreachStatus, containment, rootCause, remediation *string, actorID *int64, actor, ip, userAgent string) (Breach, error) {
	err := s.store.Write(ctx, store.ServerRole, func(tx *sql.Tx) error {
		var old string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM compliance_breaches WHERE id=?`, id).Scan(&old); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrBreachNotFound
			}
			return err
		}
		oldStatus := BreachStatus(old)
		next := oldStatus
		if status != nil {
			next = *status
			if !validBreachStatus(next) || breachStatusOrder(next) < breachStatusOrder(oldStatus) {
				return ErrBreachTransition
			}
		}
		now := time.Now().UTC()
		stamp := now.Format(time.RFC3339Nano)
		if textTooLong(containment, 4000) || textTooLong(rootCause, 4000) || textTooLong(remediation, 4000) || oldStatus == BreachResolved && (rootCause != nil || remediation != nil) {
			return ErrBreachInvalid
		}
		if _, err := tx.ExecContext(ctx, `UPDATE compliance_breaches SET containment=COALESCE(?,containment),root_cause=COALESCE(?,root_cause),remediation=COALESCE(?,remediation),status=?,updated_at=? WHERE id=?`, containment, rootCause, remediation, next, stamp, id); err != nil {
			return err
		}
		if next != oldStatus {
			if next == BreachContained {
				_, _ = tx.ExecContext(ctx, `UPDATE compliance_breaches SET contained_at=? WHERE id=?`, stamp, id)
			}
			if next == BreachNotifying {
				_, _ = tx.ExecContext(ctx, `UPDATE compliance_breaches SET notified_at=? WHERE id=?`, stamp, id)
			}
			if next == BreachResolved {
				_, _ = tx.ExecContext(ctx, `UPDATE compliance_breaches SET resolved_at=? WHERE id=?`, stamp, id)
			}
			if err := s.appendEvent(ctx, tx, id, "breach.status_changed", oldStatus, next, "", actor, now); err != nil {
				return err
			}
			if s.audit != nil {
				if err := s.audit.RecordEventTx(ctx, tx, actorID, "admin", "compliance.breach_status_changed", id, "status="+string(oldStatus)+"->"+string(next), ip, userAgent); err != nil {
					return err
				}
			}
		}
		if containment != nil {
			if err := s.appendEvent(ctx, tx, id, "breach.containment_updated", oldStatus, next, "Containment notes updated", actor, now); err != nil {
				return err
			}
		}
		if rootCause != nil || remediation != nil {
			if err := s.appendEvent(ctx, tx, id, "breach.investigation_notes_updated", oldStatus, next, "Investigation notes updated", actor, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Breach{}, err
	}
	return s.Get(ctx, id)
}

func textTooLong(value *string, max int) bool { return value != nil && len(*value) > max }

func validBreachStatus(v BreachStatus) bool {
	return v == BreachDetected || v == BreachInvestigating || v == BreachContained || v == BreachNotifying || v == BreachRemediated || v == BreachResolved
}
func breachStatusOrder(v BreachStatus) int {
	switch v {
	case BreachDetected:
		return 0
	case BreachInvestigating:
		return 1
	case BreachContained:
		return 2
	case BreachNotifying:
		return 3
	case BreachRemediated:
		return 4
	case BreachResolved:
		return 5
	}
	return -1
}

func (s *BreachService) appendEvent(ctx context.Context, tx *sql.Tx, breachID, event string, old, next BreachStatus, details, actor string, at time.Time) error {
	id, err := opaqueBreachID()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO compliance_breach_events(id,breach_id,event,old_status,new_status,details,actor,created_at) VALUES(?,?,?,?,?,?,?,?)`, id, breachID, event, old, next, details, actor, at.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *BreachService) Timeline(ctx context.Context, id string) ([]BreachEvent, error) {
	queryCtx, cancelQuery := context.WithTimeout(ctx, 5*time.Second)
	defer cancelQuery()
	var events []BreachEvent
	err := s.store.ReadServer(queryCtx, func(q store.ReadQuerier) error {
		rows, err := q.QueryContext(queryCtx, `SELECT id,event,old_status,new_status,details,actor,created_at FROM compliance_breach_events WHERE breach_id=? ORDER BY created_at,id`, id)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var e BreachEvent
			var old, next, created string
			if err := rows.Scan(&e.ID, &e.Event, &old, &next, &e.Details, &e.Actor, &created); err != nil {
				return err
			}
			e.OldStatus = BreachStatus(old)
			e.NewStatus = BreachStatus(next)
			e.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
			if err != nil {
				return err
			}
			events = append(events, e)
		}
		return rows.Err()
	})
	return events, err
}

func (s *BreachService) Affected(ctx context.Context, id string) (int, []string, BreachNotificationCounts, error) {
	b, err := s.Get(ctx, id)
	if err != nil {
		return 0, nil, BreachNotificationCounts{}, err
	}
	counts := BreachNotificationCounts{}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 2*time.Minute)
	err = s.store.ReadServer(queryCtx, func(q store.ReadQuerier) error {
		return q.QueryRowContext(queryCtx, `SELECT COALESCE(SUM(CASE WHEN status='queued' THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN status='sent' THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END),0) FROM breach_notifications WHERE breach_id=?`, id).Scan(&counts.Queued, &counts.Sent, &counts.Failed)
	})
	cancelQuery()
	return b.AffectedCount, b.AffectedData, counts, err
}

// QueueRecipients snapshots active accounts once per breach; identities stay in the worker-only table.
func (s *BreachService) QueueRecipients(ctx context.Context, id string) (int, error) {
	if _, err := s.Get(ctx, id); err != nil {
		return 0, err
	}
	added := 0
	var recipients []int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, time.Minute)
	err := s.store.ReadUsers(queryCtx, func(q store.ReadQuerier) error {
		rows, err := q.QueryContext(queryCtx, `SELECT id FROM users WHERE suspended=0 AND ((use_account_email=1 AND email_verified=1 AND COALESCE(email,'')<>'') OR (use_account_email=0 AND notification_email_verified=1 AND COALESCE(notification_email,'')<>''))`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return err
			}
			recipients = append(recipients, id)
		}
		return rows.Err()
	})
	cancelQuery()
	if err != nil {
		return 0, err
	}
	err = s.store.Write(ctx, store.ServerRole, func(tx *sql.Tx) error {
		stamp := time.Now().UTC().Format(time.RFC3339Nano)
		for _, userID := range recipients {
			result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO breach_notifications(breach_id,user_id,status,queued_at) VALUES(?,?,'queued',?)`, id, userID, stamp)
			if err != nil {
				return err
			}
			n, err := result.RowsAffected()
			if err != nil {
				return err
			}
			added += int(n)
		}
		return nil
	})
	return added, err
}

// ProcessQueuedNotifications sends the immutable recipient snapshot and stores only delivery state.
func (s *BreachService) ProcessQueuedNotifications(ctx context.Context, id string, send func(email, username string, breach Breach) error) (BreachNotificationCounts, error) {
	if send == nil {
		return BreachNotificationCounts{}, errors.New("breach notification sender is unavailable")
	}
	breach, err := s.Get(ctx, id)
	if err != nil {
		return BreachNotificationCounts{}, err
	}
	var recipients []int64
	queryCtx, cancelQuery := context.WithTimeout(ctx, time.Minute)
	err = s.store.ReadServer(queryCtx, func(q store.ReadQuerier) error {
		rows, err := q.QueryContext(queryCtx, `SELECT user_id FROM breach_notifications WHERE breach_id=? AND status='queued' ORDER BY queued_at,user_id`, id)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var userID int64
			if err := rows.Scan(&userID); err != nil {
				return err
			}
			recipients = append(recipients, userID)
		}
		return rows.Err()
	})
	cancelQuery()
	if err != nil {
		return BreachNotificationCounts{}, err
	}
	for _, userID := range recipients {
		var username, email string
		lookupCtx, cancelLookup := context.WithTimeout(ctx, 5*time.Second)
		lookupErr := s.store.ReadUsers(lookupCtx, func(q store.ReadQuerier) error {
			return q.QueryRowContext(lookupCtx, `SELECT username,CASE WHEN use_account_email=1 AND email_verified=1 THEN email WHEN use_account_email=0 AND notification_email_verified=1 THEN notification_email ELSE '' END FROM users WHERE id=? AND suspended=0`, userID).Scan(&username, &email)
		})
		cancelLookup()
		if lookupErr == nil && strings.TrimSpace(email) == "" {
			lookupErr = errors.New("no verified delivery address")
		}
		if lookupErr == nil {
			lookupErr = send(email, username, breach)
		}
		status, sentAt, safeError := "sent", any(time.Now().UTC().Format(time.RFC3339Nano)), ""
		if lookupErr != nil {
			status, sentAt, safeError = "failed", nil, "delivery_failed"
		}
		if err := s.store.Write(ctx, store.ServerRole, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE breach_notifications SET status=?,sent_at=?,error=? WHERE breach_id=? AND user_id=? AND status='queued'`, status, sentAt, safeError, id, userID)
			return err
		}); err != nil {
			return BreachNotificationCounts{}, err
		}
	}
	return s.NotificationCounts(ctx, id)
}

func (s *BreachService) NotificationCounts(ctx context.Context, id string) (BreachNotificationCounts, error) {
	var c BreachNotificationCounts
	queryCtx, cancelQuery := context.WithTimeout(ctx, 2*time.Minute)
	defer cancelQuery()
	err := s.store.ReadServer(queryCtx, func(q store.ReadQuerier) error {
		return q.QueryRowContext(queryCtx, `SELECT COALESCE(SUM(CASE WHEN status='queued' THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN status='sent' THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END),0) FROM breach_notifications WHERE breach_id=?`, id).Scan(&c.Queued, &c.Sent, &c.Failed)
	})
	return c, err
}
