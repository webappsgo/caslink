package handler

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	commonformat "github.com/webappsgo/caslink/src/common/format"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
)

type breachAuthorityReport struct {
	BreachID           string                           `json:"breach_id"`
	Standard           string                           `json:"standard"`
	GeneratedAt        time.Time                        `json:"generated_at"`
	Severity           string                           `json:"severity"`
	Type               string                           `json:"type"`
	Summary            string                           `json:"summary"`
	Description        string                           `json:"description"`
	OccurredAt         time.Time                        `json:"occurred_at"`
	DiscoveredAt       time.Time                        `json:"discovered_at"`
	NotifyDeadline     time.Time                        `json:"notify_deadline"`
	AffectedCount      int                              `json:"affected_count"`
	AffectedData       []string                         `json:"affected_data"`
	Containment        string                           `json:"containment"`
	RootCause          string                           `json:"root_cause"`
	Remediation        string                           `json:"remediation"`
	NotificationCounts service.BreachNotificationCounts `json:"notification_counts"`
	Timeline           []breachAuthorityTimelineEvent   `json:"timeline"`
}

type breachAuthorityTimelineEvent struct {
	Event     string               `json:"event"`
	OldStatus service.BreachStatus `json:"old_status,omitempty"`
	NewStatus service.BreachStatus `json:"new_status,omitempty"`
	CreatedAt time.Time            `json:"created_at"`
}

type breachUserIdentity struct {
	Username          string
	Email             string
	NotificationEmail string
}

var breachReportEmailPattern = regexp.MustCompile(`(?i)[A-Z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+`)

func (h *AdminHandler) AdminComplianceBreachReport(w http.ResponseWriter, r *http.Request) {
	h.serveComplianceBreachAuthorityReport(w, r, false)
}

func (h *AdminHandler) serveComplianceBreachAuthorityReport(w http.ResponseWriter, r *http.Request, api bool) {
	invalid := func(status int, code, message string) {
		if api {
			jsonAdminErr(w, status, code, message)
			return
		}
		http.Error(w, message, status)
	}
	standard := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("authority")))
	if !enabledBreachAuthority(h.cfg.Server.Compliance, standard) {
		invalid(http.StatusUnprocessableEntity, "AUTHORITY_NOT_ENABLED", "Authority is not enabled")
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "md" {
		invalid(http.StatusUnprocessableEntity, "INVALID_FORMAT", "Format must be json or md")
		return
	}
	if h.breachService == nil || h.store == nil {
		invalid(http.StatusInternalServerError, "BREACH_REPORT_FAILED", "Unable to generate authority report")
		return
	}
	breachID := chi.URLParam(r, "breach_id")
	item, err := h.breachService.Get(r.Context(), breachID)
	if err != nil {
		if errors.Is(err, service.ErrBreachNotFound) {
			invalid(http.StatusNotFound, "NOT_FOUND", "Breach not found")
		} else {
			invalid(http.StatusInternalServerError, "BREACH_REPORT_FAILED", "Unable to load breach")
		}
		return
	}
	count, categories, notifications, err := h.breachService.Affected(r.Context(), breachID)
	if err != nil {
		invalid(http.StatusInternalServerError, "BREACH_REPORT_FAILED", "Unable to load breach aggregates")
		return
	}
	identities, err := loadBreachReportUserIdentities(r.Context(), h.store)
	if err != nil {
		invalid(http.StatusInternalServerError, "BREACH_REPORT_FAILED", "Unable to redact report identities")
		return
	}
	timeline := make([]breachAuthorityTimelineEvent, 0, len(item.Timeline))
	for _, event := range item.Timeline {
		timeline = append(timeline, breachAuthorityTimelineEvent{Event: redactBreachReportText(event.Event, identities), OldStatus: event.OldStatus, NewStatus: event.NewStatus, CreatedAt: event.CreatedAt})
	}
	report := breachAuthorityReport{
		BreachID: item.ID, Standard: standard, GeneratedAt: time.Now().UTC(), Severity: item.Severity,
		Type: redactBreachReportText(item.Type, identities), Summary: redactBreachReportText(item.Summary, identities),
		Description: redactBreachReportText(item.Description, identities), OccurredAt: item.OccurredAt,
		DiscoveredAt: item.DiscoveredAt, NotifyDeadline: item.NotifyDeadline, AffectedCount: count,
		AffectedData: append([]string(nil), categories...), Containment: redactBreachReportText(item.Containment, identities),
		RootCause: redactBreachReportText(item.RootCause, identities), Remediation: redactBreachReportText(item.Remediation, identities), NotificationCounts: notifications, Timeline: timeline,
	}
	if h.auditService != nil {
		if err := h.auditService.RecordEvent(r.Context(), adminActorID(r), "admin", "compliance.breach_report_generated", breachID, "standard="+standard+" format="+format, realClientIP(r), r.UserAgent()); err != nil {
			invalid(http.StatusInternalServerError, "BREACH_REPORT_FAILED", "Unable to record report generation")
			return
		}
	}
	var output []byte
	if format == "json" {
		var encoded bytes.Buffer
		err = jsonutil.Write(&encoded, report)
		output = encoded.Bytes()
	} else {
		output = []byte(jsonutil.SanitizeText(string(renderBreachAuthorityMarkdown(r, i18n.LangFromContext(r.Context()), report)), ""))
	}
	if err != nil {
		invalid(http.StatusInternalServerError, "BREACH_REPORT_FAILED", "Unable to encode authority report")
		return
	}
	contentType, extension := "application/json; charset=utf-8", "json"
	if format == "md" {
		contentType, extension = "text/markdown; charset=utf-8", "md"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="breach-`+breachID+`-`+standard+`.`+extension+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(output)
}

func enabledBreachAuthority(c config.ComplianceConfig, standard string) bool {
	switch standard {
	case "gdpr":
		return c.GDPR
	case "ccpa":
		return c.CCPA
	case "hipaa":
		return c.HIPAA
	case "soc2":
		return c.SOC2
	case "pci_dss":
		return c.PCIDSS
	case "iso27001":
		return c.ISO27001
	case "fedramp":
		return c.FedRAMP
	case "lgpd":
		return c.LGPD
	case "pipeda":
		return c.PIPEDA
	case "appi":
		return c.APPI
	case "pdpa":
		return c.PDPA
	default:
		return false
	}
}

func loadBreachReportUserIdentities(ctx context.Context, st *store.Store) ([]breachUserIdentity, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var identities []breachUserIdentity
	err := st.ReadUsers(ctx, func(q store.ReadQuerier) error {
		rows, err := q.QueryContext(ctx, `SELECT username,email,notification_email FROM users`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var identity breachUserIdentity
			var email, notificationEmail sql.NullString
			if err := rows.Scan(&identity.Username, &email, &notificationEmail); err != nil {
				return err
			}
			identity.Email, identity.NotificationEmail = email.String, notificationEmail.String
			identities = append(identities, identity)
		}
		return rows.Err()
	})
	return identities, err
}

func redactBreachReportText(value string, identities []breachUserIdentity) string {
	value = breachReportEmailPattern.ReplaceAllString(value, "[redacted email]")
	for _, identity := range identities {
		for _, candidate := range []string{identity.Username, identity.Email, identity.NotificationEmail} {
			if len(candidate) < 3 {
				continue
			}
			pattern := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(candidate))
			value = pattern.ReplaceAllString(value, "[redacted]")
		}
	}
	return value
}

func renderBreachAuthorityMarkdown(r *http.Request, lang string, report breachAuthorityReport) []byte {
	var out bytes.Buffer
	fmt.Fprintf(&out, "# Authority report: %s\n\n", report.BreachID)
	fmt.Fprintf(&out, "- Standard: %s\n- Generated at: %s\n- Severity: %s\n- Type: %s\n", report.Standard, requestTimestamp(r, report.GeneratedAt), report.Severity, report.Type)
	fmt.Fprintf(&out, "- Occurred at: %s\n- Discovered at: %s\n- Notification deadline: %s\n- Affected count: %s\n", requestTimestamp(r, report.OccurredAt), requestTimestamp(r, report.DiscoveredAt), requestTimestamp(r, report.NotifyDeadline), commonformat.Count(lang, int64(report.AffectedCount)))
	fmt.Fprintf(&out, "\n## Summary\n\n%s\n\n## Description\n\n%s\n\n## Affected data\n", report.Summary, report.Description)
	categories := append([]string(nil), report.AffectedData...)
	sort.Strings(categories)
	for _, category := range categories {
		fmt.Fprintf(&out, "- %s\n", category)
	}
	fmt.Fprintf(&out, "\n## Containment\n\n%s\n\n## Root cause\n\n%s\n\n## Remediation\n\n%s\n", report.Containment, report.RootCause, report.Remediation)
	fmt.Fprintf(&out, "\n## Notification counts\n\n- Queued: %s\n- Sent: %s\n- Failed: %s\n", commonformat.Count(lang, int64(report.NotificationCounts.Queued)), commonformat.Count(lang, int64(report.NotificationCounts.Sent)), commonformat.Count(lang, int64(report.NotificationCounts.Failed)))
	fmt.Fprint(&out, "\n## Timeline\n")
	for _, event := range report.Timeline {
		fmt.Fprintf(&out, "\n- %s — %s", requestTimestamp(r, event.CreatedAt), event.Event)
		if event.OldStatus != "" || event.NewStatus != "" {
			fmt.Fprintf(&out, " (%s → %s)", event.OldStatus, event.NewStatus)
		}
	}
	fmt.Fprintln(&out)
	return out.Bytes()
}
