package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/server/service"
	"github.com/webappsgo/caslink/src/server/store"
)

func (h *AdminHandler) APIComplianceBreaches(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		items, err := h.breachService.List(r.Context())
		if err != nil {
			jsonAdminErr(w, http.StatusInternalServerError, "BREACH_READ_FAILED", "Unable to read breach records")
			return
		}
		jsonAdminOK(w, map[string]any{"breaches": items})
	case http.MethodPost:
		var body struct {
			Severity        string   `json:"severity"`
			Type            string   `json:"type"`
			Summary         string   `json:"summary"`
			Description     string   `json:"description"`
			OccurredAt      string   `json:"occurred_at"`
			DiscoveredAt    string   `json:"discovered_at"`
			DetectionMethod string   `json:"detection_method"`
			AffectedData    []string `json:"affected_data"`
			AffectedCount   *int     `json:"affected_count"`
			Containment     string   `json:"containment"`
		}
		if !decodeComplianceJSON(w, r, &body) || body.AffectedCount == nil {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Invalid breach fields")
			return
		}
		occurred, ok1 := parseUTC(body.OccurredAt)
		discovered, ok2 := parseUTC(body.DiscoveredAt)
		if !ok1 || !ok2 {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Timestamps must be RFC3339 UTC")
			return
		}
		actorID := adminActorID(r)
		actor := "system"
		if actorID != nil {
			actor = strconv.FormatInt(*actorID, 10)
		}
		breach, err := h.breachService.Create(r.Context(), service.BreachCreate{Severity: body.Severity, Type: body.Type, Summary: body.Summary, Description: body.Description, OccurredAt: occurred, DiscoveredAt: discovered, DetectedBy: actor, DetectionMethod: body.DetectionMethod, AffectedData: body.AffectedData, AffectedCount: *body.AffectedCount, Compliance: h.cfg.Server.Compliance, Containment: body.Containment}, actorID, actor, realClientIP(r), r.UserAgent())
		if err != nil {
			if errors.Is(err, service.ErrBreachInvalid) {
				jsonAdminErr(w, http.StatusUnprocessableEntity, "INVALID_REQUEST", "Invalid breach fields")
			} else {
				jsonAdminErr(w, http.StatusInternalServerError, "BREACH_CREATE_FAILED", "Unable to save breach")
			}
			return
		}
		h.sendBreachAdminAlert(r, breach)
		_ = writeIndentedJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"id": breach.ID, "status": breach.Status}})
	default:
		jsonAdminErr(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

func decodeComplianceJSON(w http.ResponseWriter, r *http.Request, out any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil {
		return false
	}
	var extra any
	return decoder.Decode(&extra) == io.EOF
}

func parseUTC(raw string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, raw)
	return t, err == nil && t.Location() == time.UTC
}

func (h *AdminHandler) APIComplianceBreach(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "breach_id")
	if r.Method == http.MethodGet {
		item, err := h.breachService.Get(r.Context(), id)
		if errors.Is(err, service.ErrBreachNotFound) {
			jsonAdminErr(w, 404, "NOT_FOUND", "Breach not found")
			return
		}
		if err != nil {
			jsonAdminErr(w, 500, "BREACH_READ_FAILED", "Unable to read breach")
			return
		}
		jsonAdminOK(w, item)
		return
	}
	if r.Method != http.MethodPatch {
		jsonAdminErr(w, 405, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}
	var body struct {
		Status      *service.BreachStatus `json:"status"`
		Containment *string               `json:"containment"`
		RootCause   *string               `json:"root_cause"`
		Remediation *string               `json:"remediation"`
	}
	if !decodeComplianceJSON(w, r, &body) || body.Status == nil && body.Containment == nil && body.RootCause == nil && body.Remediation == nil {
		jsonAdminErr(w, 422, "INVALID_REQUEST", "Invalid breach fields")
		return
	}
	actorID := adminActorID(r)
	actor := "system"
	if actorID != nil {
		actor = strconv.FormatInt(*actorID, 10)
	}
	item, err := h.breachService.Update(r.Context(), id, body.Status, body.Containment, body.RootCause, body.Remediation, actorID, actor, realClientIP(r), r.UserAgent())
	if errors.Is(err, service.ErrBreachNotFound) {
		jsonAdminErr(w, 404, "NOT_FOUND", "Breach not found")
		return
	}
	if errors.Is(err, service.ErrBreachTransition) {
		jsonAdminErr(w, 422, "INVALID_TRANSITION", "Breach status cannot move backwards or is invalid")
		return
	}
	if errors.Is(err, service.ErrBreachInvalid) {
		jsonAdminErr(w, 422, "INVALID_REQUEST", "Invalid breach fields")
		return
	}
	if err != nil {
		jsonAdminErr(w, 500, "BREACH_UPDATE_FAILED", "Unable to update breach")
		return
	}
	jsonAdminOK(w, map[string]any{"id": item.ID, "status": item.Status})
}

func (h *AdminHandler) APIComplianceBreachAction(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "breach_id")
	action := chi.URLParam(r, "action")
	var next service.BreachStatus
	switch action {
	case "investigate":
		next = service.BreachInvestigating
	case "contain":
		next = service.BreachContained
	case "notify":
		next = service.BreachNotifying
	case "resolve":
		next = service.BreachResolved
	default:
		jsonAdminErr(w, 404, "NOT_FOUND", "Action not found")
		return
	}
	actorID := adminActorID(r)
	actor := "system"
	if actorID != nil {
		actor = strconv.FormatInt(*actorID, 10)
	}
	if action == "notify" {
		if _, err := h.breachService.QueueRecipients(r.Context(), id); err != nil {
			writeBreachServiceError(w, err)
			return
		}
	}
	item, err := h.breachService.Update(r.Context(), id, &next, nil, nil, nil, actorID, actor, realClientIP(r), r.UserAgent())
	if err != nil {
		writeBreachServiceError(w, err)
		return
	}
	if action == "notify" {
		counts, e := h.processBreachNotifications(r.Context(), id)
		if e != nil {
			jsonAdminErr(w, 500, "BREACH_NOTIFICATION_STATE_FAILED", "Breach was saved but notification state could not be updated")
			return
		}
		if h.auditService != nil {
			snapshot := counts.Queued + counts.Sent + counts.Failed
			h.recordAudit(r, actorID, "compliance.breach_notifications_queued", id, "snapshot_size="+strconv.Itoa(snapshot)+" queued="+strconv.Itoa(counts.Queued)+" sent="+strconv.Itoa(counts.Sent)+" failed="+strconv.Itoa(counts.Failed))
		}
	}
	jsonAdminOK(w, map[string]any{"id": item.ID, "status": item.Status})
}

func (h *AdminHandler) processBreachNotifications(ctx context.Context, id string) (service.BreachNotificationCounts, error) {
	return h.breachService.ProcessQueuedNotifications(ctx, id, func(email, username string, breach service.Breach) error {
		if h.emailService == nil {
			return errors.New("email service is unavailable")
		}
		return h.emailService.SendBreachNotification(email, username, breach)
	})
}

func (h *AdminHandler) sendBreachAdminAlert(r *http.Request, breach service.Breach) {
	if h.emailService == nil || h.store == nil {
		return
	}
	var recipients []string
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := h.store.ReadServer(ctx, func(q store.ReadQuerier) error {
		rows, err := q.QueryContext(ctx, `SELECT email FROM admins WHERE disabled=0 AND COALESCE(email,'')<>'' ORDER BY id`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var email string
			if err := rows.Scan(&email); err != nil {
				return err
			}
			recipients = append(recipients, email)
		}
		return rows.Err()
	}); err != nil {
		log.Printf("WARN breach admin alert recipient lookup failed")
		return
	}
	sent, failed := 0, 0
	for _, email := range recipients {
		if err := h.emailService.SendBreachAdminAlert(email, breach, realClientIP(r), h.basePath()); err != nil {
			failed++
			continue
		}
		sent++
	}
	if failed > 0 {
		log.Printf("WARN breach admin alert delivery incomplete: sent=%d failed=%d", sent, failed)
	}
	if h.auditService != nil {
		h.recordAudit(r, adminActorID(r), "compliance.breach_admin_alert", breach.ID,
			"recipients="+strconv.Itoa(len(recipients))+" sent="+strconv.Itoa(sent)+" failed="+strconv.Itoa(failed))
	}
}

func writeBreachServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, service.ErrBreachNotFound):
		jsonAdminErr(w, 404, "NOT_FOUND", "Breach not found")
	case errors.Is(err, service.ErrBreachTransition):
		jsonAdminErr(w, 422, "INVALID_TRANSITION", "Breach status cannot move backwards or is invalid")
	case errors.Is(err, service.ErrBreachInvalid):
		jsonAdminErr(w, 422, "INVALID_REQUEST", "Invalid breach fields")
	default:
		jsonAdminErr(w, 500, "BREACH_OPERATION_FAILED", "Unable to complete breach operation")
	}
}

func (h *AdminHandler) APIComplianceBreachAggregate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "breach_id")
	count, data, notifications, err := h.breachService.Affected(r.Context(), id)
	if err != nil {
		writeBreachServiceError(w, err)
		return
	}
	jsonAdminOK(w, map[string]any{"affected_count": count, "affected_data": data, "notifications": notifications})
}

func (h *AdminHandler) APIComplianceBreachTimeline(w http.ResponseWriter, r *http.Request) {
	events, err := h.breachService.Timeline(r.Context(), chi.URLParam(r, "breach_id"))
	if err != nil {
		writeBreachServiceError(w, err)
		return
	}
	jsonAdminOK(w, map[string]any{"events": events})
}

func (h *AdminHandler) APIComplianceBreachReport(w http.ResponseWriter, r *http.Request) {
	h.serveComplianceBreachAuthorityReport(w, r, true)
}
