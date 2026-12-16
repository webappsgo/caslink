package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAPIComplianceStandardsAuditsStateChangesOnly(t *testing.T) {
	h, _, _ := newAdminTestHandler(t)
	for i := 0; i < 2; i++ {
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/admin/compliance/standards", strings.NewReader(`{"standard":"gdpr","enabled":true}`))
		w := httptest.NewRecorder()
		h.APIComplianceStandards(w, request)
		if w.Code != http.StatusOK {
			t.Fatalf("attempt %d status = %d: %s", i+1, w.Code, w.Body.String())
		}
	}
	events, total, err := h.auditService.ListEvents(context.Background(), 1, 10)
	if err != nil {
		t.Fatalf("list audit events: %v", err)
	}
	if total != 1 || len(events) != 1 {
		t.Fatalf("audit event count = %d (loaded %d), want exactly one", total, len(events))
	}
	if events[0].Action != "compliance.standard_enabled" || events[0].Resource != "gdpr" || events[0].Details != "enabled=false->true" {
		t.Fatalf("audit event = %+v, want one GDPR enable transition", events[0])
	}
}
