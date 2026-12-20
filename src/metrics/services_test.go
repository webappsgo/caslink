package metrics

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLokiEndpointReturnsDeliveryStatusOnly(t *testing.T) {
	metrics := &Metrics{}
	request := httptest.NewRequest("GET", "/", nil)
	response := httptest.NewRecorder()
	metrics.serveLoki(response, request, Options{LokiStatus: func() map[string]any {
		return map[string]any{"enabled": true, "state": "idle", "queue_depth": 0, "last_success_at": nil, "last_failure_code": nil}
	}})
	if response.Code != 200 {
		t.Fatalf("Loki response status = %d", response.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode Loki status: %v", err)
	}
	if body["enabled"] != true || body["state"] != "idle" || body["queue_depth"] != float64(0) || body["last_success_at"] != nil || body["last_failure_code"] != nil {
		t.Errorf("Loki status = %#v", body)
	}
	if len(body) != 5 {
		t.Errorf("Loki status has unexpected fields: %#v", body)
	}
	for _, forbidden := range []string{"streams", "security-events.log", "admin.login"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Errorf("Loki status leaks %q: %s", forbidden, response.Body.String())
		}
	}
}
