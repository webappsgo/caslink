package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestConfigClusterNodeRendersDetailsAndEscapesDynamicValues(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	lastSeen := time.Now().UTC().Truncate(time.Second)
	systemInfo := `{"cpu_usage_percent":12.5,"memory_total_bytes":2048,"memory_used_bytes":1024,"disk_total_bytes":4096,"disk_used_bytes":2048,"database_status":"connected","database_latency_ms":2,"tor":{"enabled":true,"running":true,"status":"healthy","onion_address":"https://example.onion/?token=qzcluster123"}}`
	_, err := st.ServerDB.Exec(`INSERT INTO srv_nodes
		(id,hostname,ip_address,version,commit_hash,status,joined_at,last_heartbeat,uptime_seconds,system_info)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, "node-detail", `<script>alert(1)</script> 10.0.0.4 /etc/caslink`, "2001:db8::1", "1.2.3", "abc", "healthy", lastSeen, lastSeen, 3600, systemInfo)
	if err != nil {
		t.Fatalf("insert node: %v", err)
	}
	r := withChiParam(httptest.NewRequest(http.MethodGet, "/server/admin/nodes/node-detail", nil), "node", "node-detail")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigClusterNode(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, want := range []string{"Node details", "Connection status", requestTimestamp(r, lastSeen), "CPU usage", "Memory usage", "Disk usage", "Database status", "Query latency", "Hidden service status", "example.onion", "12.5%", "1 hour", "1 kilobyte", "2 kilobytes", "2001:db8::1"} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
	if strings.Contains(body, "1024 bytes") || strings.Contains(body, "1.0 KB") {
		t.Errorf("cluster values include machine-formatted sizes: %s", body)
	}
	if strings.Contains(body, `<script>alert(1)</script>`) || !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Errorf("hostname was not safely escaped: %s", body)
	}
	if strings.Contains(body, "10.0.0.4") || strings.Contains(body, "/etc/caslink") || strings.Contains(body, "qzcluster123") {
		t.Error("cluster page exposed unsanitized node telemetry")
	}
}

func TestConfigClusterNodeShowsUnavailableTelemetry(t *testing.T) {
	h, authService, st := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, authService)
	now := time.Now().UTC()
	_, err := st.ServerDB.Exec(`INSERT INTO srv_nodes
		(id,hostname,ip_address,version,commit_hash,status,joined_at,last_heartbeat,uptime_seconds,system_info)
		VALUES(?,?,?,?,?,?,?,?,0,'{}')`, "node-empty", "quiet-node", "", "", "", "offline", now, now)
	if err != nil {
		t.Fatalf("insert node: %v", err)
	}
	r := withChiParam(httptest.NewRequest(http.MethodGet, "/server/admin/nodes/node-empty", nil), "node", "node-empty")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ConfigClusterNode(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if strings.Count(w.Body.String(), "Unavailable") < 5 {
		t.Errorf("missing telemetry should be identified as unavailable: %s", w.Body.String())
	}
}
