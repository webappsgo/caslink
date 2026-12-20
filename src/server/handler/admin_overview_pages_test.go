package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminOverviewPagesRequireSessionAndRenderSections(t *testing.T) {
	h, auth, _ := newAdminTestHandler(t)
	cookie := seedAdminSession(t, h, auth)

	for _, test := range []struct {
		path string
		hit  http.HandlerFunc
		want []string
	}{
		{path: "/server/admin/network", hit: h.AdminNetworkOverview, want: []string{"Network", "Settings", "/server/admin/network/tor", `name="proxy.trusted"`, `name="proxy.ip_header"`, `name="address"`, `name="port"`}},
		{path: "/server/admin/security", hit: h.AdminSecurityOverview, want: []string{"Security", "Rate Limiting", "/server/admin/security/auth"}},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		test.hit(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", test.path, response.Code, response.Body.String())
		}
		for _, value := range test.want {
			if !strings.Contains(response.Body.String(), value) {
				t.Errorf("GET %s body does not contain %q", test.path, value)
			}
		}
		if test.path == "/server/admin/network" && (!strings.Contains(response.Body.String(), `class="section-card" aria-labelledby="network-details"`) || !strings.Contains(response.Body.String(), `class="section-card" aria-labelledby="network-actions"`)) {
			t.Errorf("GET %s does not render details and actions as labelled section cards", test.path)
		}
	}
	for _, query := range []string{"saved=1", "error=1"} {
		request := httptest.NewRequest(http.MethodGet, "/server/admin/network?"+query, nil)
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		h.AdminNetworkOverview(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `class="section-card" aria-labelledby="network-`) {
			t.Errorf("GET network with %s status=%d did not place its message in a section card", query, response.Code)
		}
	}

	unauthorized := httptest.NewRecorder()
	h.AdminNetworkOverview(unauthorized, httptest.NewRequest(http.MethodGet, "/server/admin/network", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous network overview status=%d, want 401", unauthorized.Code)
	}
}
