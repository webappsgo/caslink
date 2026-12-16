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
		{path: "/server/admin/network", hit: h.AdminNetworkOverview, want: []string{"Network", "Settings", "/server/admin/network/tor"}},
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
	}

	unauthorized := httptest.NewRecorder()
	h.AdminNetworkOverview(unauthorized, httptest.NewRequest(http.MethodGet, "/server/admin/network", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous network overview status=%d, want 401", unauthorized.Code)
	}
}
