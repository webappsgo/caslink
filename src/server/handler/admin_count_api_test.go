package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAPIAdminCountReturnsOnlyCount(t *testing.T) {
	h, _, st := newAdminTestHandler(t)
	for _, username := range []string{"first-admin", "second-admin"} {
		if _, err := st.UsersDB.ExecContext(t.Context(), `INSERT INTO admins (username, email, password_hash) VALUES (?, ?, ?)`, username, username+"@example.test", "test-hash"); err != nil {
			t.Fatalf("insert test admin: %v", err)
		}
	}

	response := httptest.NewRecorder()
	h.APIAdminCount(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/admins/count", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	var body struct {
		OK   bool  `json:"ok"`
		Data int64 `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !body.OK || body.Data != 2 {
		t.Fatalf("response = %+v, want count 2", body)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(response.Body.Bytes(), &fields); err != nil {
		t.Fatalf("decode response fields: %v", err)
	}
	if len(fields) != 2 {
		t.Fatalf("response contains fields beyond the count envelope: %v", fields)
	}
}
