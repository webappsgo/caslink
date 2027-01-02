package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/caslink/src/server/service"
)

func TestSessionCookieMiddlewareVerifiesAndUnwrapsSession(t *testing.T) {
	st := newSchemaTestStore(t)
	ctx := context.Background()
	if err := st.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	result, err := st.UsersDB.ExecContext(ctx, `INSERT INTO users(username,email,password_hash) VALUES(?,?,?)`, "cookie-user", "cookie@example.test", "test-hash")
	if err != nil {
		t.Fatal(err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	auth := service.NewAuthService(st)
	sessionToken, err := auth.CreateUserSession(ctx, userID, false)
	if err != nil {
		t.Fatal(err)
	}
	sessionID, err := auth.SessionIDFromCookie(ctx, "user", sessionToken)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := auth.SignSessionCookie(ctx, "user", sessionToken)
	if err != nil {
		t.Fatal(err)
	}
	var received string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("user_session")
		if err == nil {
			received = cookie.Value
		}
		w.WriteHeader(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodGet, "/users", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: signed})
	response := httptest.NewRecorder()
	SessionCookieMiddleware(auth)(next).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || received != sessionID {
		t.Fatalf("verified cookie delivered value=%q status=%d, want session ID and 204", received, response.Code)
	}
	tampered := httptest.NewRequest(http.MethodGet, "/users", nil)
	tampered.AddCookie(&http.Cookie{Name: "user_session", Value: signed + "x"})
	received = ""
	response = httptest.NewRecorder()
	SessionCookieMiddleware(auth)(next).ServeHTTP(response, tampered)
	if received != "" {
		t.Fatalf("tampered cookie reached downstream as %q", received)
	}
}
