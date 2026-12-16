package server

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5/middleware"
)

func TestOneShotTokensAreRedactedFromAccessLogFormatter(t *testing.T) {
	for _, requestURI := range []string{
		"/server/auth/invite/server/invite-secret",
		"/api/v1/server/auth/invite/user/user-secret",
		"/server/auth/password/reset/reset-secret",
		"/server/auth/verify/verification-secret",
		"/api/v1/server/auth/activate/activation-secret",
		"/orgs/invite/accept/org-invite-secret",
		"/server/security/report/report-id?token=tracking-secret",
		"/server/auth/login?state=oidc-secret",
		"/server/auth/external/username?request_id=native-secret",
	} {
		t.Run(requestURI, func(t *testing.T) {
			var output bytes.Buffer
			formatter := redactingLogFormatter{delegate: &middleware.DefaultLogFormatter{
				Logger: log.New(&output, "", 0), NoColor: true,
			}}
			request := httptest.NewRequest(http.MethodGet, requestURI, nil)
			entry := formatter.NewLogEntry(request)
			entry.Write(http.StatusOK, 0, http.Header{}, 0, nil)
			for _, secret := range []string{"invite-secret", "user-secret", "reset-secret", "verification-secret", "activation-secret", "org-invite-secret", "tracking-secret", "oidc-secret", "native-secret"} {
				if strings.Contains(output.String(), secret) {
					t.Errorf("access log exposed one-shot value %q: %s", secret, output.String())
				}
			}
		})
	}
}

func TestRedactOneShotRequestURIKeepsOrdinaryPath(t *testing.T) {
	if got := redactOneShotRequestURI("/users/profile?page=2"); got != "/users/profile?page=2" {
		t.Fatalf("redactOneShotRequestURI() = %q, want ordinary request preserved", got)
	}
}
