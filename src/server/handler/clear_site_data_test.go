package handler

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClearSiteDataProjectConstantsByResponseType(t *testing.T) {
	for _, test := range []struct {
		name     string
		response clearSiteDataResponseType
		want     string
	}{
		{name: "logout", response: clearSiteDataSessionRevocation, want: `"cache", "storage"`},
		{name: "account deletion", response: clearSiteDataAccountDeletion, want: `"cache", "storage"`},
		{name: "consent withdrawal", response: clearSiteDataConsentWithdrawal, want: `"cache", "storage"`},
		{name: "token revocation keeps tabs open", response: clearSiteDataTokenRevocation, want: `"cache", "storage"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			setClearSiteDataHeader(response, test.response)
			if got := response.Header().Get("Clear-Site-Data"); got != test.want {
				t.Fatalf("Clear-Site-Data = %q, want %q", got, test.want)
			}
			if got := response.Header().Get("Clear-Site-Data"); strings.Contains(got, "cookies") {
				t.Fatalf("Clear-Site-Data must not clear cookies: %q", got)
			}
		})
	}
}
