package handler

import (
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/caslink/src/config"
)

func TestClearSiteDataPolicyByResponseType(t *testing.T) {
	for _, test := range []struct {
		name     string
		policy   config.WebHeadersConfig
		response clearSiteDataResponseType
		want     string
	}{
		{name: "logout disabled", policy: config.WebHeadersConfig{}, response: clearSiteDataSessionRevocation},
		{name: "account deletion disabled", policy: config.WebHeadersConfig{ClearSiteDataOnLogout: true}, response: clearSiteDataAccountDeletion},
		{name: "consent withdrawal disabled", policy: config.WebHeadersConfig{ClearSiteDataOnLogout: true}, response: clearSiteDataConsentWithdrawal},
		{name: "logout default enabled", policy: config.WebHeadersConfig{ClearSiteDataOnLogout: true}, response: clearSiteDataSessionRevocation, want: `"cache", "storage"`},
		{name: "account deletion enabled", policy: config.WebHeadersConfig{ClearSiteDataOnAccountDelete: true}, response: clearSiteDataAccountDeletion, want: `"cache", "storage"`},
		{name: "consent withdrawal enabled", policy: config.WebHeadersConfig{ClearSiteDataOnConsentWithdrawal: true}, response: clearSiteDataConsentWithdrawal, want: `"cache", "storage"`},
		{name: "session revocation does not reload execution contexts", policy: config.WebHeadersConfig{ClearSiteDataOnLogout: true, ClearSiteDataExecutionContexts: true}, response: clearSiteDataSessionRevocation, want: `"cache", "storage"`},
		{name: "token revocation opts into execution contexts", policy: config.WebHeadersConfig{ClearSiteDataOnLogout: true, ClearSiteDataExecutionContexts: true}, response: clearSiteDataTokenRevocation, want: `"cache", "storage", "executionContexts"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			setClearSiteDataHeader(response, test.policy, test.response)
			if got := response.Header().Get("Clear-Site-Data"); got != test.want {
				t.Fatalf("Clear-Site-Data = %q, want %q", got, test.want)
			}
		})
	}
}
