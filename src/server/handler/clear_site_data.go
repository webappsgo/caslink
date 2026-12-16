package handler

import (
	"net/http"

	"github.com/webappsgo/caslink/src/config"
)

type clearSiteDataResponseType uint8

const (
	clearSiteDataSessionRevocation clearSiteDataResponseType = iota
	clearSiteDataAccountDeletion
	clearSiteDataConsentWithdrawal
	clearSiteDataTokenRevocation
)

func setClearSiteDataHeader(w http.ResponseWriter, headers config.WebHeadersConfig, responseType clearSiteDataResponseType) {
	var enabled bool
	switch responseType {
	case clearSiteDataAccountDeletion:
		enabled = headers.ClearSiteDataOnAccountDelete
	case clearSiteDataConsentWithdrawal:
		enabled = headers.ClearSiteDataOnConsentWithdrawal
	default:
		enabled = headers.ClearSiteDataOnLogout
	}
	if !enabled {
		return
	}
	value := `"cache", "storage"`
	if responseType == clearSiteDataTokenRevocation && headers.ClearSiteDataExecutionContexts {
		value += `, "executionContexts"`
	}
	w.Header().Set("Clear-Site-Data", value)
}
