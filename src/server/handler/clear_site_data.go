package handler

import (
	"net/http"
)

type clearSiteDataResponseType uint8

const (
	clearSiteDataSessionRevocation clearSiteDataResponseType = iota
	clearSiteDataAccountDeletion
	clearSiteDataConsentWithdrawal
	clearSiteDataTokenRevocation
)

const (
	clearSiteDataLogoutEnabled            = true
	clearSiteDataAccountDeleteEnabled     = true
	clearSiteDataConsentWithdrawalEnabled = true
	clearSiteDataReloadTabsEnabled        = false
)

func setClearSiteDataHeader(w http.ResponseWriter, responseType clearSiteDataResponseType) {
	enabled := clearSiteDataLogoutEnabled
	switch responseType {
	case clearSiteDataAccountDeletion:
		enabled = clearSiteDataAccountDeleteEnabled
	case clearSiteDataConsentWithdrawal:
		enabled = clearSiteDataConsentWithdrawalEnabled
	}
	if !enabled {
		return
	}
	value := `"cache", "storage"`
	if responseType == clearSiteDataTokenRevocation && clearSiteDataReloadTabsEnabled {
		value += `, "executionContexts"`
	}
	w.Header().Set("Clear-Site-Data", value)
}
