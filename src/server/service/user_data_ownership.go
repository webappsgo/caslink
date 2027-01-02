package service

type privacyOwnershipEntry struct {
	database                   string
	table                      string
	ownerColumn                string
	cleanupSQL                 string
	exportGroup                string
	exportOmissionReason       string
	deletionExemptionReason    string
	cleanupAction              string
	referenceColumn            string
	referenceTable             string
	referenceOwnerColumn       string
	providerIDColumn           string
	referenceAction            string
	referenceJSON              bool
	providerSourceQuery        string
	providerSourceIDColumn     string
	providerStateColumn        bool
	providerReferenceEncrypted bool
}

// privacyOwnershipRegistry is the complete subject-data inventory. Exporters
// are grouped where the public export has a stable, purpose-built projection;
// credentials and operational records are explicitly excluded from export.
var privacyOwnershipRegistry = []privacyOwnershipEntry{
	{database: "users", table: "users", ownerColumn: "id", cleanupAction: "transaction", referenceTable: "users", referenceColumn: "avatar_paths", referenceAction: "file", referenceJSON: true, exportGroup: "profile", exportOmissionReason: "profile is projected into the top-level profile object"},
	{database: "users", table: "organizations", ownerColumn: "owner_id->users.id", exportOmissionReason: "organization-owned records are not personal account data", deletionExemptionReason: "account deletion is refused until organization ownership is transferred"},
	{database: "files", table: "privacy_exports", ownerColumn: "privacy_requests.user_id", cleanupAction: "file", exportOmissionReason: "encrypted export payload is not included in a later export"},
	{database: "users", table: "user_preferences", ownerColumn: "user_id", cleanupSQL: `DELETE FROM user_preferences WHERE user_id=?`, exportGroup: "preferences"},
	{database: "users", table: "user_consents", ownerColumn: "user_id", cleanupSQL: `DELETE FROM user_consents WHERE user_id=?`, exportGroup: "consents"},
	{database: "users", table: "clicks", ownerColumn: "url_id->urls.user_id", cleanupSQL: `DELETE FROM clicks WHERE url_id IN (SELECT id FROM urls WHERE user_id=?)`, exportGroup: "daily_stats", exportOmissionReason: "individual visitor click records are excluded; only aggregates are exported"},
	{database: "users", table: "click_daily_stats", ownerColumn: "url_id->urls.user_id", cleanupSQL: `DELETE FROM click_daily_stats WHERE url_id IN (SELECT id FROM urls WHERE user_id=?)`, exportGroup: "daily_stats"},
	{database: "users", table: "qr_codes", ownerColumn: "url_id->urls.user_id", cleanupSQL: `DELETE FROM qr_codes WHERE url_id IN (SELECT id FROM urls WHERE user_id=?)`, exportGroup: "qr_codes"},
	{database: "users", table: "urls", ownerColumn: "user_id", cleanupSQL: `DELETE FROM urls WHERE user_id=?`, exportGroup: "links"},
	{database: "users", table: "org_members", ownerColumn: "user_id", cleanupSQL: `DELETE FROM org_members WHERE user_id=?`, exportGroup: "memberships"},
	{database: "users", table: "custom_domains", ownerColumn: "owner_type+owner_id", cleanupSQL: `DELETE FROM custom_domains WHERE owner_type='user' AND owner_id=?`, exportGroup: "custom_domains"},
	{database: "users", table: "user_notifications", ownerColumn: "user_id", cleanupSQL: `DELETE FROM user_notifications WHERE user_id=?`, exportGroup: "notifications"},
	{database: "users", table: "privacy_requests", ownerColumn: "user_id", exportGroup: "requests", exportOmissionReason: "privacy request history uses a sanitized projection", deletionExemptionReason: "request metadata is retained under its 30-day terminal retention"},
	{database: "users", table: "privacy_subjects", ownerColumn: "user_id", cleanupSQL: `DELETE FROM privacy_subjects WHERE user_id=?`, exportOmissionReason: "identity mapping is internal and is deleted with the account"},
	{database: "users", table: "user_sessions", ownerColumn: "user_id", cleanupSQL: `DELETE FROM user_sessions WHERE user_id=?`, exportGroup: "sessions"},
	{database: "users", table: "user_activity", ownerColumn: "user_id", cleanupSQL: `DELETE FROM user_activity WHERE user_id=?`, exportOmissionReason: "security login history is excluded from account exports"},
	{database: "users", table: "user_api_daily_counts", ownerColumn: "user_id", cleanupSQL: `DELETE FROM user_api_daily_counts WHERE user_id=?`, exportOmissionReason: "moderation API usage aggregates are excluded from account exports"},
	{database: "users", table: "tokens", ownerColumn: "owner_type+owner_id", cleanupSQL: `DELETE FROM tokens WHERE owner_type='user' AND owner_id=?`, exportOmissionReason: "token material and hashes are excluded"},
	{database: "users", table: "password_resets", ownerColumn: "user_type+user_id", cleanupSQL: `DELETE FROM password_resets WHERE user_type='user' AND user_id=?`, exportOmissionReason: "authentication token material is excluded"},
	{database: "users", table: "email_verifications", ownerColumn: "user_type+user_id", cleanupSQL: `DELETE FROM email_verifications WHERE user_type='user' AND user_id=?`, exportOmissionReason: "authentication token material is excluded"},
	{database: "users", table: "user_activations", ownerColumn: "user_id", cleanupSQL: `DELETE FROM user_activations WHERE user_id=?`, exportOmissionReason: "authentication token material is excluded"},
	{database: "users", table: "totp_secrets", ownerColumn: "user_type+user_id", cleanupSQL: `DELETE FROM totp_secrets WHERE user_type='user' AND user_id=?`, exportOmissionReason: "authentication secrets are excluded"},
	{database: "users", table: "passkeys", ownerColumn: "user_type+user_id", cleanupSQL: `DELETE FROM passkeys WHERE user_type='user' AND user_id=?`, exportGroup: "passkeys", exportOmissionReason: "credential material is excluded; only passkey names and timestamps are exported"},
	{database: "users", table: "webauthn_users", ownerColumn: "user_type+user_id", cleanupSQL: `DELETE FROM webauthn_users WHERE user_type='user' AND user_id=?`, exportOmissionReason: "stable authentication handles are excluded"},
	{database: "users", table: "webauthn_challenges", ownerColumn: "user_type+user_id", cleanupSQL: `DELETE FROM webauthn_challenges WHERE user_type='user' AND user_id=?`, exportOmissionReason: "authentication session data is excluded"},
	{database: "users", table: "recovery_keys", ownerColumn: "user_type+user_id", cleanupSQL: `DELETE FROM recovery_keys WHERE user_type='user' AND user_id=?`, exportOmissionReason: "authentication secrets are excluded"},
	{database: "users", table: "recovery_acknowledgements", ownerColumn: "user_type+user_id", cleanupSQL: `DELETE FROM recovery_acknowledgements WHERE user_type='user' AND user_id=?`, exportOmissionReason: "authentication proof data is excluded"},
	{database: "users", table: "trusted_devices", ownerColumn: "user_type+user_id", cleanupSQL: `DELETE FROM trusted_devices WHERE user_type='user' AND user_id=?`, exportOmissionReason: "device authentication data is excluded"},
	{database: "users", table: "partial_sessions", ownerColumn: "user_type+user_id", cleanupSQL: `DELETE FROM partial_sessions WHERE user_type='user' AND user_id=?`, exportOmissionReason: "authentication session data is excluded"},
	{database: "users", table: "account_auth_failures", ownerColumn: "user_type+user_id", cleanupSQL: `DELETE FROM account_auth_failures WHERE user_type='user' AND user_id=?`, exportOmissionReason: "internal security and abuse records are excluded"},
	{database: "users", table: "account_auth_lockouts", ownerColumn: "user_type+user_id", cleanupSQL: `DELETE FROM account_auth_lockouts WHERE user_type='user' AND user_id=?`, exportOmissionReason: "internal security and abuse records are excluded"},
	{database: "users", table: "password_history", ownerColumn: "account_kind+account_id", cleanupSQL: `DELETE FROM password_history WHERE account_kind='user' AND account_id=?`, exportOmissionReason: "password hashes are excluded"},
	{database: "users", table: "reauth_proofs", ownerColumn: "user_id", cleanupSQL: `DELETE FROM reauth_proofs WHERE user_id=?`, exportOmissionReason: "identity proof material is excluded"},
	{database: "users", table: "user_reauthentication_proofs", ownerColumn: "user_id", cleanupSQL: `DELETE FROM user_reauthentication_proofs WHERE user_id=?`, exportOmissionReason: "identity proof material is excluded"},
	{database: "users", table: "billing_refunds", ownerColumn: "invoice_id->billing_invoices.id", cleanupSQL: `DELETE FROM billing_refunds WHERE invoice_id IN (SELECT id FROM billing_invoices WHERE account_id IN (SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?))`, exportGroup: "billing"},
	{database: "users", table: "billing_tax_records", ownerColumn: "invoice_id->billing_invoices.id", cleanupSQL: `DELETE FROM billing_tax_records WHERE invoice_id IN (SELECT id FROM billing_invoices WHERE account_id IN (SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?))`, exportGroup: "billing"},
	{database: "users", table: "billing_credit_notes", ownerColumn: "invoice_id->billing_invoices.id", cleanupSQL: `DELETE FROM billing_credit_notes WHERE invoice_id IN (SELECT id FROM billing_invoices WHERE account_id IN (SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?))`, exportGroup: "billing"},
	{database: "users", table: "billing_invoice_items", ownerColumn: "invoice_id->billing_invoices.id", cleanupSQL: `DELETE FROM billing_invoice_items WHERE invoice_id IN (SELECT id FROM billing_invoices WHERE account_id IN (SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?))`, exportGroup: "billing"},
	{database: "users", table: "billing_invoices", ownerColumn: "account_id->billing_accounts.id", cleanupSQL: `DELETE FROM billing_invoices WHERE account_id IN (SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?)`, exportGroup: "billing"},
	{database: "users", table: "billing_payment_methods", ownerColumn: "account_id->billing_accounts.id", cleanupSQL: `DELETE FROM billing_payment_methods WHERE account_id IN (SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?)`, exportGroup: "billing"},
	{database: "users", table: "billing_payment_method_setups", ownerColumn: "account_id->billing_accounts.id", cleanupSQL: `DELETE FROM billing_payment_method_setups WHERE account_id IN (SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?)`, exportGroup: "billing"},
	{database: "users", table: "billing_payment_attempts", ownerColumn: "account_id->billing_accounts.id", cleanupSQL: `DELETE FROM billing_payment_attempts WHERE account_id IN (SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?)`, exportGroup: "billing"},
	{database: "users", table: "billing_notification_events", ownerColumn: "account_id->billing_accounts.id", cleanupSQL: `DELETE FROM billing_notification_events WHERE account_id IN (SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?)`, exportGroup: "billing"},
	{database: "users", table: "billing_usage_records", ownerColumn: "account_id->billing_accounts.id", cleanupSQL: `DELETE FROM billing_usage_records WHERE account_id IN (SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?)`, exportGroup: "billing"},
	{database: "users", table: "billing_usage_snapshots", ownerColumn: "account_id->billing_accounts.id", cleanupSQL: `DELETE FROM billing_usage_snapshots WHERE account_id IN (SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?)`, exportGroup: "billing"},
	{database: "users", table: "billing_subscriptions", ownerColumn: "account_id->billing_accounts.id", cleanupSQL: `DELETE FROM billing_subscriptions WHERE account_id IN (SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?)`, exportGroup: "billing"},
	{database: "users", table: "billing_events", ownerColumn: "account_id->billing_accounts.id", cleanupSQL: `DELETE FROM billing_events WHERE account_id IN (SELECT id FROM billing_accounts WHERE owner_type='user' AND owner_id=?)`, exportGroup: "billing"},
	{database: "users", table: "billing_accounts", ownerColumn: "owner_type+owner_id", cleanupSQL: `DELETE FROM billing_accounts WHERE owner_type='user' AND owner_id=?`, exportGroup: "billing"},
	{database: "server", table: "breach_notifications", ownerColumn: "user_id", cleanupSQL: `DELETE FROM breach_notifications WHERE user_id=?`, cleanupAction: "database", exportOmissionReason: "compliance notification delivery state is operational metadata"},
	{database: "provider", table: "billing_customer", ownerColumn: "provider_id", cleanupAction: "provider", referenceTable: "billing_payment_method_setups", referenceOwnerColumn: "account_id", providerIDColumn: "provider_id", referenceColumn: "customer_reference", providerSourceQuery: `SELECT provider_id,customer_reference,'' FROM billing_payment_method_setups WHERE account_id=?`, exportOmissionReason: "provider customer references are credentials-adjacent operational identifiers"},
	{database: "provider", table: "billing_subscription", ownerColumn: "provider_id", cleanupAction: "provider", referenceTable: "billing_subscriptions", referenceOwnerColumn: "account_id", providerIDColumn: "provider_id", referenceColumn: "provider_reference", providerSourceQuery: `SELECT provider_id,provider_reference,state FROM billing_subscriptions WHERE account_id=?`, providerStateColumn: true, exportOmissionReason: "provider subscription references are credentials-adjacent operational identifiers"},
	{database: "provider", table: "billing_payment_method", ownerColumn: "provider_id", cleanupAction: "provider", referenceTable: "billing_payment_methods", referenceOwnerColumn: "account_id", providerIDColumn: "provider_id", referenceColumn: "provider_reference", providerSourceQuery: `SELECT id,provider_id,provider_reference,'' FROM billing_payment_methods WHERE account_id=?`, providerSourceIDColumn: "id", providerReferenceEncrypted: true, exportOmissionReason: "provider payment tokens are excluded from export"},
	{database: "provider", table: "billing_payment_attempt", ownerColumn: "billing_payment_attempts.provider_reference", exportOmissionReason: "provider transaction references are excluded from account exports", deletionExemptionReason: "provider-required transaction history may remain under provider recordkeeping; Caslink deletes the local payment attempt and reference"},
	{database: "provider", table: "billing_refund", ownerColumn: "billing_refunds.provider_reference", exportOmissionReason: "provider transaction references are excluded from account exports", deletionExemptionReason: "provider-required transaction history may remain under provider recordkeeping; Caslink deletes the local refund and reference"},
}

func privacyOwnershipEntryFor(table string) (privacyOwnershipEntry, bool) {
	for _, entry := range privacyOwnershipRegistry {
		if entry.table == table {
			return entry, true
		}
	}
	return privacyOwnershipEntry{}, false
}

func privacyOwnershipEntryForTarget(database, table string) (privacyOwnershipEntry, bool) {
	for _, entry := range privacyOwnershipRegistry {
		if entry.database == database && entry.table == table {
			return entry, true
		}
	}
	if database == "files" && table == "profile_assets" {
		return privacyOwnershipEntry{database: database, table: table, ownerColumn: "filename user_<user_id>_*", cleanupAction: "file"}, true
	}
	return privacyOwnershipEntry{}, false
}

func privacyOwnershipExportGroups() map[string]bool {
	groups := make(map[string]bool)
	for _, entry := range privacyOwnershipRegistry {
		if entry.exportGroup != "" {
			groups[entry.exportGroup] = true
		}
	}
	return groups
}
