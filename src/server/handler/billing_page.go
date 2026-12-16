package handler

import (
	"encoding/json"
	"html/template"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/service"
)

// BillingPage renders the optional billing control plane for Server Admins.
func (h *AdminHandler) BillingPage(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if h.billingService == nil {
		h.adminLayout(w, r, i18n.Tr(r, "billing.page_title"), "/billing", "", "", i18n.Tr(r, "billing.handler.unavailable"))
		return
	}
	plans, err := h.billingService.ListPlans(r.Context(), true)
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "billing.page_title"), "/billing", "", "", i18n.Tr(r, "billing.handler.load_plans_failed"))
		return
	}
	providers, err := h.billingService.ListProviders(r.Context())
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "billing.page_title"), "/billing", "", "", i18n.Tr(r, "billing.handler.load_providers_failed"))
		return
	}
	invoices, err := h.billingService.ListInvoices(r.Context(), 100)
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "billing.page_title"), "/billing", "", "", i18n.Tr(r, "billing.handler.load_invoices_failed"))
		return
	}
	taxRates, err := h.billingService.ListTaxRates(r.Context())
	if err != nil {
		h.adminLayout(w, r, i18n.Tr(r, "billing.page_title"), "/billing", "", "", i18n.Tr(r, "billing.handler.load_plans_failed"))
		return
	}
	report, reportErr := h.billingService.BillingReportSnapshot(r.Context())
	unknownAttempts, unknownErr := h.billingService.ListUnknownPaymentAttempts(r.Context(), 100)
	accounts, accountErr := h.billingService.ListAccounts(r.Context(), 500)
	csrf := template.HTMLEscapeString(csrfTokenFromRequest(r))
	base := template.HTMLEscapeString(h.basePath())
	var planRows, providerRows, invoiceRows, taxRows, unknownRows, accountRows strings.Builder
	for _, plan := range plans {
		active := i18n.Tr(r, "billing.admin_ui.inactive")
		if plan.Active {
			active = i18n.Tr(r, "billing.admin_ui.active")
		}
		id := template.HTMLEscapeString(plan.ID)
		edit := "<details><summary>" + i18n.Tr(r, "billing.admin_ui.edit_plan") + "</summary><form method=\"POST\" action=\"" + base + "/billing/plans/" + id + "\"><input type=\"hidden\" name=\"csrf_token\" value=\"" + csrf + "\"><label>" + i18n.Tr(r, "billing.admin_ui.name") + " <input name=\"name\" maxlength=\"120\" value=\"" + template.HTMLEscapeString(plan.Name) + "\" required></label><label>" + i18n.Tr(r, "billing.description") + " <textarea name=\"description\" maxlength=\"2000\">" + template.HTMLEscapeString(plan.Description) + "</textarea></label><label>" + i18n.Tr(r, "billing.currency") + " <input name=\"currency\" pattern=\"[A-Za-z]{3}\" maxlength=\"3\" value=\"" + template.HTMLEscapeString(plan.Currency) + "\" required></label><label>" + i18n.Tr(r, "billing.monthly_minor_units") + " <input name=\"monthly_minor\" type=\"number\" min=\"0\" value=\"" + strconv.FormatInt(plan.Monthly, 10) + "\" required></label><label>" + i18n.Tr(r, "billing.yearly_minor_units") + " <input name=\"yearly_minor\" type=\"number\" min=\"0\" value=\"" + strconv.FormatInt(plan.Yearly, 10) + "\" required></label><label>" + i18n.Tr(r, "billing.admin_ui.trial_days") + " <input name=\"trial_days\" type=\"number\" min=\"0\" max=\"365\" value=\"" + strconv.Itoa(plan.TrialDays) + "\"></label><label>" + i18n.Tr(r, "billing.admin_ui.grace_days") + " <input name=\"grace_days\" type=\"number\" min=\"0\" max=\"90\" value=\"" + strconv.Itoa(plan.GraceDays) + "\"></label><label>" + i18n.Tr(r, "billing.admin_ui.visibility") + " <select name=\"visibility\"><option value=\"public\"" + billingSelectedIf(plan.Visibility == "public") + ">" + i18n.Tr(r, "billing.admin_ui.public") + "</option><option value=\"authenticated\"" + billingSelectedIf(plan.Visibility == "authenticated") + ">" + i18n.Tr(r, "billing.admin_ui.authenticated") + "</option><option value=\"hidden\"" + billingSelectedIf(plan.Visibility == "hidden") + ">" + i18n.Tr(r, "billing.admin_ui.hidden") + "</option></select></label><button class=\"btn btn-secondary btn-sm\" type=\"submit\">" + i18n.Tr(r, "billing.admin_ui.save_plan") + "</button></form></details>"
		planRows.WriteString("<tr><th scope=\"row\">" + template.HTMLEscapeString(plan.Name) + "<br>" + edit + "</th><td>" + template.HTMLEscapeString(plan.Currency) + "</td><td>" + strconv.FormatInt(plan.Monthly, 10) + "</td><td>" + strconv.FormatInt(plan.Yearly, 10) + "</td><td>" + active + "</td><td><form method=\"POST\" action=\"" + base + "/billing/plans/" + id + "/deactivate\"><input type=\"hidden\" name=\"csrf_token\" value=\"" + csrf + "\"><button class=\"btn btn-danger btn-sm\" type=\"submit\">" + i18n.Tr(r, "billing.admin_ui.deactivate") + "</button></form></td></tr>")
	}
	if len(plans) == 0 {
		planRows.WriteString("<tr><td colspan=\"6\">No plans configured.</td></tr>")
	}
	for _, invoice := range invoices {
		controls := ""
		remaining := invoice.TotalMinor - invoice.PaidMinor - invoice.CreditedMinor
		if remaining > 0 && invoice.State != "VOID" {
			controls = "<form method=\"POST\" action=\"" + base + "/billing/invoices/" + template.HTMLEscapeString(invoice.ID) + "/payments\"><input type=\"hidden\" name=\"csrf_token\" value=\"" + csrf + "\"><label>" + i18n.Tr(r, "billing.admin_ui.amount_minor") + " <input type=\"number\" name=\"amount_minor\" min=\"1\" max=\"" + strconv.FormatInt(remaining, 10) + "\" required></label><label>" + i18n.Tr(r, "billing.admin_ui.payment_reference") + " <input name=\"reference\" maxlength=\"200\" required></label><input type=\"hidden\" name=\"currency\" value=\"" + template.HTMLEscapeString(invoice.Currency) + "\"><button class=\"btn btn-secondary btn-sm\" type=\"submit\">" + i18n.Tr(r, "billing.admin_ui.record_manual_payment") + "</button></form>"
			key, keyErr := randomBillingIdempotencyKey()
			if keyErr == nil {
				controls += "<details><summary>" + i18n.Tr(r, "billing.admin_ui.issue_credit_note") + "</summary><form method=\"POST\" action=\"" + base + "/billing/credit-notes\"><input type=\"hidden\" name=\"csrf_token\" value=\"" + csrf + "\"><input type=\"hidden\" name=\"invoice_id\" value=\"" + template.HTMLEscapeString(invoice.ID) + "\"><input type=\"hidden\" name=\"idempotency_key\" value=\"" + key + "\"><label>" + i18n.Tr(r, "billing.admin_ui.credit_amount") + " <input type=\"number\" name=\"amount_minor\" min=\"1\" max=\"" + strconv.FormatInt(remaining, 10) + "\" required></label><label>" + i18n.Tr(r, "billing.admin_ui.reason") + " <input name=\"reason\" maxlength=\"500\" required></label><button class=\"btn btn-secondary btn-sm\" type=\"submit\">" + i18n.Tr(r, "billing.admin_ui.issue_credit_note") + "</button></form></details>"
			}
		}
		invoiceRows.WriteString("<tr><th scope=\"row\">" + template.HTMLEscapeString(invoice.Number) + "</th><td>" + template.HTMLEscapeString(invoice.AccountID) + "</td><td>" + template.HTMLEscapeString(invoice.State) + "</td><td>" + i18n.Trf(r, "billing.admin_ui.paid_credited", "paid", strconv.FormatInt(invoice.PaidMinor, 10), "credited", strconv.FormatInt(invoice.CreditedMinor, 10), "total", strconv.FormatInt(invoice.TotalMinor, 10)) + " " + template.HTMLEscapeString(invoice.Currency) + "</td><td>" + controls + "</td></tr>")
	}
	if len(invoices) == 0 {
		invoiceRows.WriteString("<tr><td colspan=\"5\">No invoices issued.</td></tr>")
	}
	if unknownErr == nil {
		for _, attempt := range unknownAttempts {
			unknownRows.WriteString("<tr><th scope=\"row\">" + template.HTMLEscapeString(attempt.ID) + "</th><td>" + template.HTMLEscapeString(attempt.ProviderID) + "</td><td>" + strconv.FormatInt(attempt.AmountMinor, 10) + " " + template.HTMLEscapeString(attempt.Currency) + "</td><td><form method=\"POST\" action=\"" + base + "/billing/payment-attempts/" + template.HTMLEscapeString(attempt.ID) + "/resolution\"><input type=\"hidden\" name=\"csrf_token\" value=\"" + csrf + "\"><label>" + i18n.Tr(r, "billing.admin_ui.decision") + " <select name=\"decision\"><option value=\"SUCCEEDED\">" + i18n.Tr(r, "billing.admin_ui.confirmed_paid") + "</option><option value=\"FAILED\">" + i18n.Tr(r, "billing.admin_ui.confirmed_failed") + "</option></select></label><label>" + i18n.Tr(r, "billing.admin_ui.evidence_reference") + " <input name=\"evidence_reference\" maxlength=\"500\" required></label><button class=\"btn btn-secondary btn-sm\" type=\"submit\">" + i18n.Tr(r, "billing.admin_ui.resolve") + "</button></form></td></tr>")
		}
	}
	if unknownErr != nil || len(unknownAttempts) == 0 {
		unknownRows.WriteString("<tr><td colspan=\"4\">" + map[bool]string{true: i18n.Tr(r, "billing.admin_ui.attempts_failed"), false: i18n.Tr(r, "billing.admin_ui.attempts_empty")}[unknownErr != nil] + "</td></tr>")
	}
	if accountErr == nil {
		for _, account := range accounts {
			verified := i18n.Tr(r, "billing.admin_ui.unverified")
			if account.TaxIDVerified {
				verified = i18n.Tr(r, "billing.admin_ui.verified")
			}
			action := ""
			if account.TaxID != "" && !account.TaxIDVerified {
				action = "<form method=\"POST\" action=\"" + base + "/billing/accounts/" + template.HTMLEscapeString(account.ID) + "/tax-id/verification\"><input type=\"hidden\" name=\"csrf_token\" value=\"" + csrf + "\"><button class=\"btn btn-secondary btn-sm\" type=\"submit\">" + i18n.Tr(r, "billing.admin_ui.verify_tax_id") + "</button></form>"
			}
			accountRows.WriteString("<tr><th scope=\"row\">" + template.HTMLEscapeString(account.Name) + "</th><td>" + template.HTMLEscapeString(account.OwnerType) + ":" + strconv.FormatInt(account.OwnerID, 10) + "</td><td>" + template.HTMLEscapeString(account.TaxID) + "</td><td>" + verified + "</td><td>" + action + "</td></tr>")
		}
	}
	if accountErr != nil || len(accounts) == 0 {
		accountRows.WriteString("<tr><td colspan=\"5\">" + map[bool]string{true: i18n.Tr(r, "billing.admin_ui.accounts_failed"), false: i18n.Tr(r, "billing.admin_ui.accounts_empty")}[accountErr != nil] + "</td></tr>")
	}
	for _, tax := range taxRates {
		status := i18n.Tr(r, "billing.admin_ui.active")
		if !tax.Active {
			status = i18n.Tr(r, "billing.admin_ui.inactive")
		}
		taxRows.WriteString("<tr><th scope=\"row\">" + template.HTMLEscapeString(tax.Country) + " " + template.HTMLEscapeString(tax.Region) + "</th><td>" + template.HTMLEscapeString(tax.ServiceType) + "</td><td>" + strconv.FormatInt(tax.RateBPS, 10) + " " + i18n.Tr(r, "billing.admin_ui.bps") + "</td><td>" + strconv.FormatInt(tax.ValidFrom, 10) + " – " + strconv.FormatInt(tax.ValidUntil, 10) + "</td><td>" + status + "</td></tr>")
	}
	if len(taxRates) == 0 {
		taxRows.WriteString("<tr><td colspan=\"5\">No tax rules configured.</td></tr>")
	}
	for _, p := range providers {
		state := p.State
		if p.Enabled {
			state = i18n.Trf(r, "billing.admin_ui.enabled_state", "state", state)
		}
		id := template.HTMLEscapeString(p.ID)
		controls := "<form method=\"POST\" action=\"" + base + "/billing/providers/" + id + "/settings\"><input type=\"hidden\" name=\"csrf_token\" value=\"" + csrf + "\"><label><input type=\"checkbox\" name=\"enabled\" value=\"true\"" + billingCheckedIf(p.Enabled) + ">" + i18n.Tr(r, "billing.admin_ui.enabled") + "</label> <label><input type=\"checkbox\" name=\"test_mode\" value=\"true\"" + billingCheckedIf(p.TestMode) + ">" + i18n.Tr(r, "billing.admin_ui.test_mode") + "</label> <label>" + i18n.Tr(r, "billing.admin_ui.priority") + " <input type=\"number\" name=\"priority\" min=\"1\" max=\"10000\" value=\"" + strconv.Itoa(p.Priority) + "\"></label><button class=\"btn btn-secondary btn-sm\" type=\"submit\">" + i18n.Tr(r, "billing.admin_ui.save") + "</button></form>"
		if p.ID != "manual" {
			controls += "<form method=\"POST\" action=\"" + base + "/billing/providers/" + id + "/test\"><input type=\"hidden\" name=\"csrf_token\" value=\"" + csrf + "\"><button class=\"btn btn-secondary btn-sm\" type=\"submit\">" + i18n.Tr(r, "billing.admin_ui.test_saved_credentials") + "</button></form>"
			controls += "<details><summary>" + i18n.Tr(r, "billing.admin_ui.configure_credentials") + "</summary><form method=\"POST\" action=\"" + base + "/billing/providers/" + id + "/credentials\"><input type=\"hidden\" name=\"csrf_token\" value=\"" + csrf + "\">" + providerCredentialInputs(r, p.ID, plans) + "<button class=\"btn btn-secondary\" type=\"submit\">" + i18n.Tr(r, "billing.admin_ui.save_credentials") + "</button></form></details>"
		}
		providerRows.WriteString("<tr><th scope=\"row\">" + template.HTMLEscapeString(p.Name) + "</th><td>" + template.HTMLEscapeString(p.Category) + "</td><td>" + template.HTMLEscapeString(state) + "</td><td>" + strconv.Itoa(p.Priority) + "</td><td>" + controls + "</td></tr>")
	}
	planForm := `<section class="section-card" aria-labelledby="new-billing-plan"><h2 id="new-billing-plan">` + i18n.Tr(r, "billing.admin_ui.create_plan") + `</h2><form method="POST" action="` + base + `/billing/plans"><input type="hidden" name="csrf_token" value="` + csrf + `"><div class="form-group"><label for="billing-plan-id">` + i18n.Tr(r, "billing.admin_ui.plan_id") + `</label><input id="billing-plan-id" name="id" pattern="[a-z][a-z0-9_-]{1,63}" maxlength="64" required></div><div class="form-group"><label for="billing-plan-name">` + i18n.Tr(r, "billing.admin_ui.name") + `</label><input id="billing-plan-name" name="name" maxlength="120" required></div><div class="form-group"><label for="billing-plan-description">` + i18n.Tr(r, "billing.description") + `</label><textarea id="billing-plan-description" name="description" maxlength="2000"></textarea></div><div class="form-group"><label for="billing-plan-currency">` + i18n.Tr(r, "billing.currency") + `</label><input id="billing-plan-currency" name="currency" value="USD" pattern="[A-Za-z]{3}" maxlength="3" required></div><div class="form-group"><label for="billing-plan-monthly">` + i18n.Tr(r, "billing.admin_ui.monthly_price") + `</label><input id="billing-plan-monthly" name="monthly_minor" type="number" min="0" required></div><div class="form-group"><label for="billing-plan-yearly">` + i18n.Tr(r, "billing.admin_ui.yearly_price") + `</label><input id="billing-plan-yearly" name="yearly_minor" type="number" min="0" required></div><div class="form-group"><label for="billing-plan-trial-days">` + i18n.Tr(r, "billing.admin_ui.trial_days") + `</label><input id="billing-plan-trial-days" name="trial_days" type="number" min="0" max="365" value="0"></div><div class="form-group"><label for="billing-plan-grace-days">` + i18n.Tr(r, "billing.admin_ui.grace_days") + `</label><input id="billing-plan-grace-days" name="grace_days" type="number" min="0" max="90" value="7"></div><div class="form-group"><label for="billing-plan-visibility">` + i18n.Tr(r, "billing.admin_ui.availability") + `</label><select id="billing-plan-visibility" name="visibility"><option value="public">` + i18n.Tr(r, "billing.admin_ui.public") + `</option><option value="authenticated">` + i18n.Tr(r, "billing.admin_ui.authenticated_customers") + `</option><option value="hidden">` + i18n.Tr(r, "billing.admin_ui.hidden") + `</option></select></div><button class="btn btn-primary" type="submit">` + i18n.Tr(r, "billing.admin_ui.create_plan") + `</button></form></section>`
	taxForm := `<section class="section-card" aria-labelledby="new-tax-rule"><h2 id="new-tax-rule">` + i18n.Tr(r, "billing.admin_ui.add_tax_rule") + `</h2><form method="POST" action="` + base + `/billing/tax-rates"><input type="hidden" name="csrf_token" value="` + csrf + `"><label>` + i18n.Tr(r, "billing.admin_ui.country_code") + ` <input name="country" pattern="[A-Za-z]{2}" maxlength="2" required></label><label>` + i18n.Tr(r, "billing.admin_ui.region_code") + ` <input name="region" maxlength="80"></label><label>` + i18n.Tr(r, "billing.admin_ui.service_type") + ` <input name="service_type" maxlength="80" required></label><label>` + i18n.Tr(r, "billing.admin_ui.rate_bps") + ` <input name="rate_bps" type="number" min="0" max="10000" required></label><label>` + i18n.Tr(r, "billing.admin_ui.valid_from") + ` <input name="valid_from" type="number" value="` + strconv.FormatInt(time.Now().UTC().Unix(), 10) + `" required></label><label>` + i18n.Tr(r, "billing.admin_ui.valid_until") + ` <input name="valid_until" type="number" value="0"></label><label><input type="checkbox" name="reverse_charge" value="true"> ` + i18n.Tr(r, "billing.admin_ui.reverse_charge") + `</label><button class="btn btn-primary" type="submit">` + i18n.Tr(r, "billing.admin_ui.save_tax_rule") + `</button></form></section>`
	taxProviderForm := `<section class="section-card" aria-labelledby="tax-providers"><h2 id="tax-providers">` + i18n.Tr(r, "billing.admin_ui.tax_credentials_title") + `</h2><p>` + i18n.Tr(r, "billing.admin_ui.tax_credentials_help") + `</p><details><summary>` + i18n.Tr(r, "billing.admin_ui.hmrc_title") + `</summary><form method="POST" action="` + base + `/billing/tax-providers/hmrc/credentials"><input type="hidden" name="csrf_token" value="` + csrf + `"><label>` + i18n.Tr(r, "billing.admin_ui.client_id") + ` <input name="client_id" maxlength="4096" autocomplete="off" required title="` + i18n.Tr(r, "billing.admin_ui.hmrc_client_id_help") + `"></label><label>` + i18n.Tr(r, "billing.admin_ui.client_secret") + ` <input type="password" name="client_secret" maxlength="4096" autocomplete="new-password" required title="` + i18n.Tr(r, "billing.admin_ui.stored_secret_help") + `"></label><label>` + i18n.Tr(r, "billing.admin_ui.environment") + ` <select name="environment"><option value="sandbox">` + i18n.Tr(r, "billing.admin_ui.sandbox") + `</option><option value="production">` + i18n.Tr(r, "billing.admin_ui.production") + `</option></select></label><button class="btn btn-secondary" type="submit">` + i18n.Tr(r, "billing.admin_ui.save_credentials") + `</button></form></details><details><summary>` + i18n.Tr(r, "billing.admin_ui.abr_title") + `</summary><form method="POST" action="` + base + `/billing/tax-providers/abr/credentials"><input type="hidden" name="csrf_token" value="` + csrf + `"><label>` + i18n.Tr(r, "billing.admin_ui.authentication_guid") + ` <input type="password" name="authentication_guid" maxlength="4096" autocomplete="new-password" required title="` + i18n.Tr(r, "billing.admin_ui.abr_guid_help") + `"></label><button class="btn btn-secondary" type="submit">` + i18n.Tr(r, "billing.admin_ui.save_credentials") + `</button></form></details></section>`
	reportCard := `<section class="section-card" aria-labelledby="billing-reports"><h2 id="billing-reports">` + i18n.Tr(r, "billing.admin_ui.billing_report") + `</h2>`
	if reportErr != nil {
		reportCard += `<p role="status">` + i18n.Tr(r, "billing.admin_ui.report_failed") + `</p>`
	} else {
		reportJSON, _ := json.Marshal(report)
		reportCard += `<pre tabindex="0">` + template.HTMLEscapeString(string(reportJSON)) + `</pre>`
	}
	reportCard += `</section>`
	content := `<article class="admin-page"><header class="page-header"><h1>Billing</h1><p class="page-lead">Optional instance monetization. Billing plans never gate or remove application features.</p></header>` + reportCard + `<section class="section-card" aria-labelledby="billing-unknown"><h2 id="billing-unknown">Unresolved payment attempts</h2><p>Check the processor record before choosing a decision; each resolution requires an evidence reference.</p><div class="table-wrapper"><table><thead><tr><th scope="col">Attempt</th><th scope="col">Provider</th><th scope="col">Amount</th><th scope="col">Resolution</th></tr></thead><tbody>` + unknownRows.String() + `</tbody></table></div></section><section class="section-card" aria-labelledby="billing-accounts"><h2 id="billing-accounts">Customer accounts and tax ID verification</h2><div class="table-wrapper"><table><thead><tr><th scope="col">Customer</th><th scope="col">Owner</th><th scope="col">Tax ID</th><th scope="col">Status</th><th scope="col">Action</th></tr></thead><tbody>` + accountRows.String() + `</tbody></table></div></section>` + taxProviderForm + `<section class="section-card" aria-labelledby="billing-plans"><h2 id="billing-plans">Plans</h2><div class="table-wrapper"><table><thead><tr><th scope="col">Plan</th><th scope="col">Currency</th><th scope="col">Monthly minor units</th><th scope="col">Yearly minor units</th><th scope="col">Status</th><th scope="col">Actions</th></tr></thead><tbody>` + planRows.String() + `</tbody></table></div></section>` + planForm + `<section class="section-card" aria-labelledby="billing-invoices"><h2 id="billing-invoices">Invoices</h2><div class="table-wrapper"><table><thead><tr><th scope="col">Invoice</th><th scope="col">Account</th><th scope="col">State</th><th scope="col">Paid / credited / total</th><th scope="col">Actions</th></tr></thead><tbody>` + invoiceRows.String() + `</tbody></table></div></section><section class="section-card" aria-labelledby="billing-tax-rules"><h2 id="billing-tax-rules">Tax rules</h2><div class="table-wrapper"><table><thead><tr><th scope="col">Jurisdiction</th><th scope="col">Service type</th><th scope="col">Rate</th><th scope="col">Validity</th><th scope="col">Status</th></tr></thead><tbody>` + taxRows.String() + `</tbody></table></div></section>` + taxForm + `<section class="section-card" aria-labelledby="billing-providers"><h2 id="billing-providers">Providers</h2><p>External processors are disabled until credentials are configured and validated. Manual invoices remain available without a processor. Provider credentials are write-only and encrypted at rest.</p><div class="table-wrapper"><table><thead><tr><th scope="col">Provider</th><th scope="col">Category</th><th scope="col">Status</th><th scope="col">Priority</th><th scope="col">Configuration</th></tr></thead><tbody>` + providerRows.String() + `</tbody></table></div></section></article>`
	content = localizeBillingAdminCopy(r, content)
	h.adminLayout(w, r, i18n.Tr(r, "billing.page_title"), "/billing", template.HTML(content), "", "")
}

func localizeBillingAdminCopy(r *http.Request, content string) string {
	translations := map[string]string{
		"Plans": "billing.admin_ui.plans", "Plan": "billing.plan", "Invoices": "billing.invoices_title", "Tax rules": "billing.admin_ui.tax_rules",
		"Providers": "billing.admin_ui.providers", "Billing": "billing.page_title",
		"Currency": "billing.currency", "Description": "billing.description", "Monthly minor units": "billing.monthly_minor_units",
		"Yearly minor units": "billing.yearly_minor_units", "Invoice": "billing.invoice", "Account": "billing.admin_ui.account",
		"Provider": "billing.provider", "Status": "billing.status", "State": "billing.status", "Action": "billing.action", "Actions": "billing.admin_ui.actions",
		"Paid": "billing.paid", "Tax": "billing.tax", "Total": "billing.total", "Quantity": "billing.quantity",
		"Paid / credited / total": "billing.admin_ui.paid_credited_total",
		"Subtotal":                "billing.subtotal", "Attempt": "billing.admin_ui.attempt", "Amount": "billing.admin_ui.amount",
		"Resolution": "billing.admin_ui.resolution", "Customer": "billing.admin_ui.customer", "Owner": "billing.admin_ui.owner",
		"Tax ID": "billing.admin_ui.tax_id", "Jurisdiction": "billing.admin_ui.jurisdiction", "Service type": "billing.admin_ui.service_type",
		"Rate": "billing.admin_ui.rate", "Validity": "billing.admin_ui.validity", "Category": "billing.admin_ui.category",
		"Priority": "billing.admin_ui.priority", "Configuration": "billing.admin_ui.configuration",
		"Unresolved payment attempts": "billing.admin_ui.unresolved_title",
		"Check the processor record before choosing a decision; each resolution requires an evidence reference.": "billing.admin_ui.unresolved_help",
		"Customer accounts and tax ID verification":                                                              "billing.admin_ui.customer_accounts_title",
		"Optional instance monetization. Billing plans never gate or remove application features.":               "billing.admin_ui.billing_lead",
		"External processors are disabled until credentials are configured and validated. Manual invoices remain available without a processor. Provider credentials are write-only and encrypted at rest.": "billing.admin_ui.provider_copy",
		"No plans configured.": "billing.admin_ui.no_plans", "No invoices issued.": "billing.admin_ui.no_invoices",
		"No tax rules configured.": "billing.admin_ui.no_tax_rules",
	}
	replacer := make([]string, 0, len(translations)*2)
	phrases := make([]string, 0, len(translations))
	for phrase := range translations {
		phrases = append(phrases, phrase)
	}
	sort.Slice(phrases, func(i, j int) bool { return len(phrases[i]) > len(phrases[j]) })
	for _, phrase := range phrases {
		key := translations[phrase]
		replacer = append(replacer, phrase, template.HTMLEscapeString(i18n.Tr(r, key)))
	}
	return strings.NewReplacer(replacer...).Replace(content)
}

func billingCheckedIf(value bool) string {
	if value {
		return " checked"
	}
	return ""
}
func billingSelectedIf(value bool) string {
	if value {
		return " selected"
	}
	return ""
}

func providerCredentialInputs(r *http.Request, provider string, plans []service.BillingPlan) string {
	var fields []string
	switch provider {
	case "stripe":
		fields = []string{"api_key", "webhook_secret"}
	case "paypal":
		fields = []string{"client_id", "client_secret", "webhook_id"}
	case "paddle":
		fields = []string{"api_key", "webhook_secret", "checkout_domain"}
		for _, plan := range plans {
			if plan.Active {
				fields = append(fields, "price_id_"+plan.ID)
			}
		}
	default:
		return ""
	}
	var out strings.Builder
	for _, key := range fields {
		labelKey := ""
		switch key {
		case "api_key":
			labelKey = "billing.admin_ui.credential_api_key"
		case "webhook_secret":
			labelKey = "billing.admin_ui.credential_webhook_secret"
		case "client_id":
			labelKey = "billing.admin_ui.credential_client_id"
		case "client_secret":
			labelKey = "billing.admin_ui.credential_client_secret"
		case "webhook_id":
			labelKey = "billing.admin_ui.credential_webhook_id"
		case "checkout_domain":
			labelKey = "billing.admin_ui.credential_checkout_domain"
		}
		label := i18n.Tr(r, labelKey)
		if strings.HasPrefix(key, "price_id_") {
			label = i18n.Trf(r, "billing.admin_ui.credential_price_id", "plan", strings.TrimPrefix(key, "price_id_"))
		}
		typeAttr := "password"
		if key == "checkout_domain" {
			typeAttr = "text"
		}
		out.WriteString("<div class=\"form-group\"><label for=\"billing-" + provider + "-" + key + "\">" + template.HTMLEscapeString(label) + "</label><input type=\"" + typeAttr + "\" autocomplete=\"new-password\" id=\"billing-" + provider + "-" + key + "\" name=\"" + key + "\" maxlength=\"4096\"" + requiredIf(!strings.HasPrefix(key, "price_id_")) + "></div>")
	}
	return out.String()
}

func requiredIf(required bool) string {
	if required {
		return " required"
	}
	return ""
}

func (h *AdminHandler) BillingPlanForm(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_plan_form"), http.StatusBadRequest)
		return
	}
	monthly, err1 := strconv.ParseInt(r.FormValue("monthly_minor"), 10, 64)
	yearly, err2 := strconv.ParseInt(r.FormValue("yearly_minor"), 10, 64)
	trialDays, err3 := strconv.Atoi(r.FormValue("trial_days"))
	graceDays, err4 := strconv.Atoi(r.FormValue("grace_days"))
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		h.BillingPage(w, r)
		return
	}
	plan := service.BillingPlan{ID: r.FormValue("id"), Name: r.FormValue("name"), Description: r.FormValue("description"), Currency: r.FormValue("currency"), Monthly: monthly, Yearly: yearly, TrialDays: trialDays, GraceDays: graceDays, Visibility: r.FormValue("visibility"), Active: true}
	createdPlan, err := h.billingService.CreatePlan(r.Context(), plan)
	if err != nil {
		h.BillingPage(w, r)
		return
	}
	plan = createdPlan
	h.recordAudit(r, &admin.ID, "billing.plan_created", "billing plan", plan.ID)
	http.Redirect(w, r, h.basePath()+"/billing?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) BillingPlanDeactivateForm(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err := h.billingService.DeactivatePlan(r.Context(), chi.URLParam(r, "plan_id")); err != nil {
		h.BillingPage(w, r)
		return
	}
	h.recordAudit(r, &admin.ID, "billing.plan_deactivated", "billing plan", chi.URLParam(r, "plan_id"))
	http.Redirect(w, r, h.basePath()+"/billing?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) BillingPlanUpdateForm(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_plan_form"), http.StatusBadRequest)
		return
	}
	monthly, err1 := strconv.ParseInt(r.FormValue("monthly_minor"), 10, 64)
	yearly, err2 := strconv.ParseInt(r.FormValue("yearly_minor"), 10, 64)
	trial, err3 := strconv.Atoi(r.FormValue("trial_days"))
	grace, err4 := strconv.Atoi(r.FormValue("grace_days"))
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		h.BillingPage(w, r)
		return
	}
	plan := service.BillingPlan{ID: chi.URLParam(r, "plan_id"), Name: r.FormValue("name"), Description: r.FormValue("description"), Currency: r.FormValue("currency"), Monthly: monthly, Yearly: yearly, TrialDays: trial, GraceDays: grace, Visibility: r.FormValue("visibility"), Active: true}
	if err := h.billingService.UpdatePlan(r.Context(), plan); err != nil {
		h.BillingPage(w, r)
		return
	}
	h.recordAudit(r, &admin.ID, "billing.plan_updated", "billing plan", plan.ID)
	http.Redirect(w, r, h.basePath()+"/billing?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) BillingProviderCredentialsForm(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_provider_form"), http.StatusBadRequest)
		return
	}
	provider := chi.URLParam(r, "provider_id")
	keys := map[string][]string{"stripe": {"api_key", "webhook_secret"}, "paypal": {"client_id", "client_secret", "webhook_id"}, "paddle": {"api_key", "webhook_secret", "checkout_domain"}}
	if provider == "paddle" {
		plans, err := h.billingService.ListPlans(r.Context(), true)
		if err != nil {
			h.BillingPage(w, r)
			return
		}
		for _, plan := range plans {
			if plan.Active {
				keys[provider] = append(keys[provider], "price_id_"+plan.ID)
			}
		}
	}
	credentials := make(map[string]string)
	for _, key := range keys[provider] {
		if value := strings.TrimSpace(r.FormValue(key)); value != "" {
			credentials[key] = value
		}
	}
	if err := h.billingService.SaveProviderCredentials(r.Context(), provider, credentials, "admin", strconv.FormatInt(admin.ID, 10), realClientIP(r)); err != nil {
		h.BillingPage(w, r)
		return
	}
	h.recordAudit(r, &admin.ID, "billing.provider_credentials_saved", "billing provider", provider)
	http.Redirect(w, r, h.basePath()+"/billing?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) BillingProviderTestForm(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	_ = h.billingService.TestProvider(r.Context(), chi.URLParam(r, "provider_id"), "admin", strconv.FormatInt(admin.ID, 10), realClientIP(r))
	http.Redirect(w, r, h.basePath()+"/billing", http.StatusSeeOther)
}

func (h *AdminHandler) BillingManualPaymentForm(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_payment_form"), http.StatusBadRequest)
		return
	}
	amount, err := strconv.ParseInt(r.FormValue("amount_minor"), 10, 64)
	if err != nil {
		h.BillingPage(w, r)
		return
	}
	if err := h.billingService.RecordManualPayment(r.Context(), chi.URLParam(r, "invoice_id"), amount, r.FormValue("currency"), r.FormValue("reference"), "admin", strconv.FormatInt(admin.ID, 10), realClientIP(r)); err != nil {
		h.BillingPage(w, r)
		return
	}
	h.recordAudit(r, &admin.ID, "billing.manual_payment_recorded", "invoice", chi.URLParam(r, "invoice_id"))
	http.Redirect(w, r, h.basePath()+"/billing?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) BillingCreditNoteForm(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_credit_note_form"), http.StatusBadRequest)
		return
	}
	amount, err := strconv.ParseInt(r.FormValue("amount_minor"), 10, 64)
	if err != nil {
		h.BillingPage(w, r)
		return
	}
	if _, err = h.billingService.CreateCreditNote(r.Context(), r.FormValue("invoice_id"), amount, r.FormValue("reason"), "admin", strconv.FormatInt(admin.ID, 10), realClientIP(r), r.FormValue("idempotency_key")); err != nil {
		h.BillingPage(w, r)
		return
	}
	http.Redirect(w, r, h.basePath()+"/billing?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) BillingUnknownAttemptForm(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_resolution_form"), http.StatusBadRequest)
		return
	}
	if err := h.billingService.ResolveUnknownPaymentAttempt(r.Context(), chi.URLParam(r, "attempt_id"), r.FormValue("decision"), r.FormValue("evidence_reference"), "admin", strconv.FormatInt(admin.ID, 10), realClientIP(r)); err != nil {
		h.BillingPage(w, r)
		return
	}
	http.Redirect(w, r, h.basePath()+"/billing?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) BillingTaxProviderCredentialsForm(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_tax_provider_credentials"), http.StatusBadRequest)
		return
	}
	credentials := map[string]string{}
	provider := chi.URLParam(r, "provider_id")
	switch provider {
	case "hmrc":
		credentials["client_id"] = r.FormValue("client_id")
		credentials["client_secret"] = r.FormValue("client_secret")
		credentials["environment"] = r.FormValue("environment")
	case "abr":
		credentials["authentication_guid"] = r.FormValue("authentication_guid")
	}
	if err := h.billingService.SaveTaxProviderCredentials(r.Context(), provider, credentials, "admin", strconv.FormatInt(admin.ID, 10), realClientIP(r)); err != nil {
		h.BillingPage(w, r)
		return
	}
	http.Redirect(w, r, h.basePath()+"/billing?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) BillingTaxIDVerificationForm(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err := h.billingService.VerifyAccountTaxID(r.Context(), chi.URLParam(r, "account_id"), "admin", strconv.FormatInt(admin.ID, 10), realClientIP(r)); err != nil {
		h.BillingPage(w, r)
		return
	}
	http.Redirect(w, r, h.basePath()+"/billing?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) BillingTaxRateForm(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_tax_rule_form"), http.StatusBadRequest)
		return
	}
	rate, err1 := strconv.ParseInt(r.FormValue("rate_bps"), 10, 64)
	validFrom, err2 := strconv.ParseInt(r.FormValue("valid_from"), 10, 64)
	validUntil, err3 := strconv.ParseInt(r.FormValue("valid_until"), 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		h.BillingPage(w, r)
		return
	}
	err := h.billingService.SetTaxRateBy(r.Context(), r.FormValue("country"), r.FormValue("region"), r.FormValue("service_type"), rate, r.FormValue("reverse_charge") == "true", validFrom, validUntil, "admin", strconv.FormatInt(admin.ID, 10), realClientIP(r))
	if err != nil {
		h.BillingPage(w, r)
		return
	}
	http.Redirect(w, r, h.basePath()+"/billing?saved=1", http.StatusSeeOther)
}

func (h *AdminHandler) BillingProviderSettingsForm(w http.ResponseWriter, r *http.Request) {
	admin := h.getAdminFromSession(r)
	if admin == nil {
		http.Redirect(w, r, h.basePath(), http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, i18n.Tr(r, "billing.handler.invalid_provider_settings"), http.StatusBadRequest)
		return
	}
	priority, err := strconv.Atoi(r.FormValue("priority"))
	if err != nil {
		h.BillingPage(w, r)
		return
	}
	err = h.billingService.ConfigureProvider(r.Context(), chi.URLParam(r, "provider_id"), r.FormValue("enabled") == "true", r.FormValue("test_mode") == "true", priority, "admin", strconv.FormatInt(admin.ID, 10), realClientIP(r))
	if err != nil {
		h.BillingPage(w, r)
		return
	}
	http.Redirect(w, r, h.basePath()+"/billing?saved=1", http.StatusSeeOther)
}
