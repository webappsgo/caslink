package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/common/jsonutil"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/geoip"
)

var geoIPPresetName = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
var geoIPContentID = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}:[A-Za-z0-9_-]{1,128}$`)
var geoIPCountryCodes = func() map[string]struct{} {
	codes := strings.Fields("AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW")
	result := make(map[string]struct{}, len(codes))
	for _, code := range codes {
		result[code] = struct{}{}
	}
	return result
}()

func (h *AdminHandler) renderGeoIPPolicyPage(w http.ResponseWriter, r *http.Request, flash, errorMessage string) {
	h.renderGeoIPPolicy(w, r, h.cfg.Server.GeoIP, flash, errorMessage)
}

func (h *AdminHandler) renderGeoIPPolicy(w http.ResponseWriter, r *http.Request, policy config.GeoIPConfig, flash, errorMessage string) {
	if r.URL.Query().Get("saved") == "1" {
		flash = i18n.Tr(r, "admin_config.ui.geoip_saved")
	} else if r.URL.Query().Get("queued") == "1" {
		flash = i18n.Tr(r, "admin_config.ui.task_queued")
	}
	escape := template.HTMLEscapeString
	var presetLines []string
	presetNames := make([]string, 0, len(policy.Presets))
	for name := range policy.Presets {
		presetNames = append(presetNames, name)
	}
	sort.Strings(presetNames)
	for _, name := range presetNames {
		presetLines = append(presetLines, name+": "+strings.Join(policy.Presets[name], ","))
	}
	var presetOptions strings.Builder
	for _, name := range presetNames {
		fmt.Fprintf(&presetOptions, `<option value="%s">%s</option>`, escape(name), escape(name))
	}
	var restrictions []string
	restrictionNames := make([]string, 0, len(policy.ContentRestrictions))
	for key := range policy.ContentRestrictions {
		restrictionNames = append(restrictionNames, key)
	}
	sort.Strings(restrictionNames)
	for _, key := range restrictionNames {
		restrictions = append(restrictions, key+": "+strings.Join(policy.ContentRestrictions[key], ","))
	}
	content := fmt.Sprintf(`<h1 class="page-title">%s</h1>
<p>%s</p>
<form method="post" action="%s/network/geoip">
<input type="hidden" name="csrf_token" value="%s">
<section class="section-card"><h2>%s</h2>
<label for="geoip-deny">%s</label><textarea id="geoip-deny" name="deny_countries" rows="5">%s</textarea>
<label for="geoip-allow">%s</label><textarea id="geoip-allow" name="allow_countries" rows="5">%s</textarea>
<label for="geoip-unknown">%s</label><select id="geoip-unknown" name="unknown"><option value="allow"%s>%s</option><option value="block"%s>%s</option></select>
<label for="geoip-tor">%s</label><select id="geoip-tor" name="tor"><option value="allow"%s>%s</option><option value="block"%s>%s</option></select>
<label for="geoip-restrictions">%s</label><textarea id="geoip-restrictions" name="content_restrictions" rows="6">%s</textarea>
<label for="geoip-presets">%s</label><textarea id="geoip-presets" name="presets" rows="6">%s</textarea>
<label for="geoip-apply-preset">%s</label><select id="geoip-apply-preset" name="selected_preset"><option value=""></option>%s</select><select name="preset_apply_source"><option value="deny">%s</option><option value="allow">%s</option></select><div class="form-actions"><button class="btn btn-secondary" type="submit" name="action" value="load_preset">%s</button></div>
<label for="geoip-preset-name">%s</label><input id="geoip-preset-name" name="preset_name" maxlength="64">
<label for="geoip-preset-source">%s</label><select id="geoip-preset-source" name="preset_source"><option value="deny">%s</option><option value="allow">%s</option></select>
<div class="form-actions"><button class="btn btn-primary" type="submit">%s</button></div></section></form>`,
		escape(i18n.Tr(r, "admin.geoip_page.title")),
		escape(i18n.Tr(r, "admin.geoip_page.country_code_help")),
		escape(h.basePath()), escape(csrfTokenFromRequest(r)),
		escape(i18n.Tr(r, "admin_config.ui.country_filtering")),
		escape(i18n.Tr(r, "admin.geoip_page.deny_countries")), escape(strings.Join(policy.DenyCountries, "\n")),
		escape(i18n.Tr(r, "admin.geoip_page.allow_countries")), escape(strings.Join(policy.AllowCountries, "\n")),
		escape(i18n.Tr(r, "admin.geoip_page.unknown_behavior")), selectedIf(policy.UnknownBehavior != "block"), escape(i18n.Tr(r, "admin.geoip_page.behavior_allow")), selectedIf(policy.UnknownBehavior == "block"), escape(i18n.Tr(r, "admin.geoip_page.behavior_block")),
		escape(i18n.Tr(r, "admin.geoip_page.tor_behavior")), selectedIf(policy.TorBehavior != "block"), escape(i18n.Tr(r, "admin.geoip_page.behavior_allow")), selectedIf(policy.TorBehavior == "block"), escape(i18n.Tr(r, "admin.geoip_page.behavior_block")),
		escape(i18n.Tr(r, "admin.geoip_page.content_restrictions")), escape(strings.Join(restrictions, "\n")),
		escape(i18n.Tr(r, "admin.geoip_page.presets")), escape(strings.Join(presetLines, "\n")),
		escape(i18n.Tr(r, "admin.geoip_page.presets")), presetOptions.String(), escape(i18n.Tr(r, "admin.geoip_page.deny_list")), escape(i18n.Tr(r, "admin.geoip_page.allow_list")), escape(i18n.Tr(r, "admin.geoip_page.apply_preset")),
		escape(i18n.Tr(r, "admin.geoip_page.preset_name")), escape(i18n.Tr(r, "admin.geoip_page.preset_source")), escape(i18n.Tr(r, "admin.geoip_page.deny_list")), escape(i18n.Tr(r, "admin.geoip_page.allow_list")),
		escape(i18n.Tr(r, "common.save")),
	)
	content += `<section class="section-card"><h2>` + escape(i18n.Tr(r, "admin.geoip_page.databases")) + `</h2><div class="table-wrap"><table><thead><tr><th>` + escape(i18n.Tr(r, "admin.geoip_page.database_file")) + `</th><th>` + escape(i18n.Tr(r, "admin.geoip_page.database_type")) + `</th><th>` + escape(i18n.Tr(r, "admin.geoip_page.database_build")) + `</th><th>` + escape(i18n.Tr(r, "admin.geoip_page.database_size_label")) + `</th></tr></thead><tbody>`
	for _, status := range geoIPDatabaseStatus(h.geoipService) {
		content += fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td>%v</td><td>%v</td></tr>`, escape(fmt.Sprint(status["file"])), escape(fmt.Sprint(status["database_type"])), status["build_epoch"], status["size"])
	}
	content += `</tbody></table></div><form method="post" action="` + escape(h.basePath()+"/network/geoip/update") + `"><input type="hidden" name="csrf_token" value="` + escape(csrfTokenFromRequest(r)) + `"><div class="form-actions"><button class="btn btn-secondary" type="submit">` + escape(i18n.Tr(r, "admin.geoip_page.update_databases")) + `</button></div></form></section>`
	h.adminLayout(w, r, i18n.Tr(r, "admin.geoip_page.title"), "/network/geoip", template.HTML(content), flash, errorMessage)
}

func splitGeoIPCodes(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' ' })
}

func parseGeoIPRestrictions(value string) (map[string][]string, error) {
	result := map[string][]string{}
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, values, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(key) == "" {
			return nil, errors.New("invalid content restriction")
		}
		result[strings.TrimSpace(key)] = splitGeoIPCodes(values)
	}
	return result, nil
}

func parseGeoIPPresets(value string) (map[string][]string, error) {
	result := map[string][]string{}
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, values, ok := strings.Cut(line, ":")
		if !ok {
			return nil, errors.New("invalid GeoIP preset")
		}
		name = strings.TrimSpace(name)
		if _, exists := result[name]; exists {
			return nil, errors.New("duplicate GeoIP preset")
		}
		result[name] = splitGeoIPCodes(values)
	}
	return result, nil
}

func validateGeoIPPolicy(policy config.GeoIPConfig) error {
	if policy.UnknownBehavior != "allow" && policy.UnknownBehavior != "block" {
		return errors.New("invalid unknown behavior")
	}
	if policy.TorBehavior != "allow" && policy.TorBehavior != "block" {
		return errors.New("invalid Tor behavior")
	}
	for _, code := range append(append([]string{}, policy.AllowCountries...), policy.DenyCountries...) {
		if !validGeoIPCountry(code) {
			return fmt.Errorf("invalid country code %q", code)
		}
	}
	if len(policy.Presets) > 0 {
		for name, codes := range policy.Presets {
			if !geoIPPresetName.MatchString(name) || codes == nil || len(codes) > 250 {
				return fmt.Errorf("invalid preset %q", name)
			}
			for _, code := range codes {
				if !validGeoIPCountry(code) {
					return fmt.Errorf("invalid country code %q in preset", code)
				}
			}
		}
	}
	for key, ids := range policy.ContentRestrictions {
		if ids == nil || (key != "UNKNOWN" && key != "TOR" && !validGeoIPCountry(key)) {
			return fmt.Errorf("invalid restriction country %q", key)
		}
		for _, id := range ids {
			if !geoIPContentID.MatchString(id) {
				return fmt.Errorf("invalid content ID %q", id)
			}
		}
	}
	return nil
}

func validGeoIPCountry(code string) bool {
	if code != strings.ToUpper(code) {
		return false
	}
	_, ok := geoIPCountryCodes[code]
	return ok
}

func (h *AdminHandler) saveGeoIPPolicy(r *http.Request, policy config.GeoIPConfig) error {
	admin := h.getAdminFromSession(r)
	actor := "api"
	if admin != nil {
		actor = admin.Username
	}
	if policy.DenyCountries == nil {
		policy.DenyCountries = []string{}
	}
	if policy.AllowCountries == nil {
		policy.AllowCountries = []string{}
	}
	if policy.ContentRestrictions == nil {
		policy.ContentRestrictions = map[string][]string{}
	}
	if policy.Presets == nil {
		policy.Presets = map[string][]string{}
	}
	values := map[string]any{
		"geoip.deny_countries":       policy.DenyCountries,
		"geoip.allow_countries":      policy.AllowCountries,
		"geoip.unknown":              policy.UnknownBehavior,
		"geoip.tor":                  policy.TorBehavior,
		"geoip.content_restrictions": policy.ContentRestrictions,
		"geoip.presets":              policy.Presets,
	}
	storeValues := make(map[string]string, len(values))
	for key, value := range values {
		encoded, err := json.Marshal(value)
		if err != nil {
			return err
		}
		storeValues[key] = string(encoded)
	}
	if h.store == nil {
		return errors.New("GeoIP configuration store is unavailable")
	}
	if h.store.ClusterEnabled() {
		if err := h.store.SetConfigValues(storeValues, actor); err != nil {
			return err
		}
	} else {
		if err := config.SetConfigValues(h.configDir, values); err != nil {
			return err
		}
	}
	h.cfg.Server.GeoIP = policy
	if h.geoipService != nil {
		h.geoipService.SetConfig(policy)
	}
	return nil
}

func (h *AdminHandler) APIAdminGeoIP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		policy := h.cfg.Server.GeoIP
		if policy.DenyCountries == nil {
			policy.DenyCountries = []string{}
		}
		if policy.AllowCountries == nil {
			policy.AllowCountries = []string{}
		}
		if policy.ContentRestrictions == nil {
			policy.ContentRestrictions = map[string][]string{}
		}
		if policy.Presets == nil {
			policy.Presets = map[string][]string{}
		}
		jsonAdminOK(w, map[string]any{
			"deny_countries": policy.DenyCountries, "allow_countries": policy.AllowCountries,
			"unknown": policy.UnknownBehavior, "tor": policy.TorBehavior,
			"content_restrictions": policy.ContentRestrictions, "presets": policy.Presets,
			"databases": geoIPDatabaseStatus(h.geoipService),
		})
	case http.MethodPatch:
		h.patchGeoIPPolicy(w, r)
	default:
		w.Header().Set("Allow", "GET, PATCH")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *AdminHandler) patchGeoIPPolicy(w http.ResponseWriter, r *http.Request) {
	var body map[string]json.RawMessage
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	if decoder.Decode(&body) != nil || body == nil {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "admin_config.invalid_json"))
		return
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		jsonAdminErr(w, http.StatusBadRequest, "INVALID_JSON", i18n.Tr(r, "admin_config.invalid_json"))
		return
	}
	policy := h.cfg.Server.GeoIP
	for key, raw := range body {
		var err error
		switch key {
		case "deny_countries":
			err = json.Unmarshal(raw, &policy.DenyCountries)
		case "allow_countries":
			err = json.Unmarshal(raw, &policy.AllowCountries)
		case "unknown":
			err = json.Unmarshal(raw, &policy.UnknownBehavior)
		case "tor":
			err = json.Unmarshal(raw, &policy.TorBehavior)
		case "content_restrictions":
			err = json.Unmarshal(raw, &policy.ContentRestrictions)
		case "presets":
			err = json.Unmarshal(raw, &policy.Presets)
		default:
			jsonAdminErr(w, http.StatusBadRequest, "UNKNOWN_FIELD", i18n.Tr(r, "admin_config.invalid_form"))
			return
		}
		if err != nil || string(bytes.TrimSpace(raw)) == "null" {
			jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", i18n.Tr(r, "admin_config.invalid_form"))
			return
		}
	}
	if err := validateGeoIPPolicy(policy); err != nil {
		jsonAdminErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", i18n.Tr(r, "admin_config.invalid_form"))
		return
	}
	if err := h.saveGeoIPPolicy(r, policy); err != nil {
		jsonAdminErr(w, http.StatusInternalServerError, "SAVE_FAILED", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	if policy.DenyCountries == nil {
		policy.DenyCountries = []string{}
	}
	if policy.AllowCountries == nil {
		policy.AllowCountries = []string{}
	}
	if policy.ContentRestrictions == nil {
		policy.ContentRestrictions = map[string][]string{}
	}
	if policy.Presets == nil {
		policy.Presets = map[string][]string{}
	}
	jsonAdminOK(w, map[string]any{"deny_countries": policy.DenyCountries, "allow_countries": policy.AllowCountries, "unknown": policy.UnknownBehavior, "tor": policy.TorBehavior, "content_restrictions": policy.ContentRestrictions, "presets": policy.Presets})
}

func (h *AdminHandler) APIAdminGeoIPUpdate(w http.ResponseWriter, r *http.Request) {
	if h.scheduler == nil {
		jsonAdminErr(w, http.StatusServiceUnavailable, "SCHEDULER_UNAVAILABLE", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	if err := h.scheduler.RunNow("geoip_update"); err != nil {
		jsonAdminErr(w, http.StatusConflict, "TASK_UNAVAILABLE", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	w.WriteHeader(http.StatusAccepted)
	_ = jsonutil.Write(w, map[string]any{"ok": true, "data": map[string]any{"queued": true}})
}

func (h *AdminHandler) ConfigNetworkGeoIPUpdate(w http.ResponseWriter, r *http.Request) {
	if h.scheduler == nil || h.scheduler.RunNow("geoip_update") != nil {
		h.renderGeoIPPolicyPage(w, r, "", i18n.Tr(r, "admin_config.save_failed"))
		return
	}
	http.Redirect(w, r, h.basePath()+"/network/geoip?queued=1", http.StatusSeeOther)
}

func (h *AdminHandler) AdminGeoIPStatus(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Method, http.MethodGet) {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	jsonAdminOK(w, map[string]any{"databases": geoIPDatabaseStatus(h.geoipService)})
}

func geoIPDatabaseStatus(service *geoip.Service) []map[string]any {
	if service == nil {
		return []map[string]any{}
	}
	return service.DatabaseStatuses()
}
