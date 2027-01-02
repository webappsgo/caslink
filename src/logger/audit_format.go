package logger

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type ocsfEventMapping struct {
	classUID  int
	className string
	activity  int
	mapped    bool
}

func (event *AuditEvent) UnmarshalJSON(data []byte) error {
	var ocsf struct {
		Time     int64 `json:"time"`
		Severity int   `json:"severity_id"`
		Status   int   `json:"status_id"`
		Metadata struct {
			UID       string `json:"uid"`
			EventCode string `json:"event_code"`
		} `json:"metadata"`
		Actor struct {
			User struct {
				UID  string `json:"uid"`
				Type string `json:"type"`
			} `json:"user"`
		} `json:"actor"`
		HTTPRequest struct {
			UserAgent string `json:"user_agent"`
		} `json:"http_request"`
		Unmapped struct {
			Category string       `json:"category"`
			Source   string       `json:"source"`
			Details  any          `json:"details"`
			Reason   string       `json:"reason"`
			NodeID   string       `json:"node_id"`
			Target   *AuditTarget `json:"target"`
			Prev     string       `json:"prev"`
		} `json:"unmapped"`
		SrcEndpoint struct {
			IP string `json:"ip"`
		} `json:"src_endpoint"`
	}
	if err := json.Unmarshal(data, &ocsf); err != nil || ocsf.Metadata.EventCode == "" {
		if err != nil {
			return err
		}
		return fmt.Errorf("audit event has no event code")
	}
	severity := map[int]string{1: "info", 3: "warn", 4: "error", 5: "critical"}[ocsf.Severity]
	result := "failure"
	if ocsf.Status == 1 {
		result = "success"
	}
	*event = AuditEvent{
		ID: ocsf.Metadata.UID, Time: time.UnixMilli(ocsf.Time).UTC().Format(time.RFC3339Nano),
		Event: ocsf.Metadata.EventCode, Category: ocsf.Unmapped.Category, Severity: severity,
		Actor:  AuditActor{Type: ocsf.Actor.User.Type, ID: ocsf.Actor.User.UID, IP: ocsf.SrcEndpoint.IP, UserAgent: ocsf.HTTPRequest.UserAgent},
		Target: ocsf.Unmapped.Target, Details: ocsf.Unmapped.Details, Result: result,
		NodeID: ocsf.Unmapped.NodeID, Reason: ocsf.Unmapped.Reason, Source: ocsf.Unmapped.Source, Prev: ocsf.Unmapped.Prev,
	}
	return nil
}

func DecodeAuditLine(data []byte) (AuditEvent, error) {
	line := strings.TrimSpace(string(data))
	if strings.HasPrefix(line, "CEF:0|") {
		return decodeCEFAuditLine(line)
	}
	var event AuditEvent
	if err := json.Unmarshal(data, &event); err != nil {
		return AuditEvent{}, err
	}
	return event, nil
}

func decodeCEFAuditLine(line string) (AuditEvent, error) {
	parts := strings.SplitN(line, "|", 8)
	if len(parts) != 8 || parts[0] != "CEF:0" || strings.TrimSpace(parts[4]) == "" {
		return AuditEvent{}, fmt.Errorf("invalid CEF audit header")
	}
	severityID, err := strconv.Atoi(parts[6])
	if err != nil {
		return AuditEvent{}, fmt.Errorf("invalid CEF audit severity")
	}
	severity := map[int]string{3: "info", 6: "warn", 8: "error", 10: "critical"}[severityID]
	if severity == "" {
		return AuditEvent{}, fmt.Errorf("invalid CEF audit severity")
	}
	values := map[string]string{}
	extension := parts[7]
	for _, field := range strings.Fields(extension) {
		key, value, ok := strings.Cut(field, "=")
		if ok {
			values[key] = cefUnescape(value)
		}
	}
	if detailsAt := strings.Index(extension, " cs2="); detailsAt >= 0 {
		values["cs2"] = cefUnescape(extension[detailsAt+5:])
	}
	if messageAt := strings.Index(extension, " msg="); messageAt >= 0 {
		messageEnd := strings.Index(extension[messageAt+5:], " cs1Label=")
		if messageEnd >= 0 {
			values["msg"] = cefUnescape(extension[messageAt+5 : messageAt+5+messageEnd])
		} else {
			values["msg"] = cefUnescape(extension[messageAt+5:])
		}
	}
	timestamp, err := strconv.ParseInt(values["rt"], 10, 64)
	if err != nil || timestamp <= 0 || values["externalId"] == "" || values["cat"] == "" || (values["outcome"] != "success" && values["outcome"] != "failure") || len(values["cs1"]) != 64 {
		return AuditEvent{}, fmt.Errorf("invalid CEF audit extension")
	}
	for _, char := range values["cs1"] {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return AuditEvent{}, fmt.Errorf("invalid CEF audit chain hash")
		}
	}
	result := values["outcome"]
	var details any
	if value := values["cs2"]; value != "" {
		if err := json.Unmarshal([]byte(value), &details); err != nil {
			return AuditEvent{}, fmt.Errorf("invalid CEF audit details: %w", err)
		}
	}
	var target *AuditTarget
	if values["duid"] != "" {
		target = &AuditTarget{ID: values["duid"]}
	}
	return AuditEvent{
		ID: values["externalId"], Time: time.UnixMilli(timestamp).UTC().Format(time.RFC3339Nano), Event: cefUnescape(parts[4]),
		Category: values["cat"], Severity: severity, Actor: AuditActor{Type: values["cs3"], ID: values["suid"], IP: values["src"]},
		Target: target, Details: details, Result: result,
		Reason: values["msg"], Prev: values["cs1"],
	}, nil
}

func cefUnescape(value string) string {
	value = strings.ReplaceAll(value, `\|`, `|`)
	value = strings.ReplaceAll(value, `\=`, `=`)
	value = strings.ReplaceAll(value, `\\`, `\`)
	value = strings.ReplaceAll(value, `\n`, "\n")
	return strings.ReplaceAll(value, `\r`, "\r")
}

func auditOCSFMapping(event string) ocsfEventMapping {
	groups := []struct {
		classUID  int
		className string
		activity  int
		events    string
	}{
		{3002, "Authentication", 1, "admin.login user.login oidc.login ldap.login saml.login admin.login_failed user.login_failed oidc.login_failed ldap.login_failed saml.login_failed"},
		{3002, "Authentication", 2, "admin.logout user.logout oidc.logout oidc.backchannel_logout saml.slo_completed admin.session_expired admin.session_revoked oidc.session_revoked ldap.session_revoked saml.session_revoked"},
		{3002, "Authentication", 99, "saml.slo_initiated oidc.token_refreshed admin.profile_token_adopted"},
		{3001, "Account Change", 1, "admin.created user.registered user.created oidc.user_created ldap.user_created saml.user_created"},
		{3001, "Account Change", 2, "admin.enabled user.unsuspended"},
		{3001, "Account Change", 3, "admin.password_changed user.password_changed"},
		{3001, "Account Change", 4, "user.password_reset_requested user.password_reset_completed user.password_reset_sent"},
		{3001, "Account Change", 5, "admin.disabled user.suspended"},
		{3001, "Account Change", 6, "admin.deleted user.deleted compliance.data_deletion_completed"},
		{3001, "Account Change", 9, "ldap.bind_locked"},
		{3001, "Account Change", 10, "admin.mfa_enabled user.mfa_enabled"},
		{3001, "Account Change", 11, "admin.mfa_disabled user.mfa_disabled"},
		{3001, "Account Change", 99, "admin.demoted admin.restore_verified admin.credentials_recovered admin.mfa_recovered admin.passkey_renamed user.email_verified user.external_username_conflict user.external_id_migrated user.recovery_key_used compliance.data_deletion_requested"},
		{3008, "Role Management", 1, "org.role_created"},
		{3008, "Role Management", 2, "org.role_updated"},
		{3008, "Role Management", 3, "org.role_deleted"},
		{3006, "Group Management", 6, "org.created"},
		{3006, "Group Management", 5, "org.deleted"},
		{3006, "Group Management", 3, "org.member_joined"},
		{3006, "Group Management", 4, "org.member_removed org.member_left"},
		{3006, "Group Management", 9, "org.settings_updated org.enabled org.disabled org.ownership_transferred org.email_changed org.email_preferences_changed org.billing_updated"},
		{3006, "Group Management", 99, "org.member_invited org.creation_code_issued org.creation_code_revoked"},
		{3005, "User Access Management", 1, "oidc.admin_granted ldap.admin_granted saml.admin_granted"},
		{3005, "User Access Management", 2, "oidc.admin_revoked ldap.admin_revoked saml.admin_revoked"},
		{3005, "User Access Management", 3, "user.role_changed org.role_changed"},
		{3004, "Entity Management", 1, "token.created org.token_created agent.task_created security.ip_blocked security.ip_allowlisted security.report_received config.oidc_provider_added config.ldap_provider_added config.saml_provider_added cluster.token_generated cluster.api_key_set config.secret_generated"},
		{3004, "Entity Management", 2, "token.used security.report_viewed"},
		{3004, "Entity Management", 3, "config.updated config.secret_migrated config.secret_changed config.secret_replaced config.headers_auto_tightened config.smtp_updated config.ssl_updated config.tor_address_regenerated config.branding_updated config.oidc_provider_updated config.ldap_provider_updated config.saml_provider_updated config.saml_sp_cert_regenerated config.admin_groups_updated token.rotated admin.token_regenerated agent.signing_key_rotated security.installation_secret_rotated security.cookie_signing_key_rotated security.encryption_key_rotated security.operator_token_regenerated security.ip_block_extended security.report_updated cluster.mode_changed compliance.consent_updated compliance.gpc_honored"},
		{3004, "Entity Management", 4, "security.ip_unblocked security.ip_allowlist_removed config.oidc_provider_removed config.ldap_provider_removed config.saml_provider_removed cluster.api_key_removed"},
		{3004, "Entity Management", 6, "cluster.node_joined"},
		{3004, "Entity Management", 7, "cluster.node_removed cluster.node_pruned cluster.removed_self_cleanup"},
		{3004, "Entity Management", 8, "compliance.standard_enabled"},
		{3004, "Entity Management", 9, "compliance.standard_disabled"},
		{3004, "Entity Management", 10, "agent.shell_opened"},
		{3004, "Entity Management", 11, "agent.shell_closed token.revoked token.expired org.token_revoked agent.signing_key_revoked agent.task_cancelled cluster.node_failed"},
		{3004, "Entity Management", 99, "agent.task_finished email.template_test"},
		{6002, "Application Lifecycle", 3, "server.started"},
		{6002, "Application Lifecycle", 4, "server.stopped"},
		{6002, "Application Lifecycle", 5, "server.restart_requested"},
		{6002, "Application Lifecycle", 8, "server.updated update.installed"},
		{6002, "Application Lifecycle", 99, "db.recovered server.ready server.restarted server.maintenance_entered server.maintenance_exited update.staged update.install_skipped update.rollback_started update.rolled_back"},
		{2004, "Detection Finding", 1, "security.rate_limit_exceeded security.country_blocked security.csrf_failure security.audit_chain_broken security.invalid_token security.brute_force_detected security.suspicious_activity security.csp_violation security.browser_report security.security_id_invalid webhook.inbound_rejected config.ssl_expired"},
		{6001, "Web Resources Activity", 1, "compliance.report_generated compliance.breach_report_generated"},
		{6001, "Web Resources Activity", 7, "log.exported security.private_key_exported security.report_exported compliance.data_export_requested compliance.data_export_completed"},
		{1006, "Scheduled Job Activity", 6, "scheduler.task_run scheduler.task_manual_run scheduler.task_failed"},
		{1001, "File System Activity", 1, "backup.created backup.failed backup.daily_updated backup.skipped_disk_full"},
		{1001, "File System Activity", 3, "backup.restored config.file_changed"},
		{1001, "File System Activity", 4, "backup.deleted backup.delete_rejected backup.retention_cleanup"},
		{1001, "File System Activity", 2, "backup.verification_failed"},
		{6008, "Application Error", 1, "db.degraded db.sync_conflict server.self_healing_exhausted update.rollback_failed security.decrypt_failed config.reload_rejected cluster.secret_version_drift audit.mirror_failed"},
	}
	for _, group := range groups {
		for _, candidate := range strings.Fields(group.events) {
			if candidate == event {
				return ocsfEventMapping{classUID: group.classUID, className: group.className, activity: group.activity, mapped: true}
			}
		}
	}
	return ocsfEventMapping{classUID: 3004, className: "Entity Management", activity: 99}
}

func marshalAuditEvent(event AuditEvent, format, productVersion string, pciEnabled bool) ([]byte, error) {
	switch strings.ToLower(format) {
	case "", "ocsf":
		return marshalOCSFAuditEvent(event, productVersion, pciEnabled)
	case "cef":
		return marshalCEFAuditEvent(event, productVersion, pciEnabled)
	default:
		return nil, fmt.Errorf("unsupported audit format %q", format)
	}
}

func marshalOCSFAuditEvent(event AuditEvent, productVersion string, pciEnabled bool) ([]byte, error) {
	at, err := time.Parse(time.RFC3339Nano, event.Time)
	if err != nil {
		return nil, fmt.Errorf("parse audit event time: %w", err)
	}
	mapping := auditOCSFMapping(event.Event)
	if !mapping.mapped && event.Result == "failure" {
		mapping = ocsfEventMapping{classUID: 6008, className: "Application Error", activity: 1}
	}
	categoryUID := mapping.classUID / 1000
	severity := map[string]int{"info": 1, "warn": 3, "warning": 3, "error": 4, "critical": 5}[strings.ToLower(event.Severity)]
	if severity == 0 {
		severity = 1
	}
	status := 2
	if event.Result == "success" {
		status = 1
	}
	user := map[string]any{"type": event.Actor.Type}
	if event.Actor.ID != "" {
		user["uid"] = event.Actor.ID
	}
	actor := map[string]any{"user": user}
	unmapped := map[string]any{"category": event.Category, "prev": event.Prev}
	if event.Source != "" {
		unmapped["source"] = event.Source
	}
	if event.Details != nil {
		unmapped["details"] = event.Details
	}
	if event.Reason != "" {
		unmapped["reason"] = event.Reason
	}
	if event.NodeID != "" {
		unmapped["node_id"] = event.NodeID
	}
	if event.Target != nil {
		unmapped["target"] = event.Target
	}
	entry := map[string]any{
		"class_uid": mapping.classUID, "class_name": mapping.className,
		"category_uid": categoryUID, "activity_id": mapping.activity,
		"type_uid": mapping.classUID*100 + mapping.activity,
		"time":     at.UnixMilli(), "time_dt": at.UTC().Format(time.RFC3339Nano),
		"severity_id": severity, "status_id": status,
		"metadata": map[string]any{
			"uid": event.ID, "event_code": event.Event, "version": "1.10.0",
			"product": map[string]string{"name": "caslink", "vendor_name": "webappsgo", "version": firstNonEmpty(productVersion, "1.0.0")},
		},
		"actor": actor, "user": user, "service": map[string]string{"name": "caslink"}, "unmapped": unmapped,
	}
	if mapping.activity == 99 {
		entry["activity_name"] = event.Event
	}
	if event.Actor.UserAgent != "" && event.Actor.Type != "system" {
		entry["http_request"] = map[string]string{"user_agent": auditUserAgent(event.Actor.UserAgent)}
	}
	if pciEnabled && event.Actor.IP != "" {
		entry["src_endpoint"] = map[string]string{"ip": event.Actor.IP}
	}
	addOCSFRequiredObject(entry, mapping, event)
	return json.Marshal(entry)
}

func addOCSFRequiredObject(entry map[string]any, mapping ocsfEventMapping, event AuditEvent) {
	target := map[string]any{"type": "entity", "uid": event.Event}
	if event.Target != nil {
		target = map[string]any{"type": event.Target.Type, "uid": event.Target.ID}
	}
	switch mapping.classUID {
	case 3001, 3002, 3005:
		if event.Target != nil {
			entry["user"] = map[string]any{"uid": event.Target.ID, "type": "user"}
		}
	case 3006:
		entry["group"] = target
	case 3008:
		entry["iam_role"] = target
	case 3004:
		entry["entity"] = target
	case 6002:
		entry["app"] = map[string]string{"name": "caslink"}
	case 2004:
		entry["finding_info"] = map[string]string{"uid": event.Event, "title": event.Event}
	case 6001:
		entry["web_resources"] = target
	case 1006:
		entry["device"] = map[string]string{"name": "caslink"}
		entry["job"] = target
	case 1001:
		entry["device"] = map[string]string{"name": "caslink"}
		entry["file"] = target
	}
}

func marshalCEFAuditEvent(event AuditEvent, productVersion string, pciEnabled bool) ([]byte, error) {
	at, err := time.Parse(time.RFC3339Nano, event.Time)
	if err != nil {
		return nil, fmt.Errorf("parse audit event time: %w", err)
	}
	severity := map[string]int{"info": 3, "warn": 6, "warning": 6, "error": 8, "critical": 10}[strings.ToLower(event.Severity)]
	if severity == 0 {
		severity = 3
	}
	details, err := json.Marshal(event.Details)
	if err != nil {
		return nil, fmt.Errorf("encode CEF audit details: %w", err)
	}
	header := []string{"CEF:0", cefEscape("webappsgo"), cefEscape("caslink"), cefEscape(firstNonEmpty(productVersion, "1.0.0")), cefEscape(event.Event), cefEscape(cefEventDescription(event.Event)), strconv.Itoa(severity)}
	extension := []string{"rt=" + strconv.FormatInt(at.UnixMilli(), 10), "externalId=" + cefEscapeExtension(event.ID), "cat=" + cefEscapeExtension(event.Category), "outcome=" + cefEscapeExtension(event.Result)}
	if event.Actor.ID != "" {
		extension = append(extension, "suid="+cefEscapeExtension(event.Actor.ID))
	}
	extension = append(extension, "cs3Label=actorType", "cs3="+cefEscapeExtension(event.Actor.Type))
	if event.Target != nil && event.Target.ID != "" {
		extension = append(extension, "duid="+cefEscapeExtension(event.Target.ID))
	}
	if pciEnabled && event.Actor.IP != "" {
		extension = append(extension, "src="+cefEscapeExtension(event.Actor.IP))
	}
	if event.Reason != "" {
		extension = append(extension, "msg="+cefEscapeExtension(event.Reason))
	}
	extension = append(extension, "cs1Label=prev", "cs1="+cefEscapeExtension(event.Prev), "cs2Label=details", "cs2="+cefEscapeExtension(string(details)))
	return []byte(strings.Join(header, "|") + "|" + strings.Join(extension, " ")), nil
}

func cefEventDescription(event string) string {
	words := strings.FieldsFunc(event, func(char rune) bool {
		return char == '.' || char == '_' || char == '-'
	})
	if len(words) == 0 {
		return "Application event"
	}
	words[0] = strings.ToUpper(words[0][:1]) + words[0][1:]
	return strings.Join(words, " ")
}

func cefEscape(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	return strings.ReplaceAll(value, `|`, `\|`)
}

func cefEscapeExtension(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `=`, `\=`)
	value = strings.ReplaceAll(value, "\r", `\r`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return value
}

func auditUserAgent(value string) string {
	value = strings.Map(func(char rune) rune {
		if char < 0x20 || char == 0x7f {
			return -1
		}
		return char
	}, value)
	if len(value) <= 256 {
		return value
	}
	end := 256
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end]
}
