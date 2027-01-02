package config

import "testing"

func TestLogFormatTypesMatchDocumentedChannels(t *testing.T) {
	tests := []struct {
		kind string
		want []string
	}{
		{kind: "access", want: []string{"apache", "apache_common", "nginx", "json", "custom"}},
		{kind: "server", want: []string{"text", "json"}},
		{kind: "error", want: []string{"text", "json"}},
		{kind: "audit", want: []string{"ocsf", "cef"}},
		{kind: "security", want: []string{"fail2ban", "syslog", "cef", "json", "text"}},
		{kind: "debug", want: []string{"text", "json"}},
	}
	for _, test := range tests {
		got := LogFormatTypes(test.kind)
		if len(got) != len(test.want) {
			t.Errorf("LogFormatTypes(%q) length = %d, want %d", test.kind, len(got), len(test.want))
			continue
		}
		for index := range got {
			if got[index] != test.want[index] {
				t.Errorf("LogFormatTypes(%q)[%d] = %q, want %q", test.kind, index, got[index], test.want[index])
			}
		}
	}
}

func TestValidateCustomLogFormat(t *testing.T) {
	if err := ValidateCustomLogFormat(`{datetime} {remote_ip} {method} {path} {status} {request_id}`); err != nil {
		t.Fatalf("valid custom format rejected: %v", err)
	}
	for _, format := range []string{`{missing}`, `{path`, `path}`} {
		if err := ValidateCustomLogFormat(format); err == nil && format != `path` {
			t.Errorf("ValidateCustomLogFormat(%q) succeeded", format)
		}
	}
}

func TestValidateSyslogAddress(t *testing.T) {
	for _, address := range []string{"collector.example.test", "collector.example.test:6514", "[2001:db8::1]:6514", "2001:db8::1", "[2001:db8::1]"} {
		if err := ValidateSyslogAddress(address); err != nil {
			t.Errorf("ValidateSyslogAddress(%q): %v", address, err)
		}
	}
	for _, address := range []string{"", "https://collector.example.test", "collector.example.test:0", "collector.example.test:65536", "bad host"} {
		if err := ValidateSyslogAddress(address); err == nil {
			t.Errorf("ValidateSyslogAddress(%q) succeeded", address)
		}
	}
}

func TestAuditCompressionInheritsGlobalUnlessExplicitlySet(t *testing.T) {
	if got := (AuditLogConfig{}).AuditCompression(true); !got {
		t.Fatal("unset audit compression should inherit global true")
	}
	falseValue := false
	if got := (AuditLogConfig{Compress: &falseValue}).AuditCompression(true); got {
		t.Fatal("explicit audit false should override global true")
	}
	trueValue := true
	if got := (AuditLogConfig{Compress: &trueValue}).AuditCompression(false); !got {
		t.Fatal("explicit audit true should override global false")
	}
}

func TestLogFilenameCollisionFallsBackToDistinctDefaults(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Logs.Access.File = "shared.log"
	cfg.Logs.Error.File = "shared.log"
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate(): %v", err)
	}
	if cfg.Logs.Access.File != "" || cfg.Logs.Error.File != "" {
		t.Fatalf("colliding log filenames were retained: access=%q error=%q", cfg.Logs.Access.File, cfg.Logs.Error.File)
	}
}
