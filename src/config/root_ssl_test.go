package config

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestServerConfigUnmarshalUsesRootSSLSection(t *testing.T) {
	var cfg ServerConfig
	err := yaml.Unmarshal([]byte(`ssl:
  enabled: true
  cert: /etc/caslink/tls/cert.pem
  key: /etc/caslink/tls/key.pem
  min_version: TLS1.3
  letsencrypt:
    enabled: true
    staging: true
`), &cfg)
	if err != nil {
		t.Fatalf("decode root ssl section: %v", err)
	}
	if !cfg.Server.SSL.Enabled || cfg.Server.SSL.Cert != "/etc/caslink/tls/cert.pem" || cfg.Server.SSL.Key != "/etc/caslink/tls/key.pem" || cfg.Server.SSL.MinVersion != "TLS1.3" || !cfg.Server.SSL.LetsEncrypt.Enabled || !cfg.Server.SSL.LetsEncrypt.Staging {
		t.Fatalf("root ssl section was not applied to runtime settings: %+v", cfg.Server.SSL)
	}

	data, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatalf("encode root ssl section: %v", err)
	}
	var encoded map[string]any
	if err := yaml.Unmarshal(data, &encoded); err != nil {
		t.Fatalf("decode encoded config: %v", err)
	}
	if _, ok := encoded["ssl"]; !ok {
		t.Fatalf("serialized config has no root ssl section: %s", data)
	}
	server, ok := encoded["server"].(map[string]any)
	if !ok {
		t.Fatalf("serialized server section has unexpected type: %T", encoded["server"])
	}
	if _, ok := server["ssl"]; ok {
		t.Fatalf("serialized ssl settings remain nested under server: %s", data)
	}
}
