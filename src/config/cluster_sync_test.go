package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestBuildClusterSharedFilesMapsConfigurationAndAssets(t *testing.T) {
	files, err := BuildClusterSharedFiles(map[string]string{
		"cors.allowed_origins":     `["https://example.test"]`,
		"rate_limit.read.requests": `120`,
		"branding.site_name":       `"My App"`,
		"caslink.feature.enabled":  `true`,
		"assets.invalid":           `null`,
		"assets.branding/logo.svg": `"` + base64.StdEncoding.EncodeToString([]byte("<svg/>")) + `"`,
	})
	if err != nil {
		t.Fatalf("build cluster files: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("file count = %d, want cluster config and asset files: %#v", len(files), files)
	}
	if string(files["assets/branding/logo.svg"]) != "<svg/>" {
		t.Fatalf("asset content = %q", files["assets/branding/logo.svg"])
	}
	var root map[string]any
	if err := yaml.Unmarshal(files["server.d/cluster.yml"], &root); err != nil {
		t.Fatalf("parse cluster file: %v", err)
	}
	if !strings.HasPrefix(string(files["server.d/cluster.yml"]), "# Generated from the cluster database.") {
		t.Fatal("cluster configuration lacks its generated-file warning")
	}
	for _, key := range []string{
		"server.branding.site_name", "server.rate_limit.read.requests",
		"web.cors.allowed_origins", "caslink.feature.enabled",
	} {
		if got, ok := clusterTestNestedValue(root, strings.Split(key, ".")).(bool); key == "caslink.feature.enabled" && (!ok || !got) {
			t.Fatalf("%s value = %#v, want true", key, clusterTestNestedValue(root, strings.Split(key, ".")))
		}
		if key != "caslink.feature.enabled" && clusterTestNestedValue(root, strings.Split(key, ".")) == nil {
			t.Fatalf("%s missing from server.d/cluster.yml: %#v", key, root)
		}
	}
}

func TestBuildClusterSharedFilesRejectsUnsafeRows(t *testing.T) {
	for key, value := range map[string]string{
		"db.url":                 `"postgres://local"`,
		"server.cluster.node_id": `"node-a"`,
		"assets.../outside":      `""`,
		"server..security":       `true`,
	} {
		if _, err := BuildClusterSharedFiles(map[string]string{key: value}); err == nil {
			t.Errorf("accepted unsafe row %q", key)
		}
	}
}

func TestBuildClusterSharedFilesAllowsSharedPrunePolicy(t *testing.T) {
	files, err := BuildClusterSharedFiles(map[string]string{"server.cluster.prune_after": `"2h"`})
	if err != nil {
		t.Fatalf("build shared prune configuration: %v", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(files["server.d/cluster.yml"], &root); err != nil {
		t.Fatalf("decode cluster configuration: %v", err)
	}
	if got := clusterTestNestedValue(root, []string{"server", "cluster", "prune_after"}); got != "2h" {
		t.Fatalf("server.cluster.prune_after = %#v, want 2h", got)
	}
}

func TestWriteClusterSharedConfigRegeneratesPrivateCache(t *testing.T) {
	dir := t.TempDir()
	if err := WriteClusterSharedConfig(dir, map[string]string{"scheduler.backup_daily.schedule": `"@every 2h"`}); err != nil {
		t.Fatalf("write cluster config: %v", err)
	}
	path := filepath.Join(dir, "server.d", "cluster.yml")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat cluster config: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("cluster config mode = %04o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read cluster config: %v", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatalf("decode cluster config: %v", err)
	}
	if got := clusterTestNestedValue(root, []string{"scheduler", "backup_daily", "schedule"}); got != "@every 2h" {
		t.Fatalf("cluster scheduler setting = %#v, want @every 2h", got)
	}
}

func clusterTestNestedValue(root map[string]any, keys []string) any {
	var value any = root
	for _, key := range keys {
		mapping, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = mapping[key]
	}
	return value
}
