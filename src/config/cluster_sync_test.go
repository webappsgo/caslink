package config

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestBuildClusterSharedFilesMapsConfigurationAndAssets(t *testing.T) {
	asset := []byte("<svg/>")
	digest := sha256.Sum256(asset)
	assetRow, err := json.Marshal(map[string]string{
		"content_type": "image/svg+xml",
		"sha256":       hex.EncodeToString(digest[:]),
		"data":         base64.StdEncoding.EncodeToString(asset),
	})
	if err != nil {
		t.Fatal(err)
	}
	files, err := BuildClusterSharedFiles(map[string]string{
		"web.cors":                 `["https://example.com"]`,
		"limit.read.requests":      `120`,
		"branding.title":           `"My App"`,
		"caslink.feature.enabled":  `true`,
		"assets.invalid":           `{"deleted":true}`,
		"assets.branding/logo.svg": string(assetRow),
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
		"branding.title", "limit.read.requests",
		"web.cors", "caslink.feature.enabled",
	} {
		if got, ok := clusterTestNestedValue(root, strings.Split(key, ".")).(bool); key == "caslink.feature.enabled" && (!ok || !got) {
			t.Fatalf("%s value = %#v, want true", key, clusterTestNestedValue(root, strings.Split(key, ".")))
		}
		if key != "caslink.feature.enabled" && clusterTestNestedValue(root, strings.Split(key, ".")) == nil {
			t.Fatalf("%s missing from server.d/cluster.yml: %#v", key, root)
		}
	}
}

func TestClusterSharedConfigValuesExcludeNodeLocalSettingsAndCredentials(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Port = 8443
	cfg.Server.Cluster.NodeID = "node-local"
	cfg.Server.Cluster.PruneAfter = "2h"
	cfg.Server.Branding.Title = "Shared title"
	cfg.Server.Security.EncryptionKey = "root-secret"
	cfg.Logs.Audit.Events = map[string]bool{"login": true}
	values, err := ClusterSharedConfigValues(cfg)
	if err != nil {
		t.Fatalf("flatten merged cluster configuration: %v", err)
	}
	if _, ok := values["server.port"]; ok {
		t.Fatal("node-local listener port was included in shared configuration")
	}
	if _, ok := values["server.cluster.node_id"]; ok {
		t.Fatal("node identity was included in shared configuration")
	}
	if _, ok := values["security.encryption_key"]; ok {
		t.Fatal("encryption key was included in shared configuration")
	}
	if got := values["cluster.prune_after"]; got != `"2h"` {
		t.Fatalf("shared cluster prune policy = %q, want JSON string", got)
	}
	if got := values["branding.title"]; got != `"Shared title"` {
		t.Fatalf("shared branding title = %q, want JSON string", got)
	}
}

func TestBuildClusterSharedFilesRejectsInvalidAssetRows(t *testing.T) {
	valid := `{"content_type":"image/png","sha256":"` + strings.Repeat("0", 64) + `","data":"` + base64.StdEncoding.EncodeToString([]byte("image")) + `"}`
	for name, row := range map[string]string{
		"bad-hash":        valid,
		"legacy-string":   `"` + base64.StdEncoding.EncodeToString([]byte("image")) + `"`,
		"false-tombstone": `{"deleted":false,"content_type":"image/png","sha256":"` + strings.Repeat("0", 64) + `","data":"` + base64.StdEncoding.EncodeToString([]byte("image")) + `"}`,
		"mixed-tombstone": `{"deleted":true,"data":"YQ=="}`,
	} {
		if _, err := BuildClusterSharedFiles(map[string]string{"assets." + name: row}); err == nil {
			t.Errorf("accepted invalid asset row %q", name)
		}
	}
}

func TestBuildClusterSharedFilesValidatesBrandingSVG(t *testing.T) {
	for name, body := range map[string]string{
		"script":                 `<svg><script>alert(1)</script></svg>`,
		"foreign-object":         `<svg><foreignObject><div>x</div></foreignObject></svg>`,
		"event-attribute":        `<svg onload="alert(1)"/>`,
		"external-href":          `<svg><image href="https://example.test/x.png"/></svg>`,
		"external-xlink":         `<svg xmlns:xlink="http://www.w3.org/1999/xlink"><image xlink:href="//example.test/x.png"/></svg>`,
		"directive":              `<!DOCTYPE svg [<!ENTITY x "y">]><svg>&x;</svg>`,
		"processing-instruction": `<?xml-stylesheet href="https://example.test/style.css"?><svg/>`,
	} {
		digest := sha256.Sum256([]byte(body))
		row, err := json.Marshal(map[string]string{
			"content_type": "image/svg+xml",
			"sha256":       hex.EncodeToString(digest[:]),
			"data":         base64.StdEncoding.EncodeToString([]byte(body)),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := BuildClusterSharedFiles(map[string]string{"assets." + name + ".svg": string(row)}); err == nil {
			t.Errorf("accepted unsafe SVG %q", name)
		}
	}
	valid := `<svg><use href="#symbol"/></svg>`
	digest := sha256.Sum256([]byte(valid))
	row, err := json.Marshal(map[string]string{
		"content_type": "image/svg+xml",
		"sha256":       hex.EncodeToString(digest[:]),
		"data":         base64.StdEncoding.EncodeToString([]byte(valid)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildClusterSharedFiles(map[string]string{"assets.logo.svg": string(row)}); err != nil {
		t.Fatalf("rejected local SVG fragment reference: %v", err)
	}
	jpegBytes := []byte("jpeg bytes")
	jpegDigest := sha256.Sum256(jpegBytes)
	jpegRow, err := json.Marshal(map[string]string{
		"content_type": "image/jpeg",
		"sha256":       hex.EncodeToString(jpegDigest[:]),
		"data":         base64.StdEncoding.EncodeToString(jpegBytes),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildClusterSharedFiles(map[string]string{"assets.logo.jpeg": string(jpegRow)}); err == nil {
		t.Fatal("accepted an asset extension outside the AI.md file-name allow-list")
	}
}

func TestBuildClusterSharedFilesRejectsUnsafeRows(t *testing.T) {
	for key, value := range map[string]string{
		"db.url":                         `"postgres://local"`,
		"cluster.node_id":                `"node-a"`,
		"assets.../outside":              `""`,
		"assets.C:/outside.png":          `{"deleted":true}`,
		"assets.branding/../outside.svg": `{"deleted":true}`,
		"server..security":               `true`,
	} {
		if _, err := BuildClusterSharedFiles(map[string]string{key: value}); err == nil {
			t.Errorf("accepted unsafe row %q", key)
		}
	}
}

func TestApplyClusterSharedAssetsWritesAndDeletesAssets(t *testing.T) {
	dataDir := t.TempDir()
	asset := []byte("png bytes")
	digest := sha256.Sum256(asset)
	row, err := json.Marshal(map[string]string{
		"content_type": "image/png",
		"sha256":       hex.EncodeToString(digest[:]),
		"data":         base64.StdEncoding.EncodeToString(asset),
	})
	if err != nil {
		t.Fatal(err)
	}
	assetPath := filepath.Join(dataDir, "assets", "branding", "logo.png")
	if err := ApplyClusterSharedAssets(dataDir, map[string]string{"assets.branding/logo.png": string(row)}); err != nil {
		t.Fatalf("apply asset snapshot: %v", err)
	}
	got, err := os.ReadFile(assetPath)
	if err != nil || string(got) != string(asset) {
		t.Fatalf("asset = %q, err = %v", got, err)
	}
	info, err := os.Stat(assetPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("asset permissions = %v, err = %v; want 0600", info, err)
	}
	if err := ApplyClusterSharedAssets(dataDir, map[string]string{"assets.branding/logo.png": `{"deleted":true}`}); err != nil {
		t.Fatalf("apply asset tombstone: %v", err)
	}
	if _, err := os.Stat(assetPath); !os.IsNotExist(err) {
		t.Fatalf("asset after tombstone stat error = %v, want not-exist", err)
	}
}

func TestApplyClusterSharedAssetsDoesNotFollowAssetSymlink(t *testing.T) {
	dataDir := t.TempDir()
	assetsDir := filepath.Join(dataDir, "assets")
	if err := os.Mkdir(assetsDir, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.png")
	if err := os.WriteFile(outside, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(assetsDir, "logo.png")); err != nil {
		t.Fatal(err)
	}
	asset := []byte("png bytes")
	digest := sha256.Sum256(asset)
	row, err := json.Marshal(map[string]string{
		"content_type": "image/png",
		"sha256":       hex.EncodeToString(digest[:]),
		"data":         base64.StdEncoding.EncodeToString(asset),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyClusterSharedAssets(dataDir, map[string]string{"assets.logo.png": string(row)}); err == nil {
		t.Fatal("asset sync followed a symlink")
	}
	got, err := os.ReadFile(outside)
	if err != nil || string(got) != "outside" {
		t.Fatalf("external target = %q, err = %v", got, err)
	}
}

func TestBuildClusterSharedFilesAllowsSharedPrunePolicy(t *testing.T) {
	files, err := BuildClusterSharedFiles(map[string]string{"cluster.prune_after": `"2h"`})
	if err != nil {
		t.Fatalf("build shared prune configuration: %v", err)
	}
	var root map[string]any
	if err := yaml.Unmarshal(files["server.d/cluster.yml"], &root); err != nil {
		t.Fatalf("decode cluster configuration: %v", err)
	}
	if got := clusterTestNestedValue(root, []string{"cluster", "prune_after"}); got != "2h" {
		t.Fatalf("cluster.prune_after = %#v, want 2h", got)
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
