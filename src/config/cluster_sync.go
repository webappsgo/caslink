package config

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// ClusterSharedConfigValues returns one JSON value for every shared setting
// in the validated, merged configuration.
func ClusterSharedConfigValues(cfg *ServerConfig) (map[string]string, error) {
	if cfg == nil {
		return nil, fmt.Errorf("cluster configuration is required")
	}
	encoded, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("encode merged cluster configuration: %w", err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(encoded, &root); err != nil {
		return nil, fmt.Errorf("decode merged cluster configuration: %w", err)
	}
	values := make(map[string]string)
	mapFields := clusterConfigMapFields(reflect.TypeOf(*cfg), "")
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("merged cluster configuration is not a mapping")
	}
	if err := flattenClusterConfigNode(values, mapFields, "", root.Content[0]); err != nil {
		return nil, err
	}
	return values, nil
}

func clusterConfigMapFields(kind reflect.Type, prefix string) map[string]struct{} {
	fields := make(map[string]struct{})
	clusterConfigMapFieldsInto(fields, kind, prefix)
	return fields
}

func clusterConfigMapFieldsInto(fields map[string]struct{}, kind reflect.Type, prefix string) {
	for kind.Kind() == reflect.Pointer || kind.Kind() == reflect.Slice || kind.Kind() == reflect.Array {
		if kind.Kind() != reflect.Pointer && kind.Elem().Kind() != reflect.Struct {
			return
		}
		kind = kind.Elem()
	}
	if kind.Kind() != reflect.Struct {
		return
	}
	for index := 0; index < kind.NumField(); index++ {
		field := kind.Field(index)
		if field.PkgPath != "" {
			continue
		}
		name := strings.Split(field.Tag.Get("yaml"), ",")[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = strings.ToLower(field.Name)
		}
		key := name
		if prefix != "" {
			key = prefix + "." + name
		}
		fieldType := field.Type
		for fieldType.Kind() == reflect.Pointer {
			fieldType = fieldType.Elem()
		}
		if fieldType.Kind() == reflect.Map {
			fields[canonicalClusterConfigKey(key)] = struct{}{}
			continue
		}
		if fieldType.Kind() == reflect.Slice || fieldType.Kind() == reflect.Array {
			if fieldType.Elem().Kind() == reflect.Struct {
				clusterConfigMapFieldsInto(fields, fieldType.Elem(), key+"[]")
			}
			continue
		}
		clusterConfigMapFieldsInto(fields, fieldType, key)
	}
}

func flattenClusterConfigNode(values map[string]string, mapFields map[string]struct{}, prefix string, node *yaml.Node) error {
	switch node.Kind {
	case yaml.MappingNode:
		key := canonicalClusterConfigKey(prefix)
		if _, isMap := mapFields[key]; isMap {
			clean, keep, err := sanitizeClusterConfigNode(prefix, node)
			if err != nil || !keep {
				return err
			}
			encoded, err := yamlNodeJSON(clean)
			if err != nil {
				return fmt.Errorf("encode shared configuration key %q: %w", key, err)
			}
			values[key] = encoded
			return nil
		}
		if len(node.Content) == 0 && prefix != "" {
			if !isNodeLocalClusterConfigKey(key) && !isConfigCredentialPath(key) {
				encoded, err := yamlNodeJSON(node)
				if err != nil {
					return fmt.Errorf("encode shared configuration key %q: %w", key, err)
				}
				values[key] = encoded
			}
			return nil
		}
		for index := 0; index+1 < len(node.Content); index += 2 {
			name := node.Content[index].Value
			key := name
			if prefix != "" {
				key = prefix + "." + name
			}
			if err := flattenClusterConfigNode(values, mapFields, key, node.Content[index+1]); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		clean, keep, err := sanitizeClusterConfigNode(prefix, node)
		if err != nil || !keep {
			return err
		}
		encoded, err := yamlNodeJSON(clean)
		if err != nil {
			return fmt.Errorf("encode shared configuration key %q: %w", prefix, err)
		}
		values[canonicalClusterConfigKey(prefix)] = encoded
	default:
		key := canonicalClusterConfigKey(prefix)
		if isNodeLocalClusterConfigKey(key) || isConfigCredentialPath(key) {
			return nil
		}
		encoded, err := yamlNodeJSON(node)
		if err != nil {
			return fmt.Errorf("encode shared configuration key %q: %w", key, err)
		}
		values[key] = encoded
	}
	return nil
}

func sanitizeClusterConfigNode(prefix string, node *yaml.Node) (*yaml.Node, bool, error) {
	copy := *node
	copy.Content = nil
	switch node.Kind {
	case yaml.MappingNode:
		for index := 0; index+1 < len(node.Content); index += 2 {
			name := node.Content[index].Value
			key := prefix + "." + name
			if isNodeLocalClusterConfigKey(canonicalClusterConfigKey(key)) || isConfigCredentialPath(key) {
				continue
			}
			child, keep, err := sanitizeClusterConfigNode(key, node.Content[index+1])
			if err != nil {
				return nil, false, err
			}
			if keep {
				copy.Content = append(copy.Content, node.Content[index], child)
			}
		}
	case yaml.SequenceNode:
		for _, item := range node.Content {
			child, keep, err := sanitizeClusterConfigNode(prefix+"[]", item)
			if err != nil {
				return nil, false, err
			}
			if keep {
				copy.Content = append(copy.Content, child)
			}
		}
	default:
		return node, true, nil
	}
	return &copy, true, nil
}

func yamlNodeJSON(node *yaml.Node) (string, error) {
	var value any
	if err := node.Decode(&value); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(value)
	return string(encoded), err
}

// BuildClusterSharedFiles converts the database's flat JSON configuration rows
// and mirrored assets into safe relative files for atomic cluster import.
func BuildClusterSharedFiles(records map[string]string) (map[string][]byte, error) {
	files, _, err := BuildClusterSharedSnapshot(records)
	return files, err
}

// BuildClusterSharedSnapshot converts cluster configuration and asset rows to
// safe local files, returning asset tombstones separately from file contents.
func BuildClusterSharedSnapshot(records map[string]string) (map[string][]byte, []string, error) {
	clusterConfig := make(map[string]any)
	files := make(map[string][]byte)
	deletedAssets := make([]string, 0)
	for key, encoded := range records {
		if strings.HasPrefix(key, "assets.") {
			name := strings.TrimPrefix(key, "assets.")
			clean := path.Clean(name)
			if name == "" || path.IsAbs(name) || clean != name || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.ContainsAny(name, "\\:\x00") {
				return nil, nil, fmt.Errorf("invalid mirrored asset name")
			}
			var row struct {
				Deleted     *bool  `json:"deleted"`
				ContentType string `json:"content_type"`
				SHA256      string `json:"sha256"`
				Data        string `json:"data"`
			}
			if err := json.Unmarshal([]byte(encoded), &row); err != nil {
				return nil, nil, fmt.Errorf("decode mirrored asset %q: %w", name, err)
			}
			if row.Deleted != nil && *row.Deleted {
				var tombstone map[string]json.RawMessage
				if err := json.Unmarshal([]byte(encoded), &tombstone); err != nil || len(tombstone) != 1 || len(tombstone["deleted"]) == 0 {
					return nil, nil, fmt.Errorf("mirrored asset %q tombstone contains content", name)
				}
				deletedAssets = append(deletedAssets, name)
				continue
			}
			var contentRow map[string]json.RawMessage
			if err := json.Unmarshal([]byte(encoded), &contentRow); err != nil || len(contentRow) != 3 || len(contentRow["content_type"]) == 0 || len(contentRow["sha256"]) == 0 || len(contentRow["data"]) == 0 || row.Deleted != nil || row.ContentType == "" || row.SHA256 == "" || row.Data == "" {
				return nil, nil, fmt.Errorf("mirrored asset %q has an invalid content row", name)
			}
			if !validMirroredAssetType(name, row.ContentType) {
				return nil, nil, fmt.Errorf("mirrored asset %q has an unsupported content type", name)
			}
			data, err := base64.StdEncoding.DecodeString(row.Data)
			if err != nil {
				return nil, nil, fmt.Errorf("decode mirrored asset %q content: %w", name, err)
			}
			if len(data) > 256<<10 {
				return nil, nil, fmt.Errorf("mirrored asset %q exceeds the size limit", name)
			}
			if strings.EqualFold(path.Ext(name), ".svg") {
				if err := validateBrandingSVG(data); err != nil {
					return nil, nil, fmt.Errorf("mirrored asset %q is unsafe SVG: %w", name, err)
				}
			}
			digest := sha256.Sum256(data)
			provided, err := hex.DecodeString(row.SHA256)
			if err != nil || len(provided) != sha256.Size || !equalBytes(provided, digest[:]) {
				return nil, nil, fmt.Errorf("mirrored asset %q has an invalid content hash", name)
			}
			files[filepath.ToSlash(filepath.Join("assets", name))] = data
			continue
		}
		key = canonicalClusterConfigKey(key)
		if isNodeLocalClusterConfigKey(key) {
			return nil, nil, fmt.Errorf("node-local configuration key %q is stored in cluster config", key)
		}
		parts := strings.Split(key, ".")
		for _, part := range parts {
			if strings.TrimSpace(part) == "" || strings.ContainsAny(part, "/\\\x00") {
				return nil, nil, fmt.Errorf("invalid cluster configuration key")
			}
		}
		var value any
		if err := json.Unmarshal([]byte(encoded), &value); err != nil {
			value = encoded
		}
		if value == nil {
			return nil, nil, fmt.Errorf("cluster configuration key %q contains null", key)
		}
		if err := setNestedAreaValue(clusterConfig, parts, value); err != nil {
			return nil, nil, fmt.Errorf("set cluster configuration key %q: %w", key, err)
		}
	}
	if len(clusterConfig) > 0 {
		data, err := yaml.Marshal(clusterConfig)
		if err != nil {
			return nil, nil, fmt.Errorf("encode cluster configuration: %w", err)
		}
		files[filepath.ToSlash(filepath.Join("server.d", "cluster.yml"))] = append([]byte("# Generated from the cluster database. Do not edit: change shared settings in the admin panel, the CLI or the API.\n"), data...)
	}
	sort.Strings(deletedAssets)
	return files, deletedAssets, nil
}

func validateBrandingSVG(data []byte) error {
	decoder := xml.NewDecoder(strings.NewReader(string(data)))
	rootSeen := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			if !rootSeen {
				return fmt.Errorf("SVG document has no root element")
			}
			return nil
		}
		if err != nil {
			return err
		}
		switch value := token.(type) {
		case xml.Directive:
			return fmt.Errorf("SVG directives are not allowed")
		case xml.ProcInst:
			if !strings.EqualFold(value.Target, "xml") {
				return fmt.Errorf("SVG processing instructions are not allowed")
			}
		case xml.StartElement:
			if !rootSeen {
				if value.Name.Local != "svg" {
					return fmt.Errorf("SVG root element is invalid")
				}
				rootSeen = true
			}
			if strings.EqualFold(value.Name.Local, "script") || strings.EqualFold(value.Name.Local, "foreignObject") {
				return fmt.Errorf("active SVG elements are not allowed")
			}
			for _, attribute := range value.Attr {
				name := strings.ToLower(attribute.Name.Local)
				if strings.HasPrefix(name, "on") {
					return fmt.Errorf("SVG event attributes are not allowed")
				}
				if name == "href" && attribute.Value != "" && !strings.HasPrefix(attribute.Value, "#") {
					return fmt.Errorf("external SVG references are not allowed")
				}
			}
		}
	}
}

// ApplyClusterSharedAssets atomically applies the database's content rows and
// tombstones to this node's private assets directory.
func ApplyClusterSharedAssets(dataDir string, records map[string]string) error {
	if strings.TrimSpace(dataDir) == "" {
		return fmt.Errorf("data directory is required")
	}
	files, deleted, err := BuildClusterSharedSnapshot(records)
	if err != nil {
		return err
	}
	assetFiles := make(map[string][]byte)
	for relative, content := range files {
		if strings.HasPrefix(relative, "assets/") {
			assetFiles[strings.TrimPrefix(relative, "assets/")] = content
		}
	}
	if len(assetFiles) == 0 && len(deleted) == 0 {
		return nil
	}
	assetsDir := filepath.Join(dataDir, "assets")
	if err := ensurePrivateAssetDirectory(dataDir, assetsDir); err != nil {
		return err
	}
	for name, content := range assetFiles {
		path, err := safeClusterAssetPath(assetsDir, name)
		if err != nil {
			return err
		}
		if err := makePrivateAssetParents(assetsDir, filepath.Dir(path)); err != nil {
			return err
		}
		if info, err := os.Lstat(path); err == nil {
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("mirrored asset target is not a regular file")
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := atomicWriteConfigFile(path, content); err != nil {
			return fmt.Errorf("write mirrored asset: %w", err)
		}
	}
	for _, name := range deleted {
		path, err := safeClusterAssetPath(assetsDir, name)
		if err != nil {
			return err
		}
		if info, err := os.Lstat(path); err == nil {
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("mirrored asset tombstone target is not a regular file")
			}
			if err := os.Remove(path); err != nil {
				return fmt.Errorf("remove mirrored asset: %w", err)
			}
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func ensurePrivateAssetDirectory(dataDir, assetsDir string) error {
	dataInfo, err := os.Stat(dataDir)
	if err != nil || !dataInfo.IsDir() {
		return fmt.Errorf("data directory is not a safe directory")
	}
	if err := os.Mkdir(assetsDir, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	assetsInfo, err := os.Stat(assetsDir)
	if err != nil || !assetsInfo.IsDir() {
		return fmt.Errorf("assets path is not a safe directory")
	}
	return nil
}

func makePrivateAssetParents(root, directory string) error {
	if !pathWithin(root, directory) {
		return fmt.Errorf("mirrored asset path escapes its directory")
	}
	relative, err := filepath.Rel(root, directory)
	if err != nil {
		return err
	}
	current := root
	for _, part := range strings.Split(relative, string(filepath.Separator)) {
		if part == "." || part == "" {
			continue
		}
		current = filepath.Join(current, part)
		if err := os.Mkdir(current, 0700); err != nil && !os.IsExist(err) {
			return err
		}
		info, err := os.Lstat(current)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("mirrored asset parent is not a safe directory")
		}
		if err := os.Chmod(current, 0700); err != nil {
			return err
		}
	}
	return nil
}

func safeClusterAssetPath(root, name string) (string, error) {
	if name == "" || path.IsAbs(name) || path.Clean(name) != name || strings.ContainsAny(name, "\\:\x00") || strings.HasPrefix(name, "../") {
		return "", fmt.Errorf("invalid mirrored asset name")
	}
	target := filepath.Join(root, filepath.FromSlash(name))
	if !pathWithin(root, target) {
		return "", fmt.Errorf("mirrored asset path escapes its directory")
	}
	return target, nil
}

// SafeAssetPath validates a relative mirrored asset name and resolves it below root.
func SafeAssetPath(root, name string) (string, error) {
	return safeClusterAssetPath(root, name)
}

func validMirroredAssetType(name, contentType string) bool {
	allowed := map[string]string{
		".png": "image/png", ".jpg": "image/jpeg",
		".webp": "image/webp", ".ico": "image/x-icon", ".svg": "image/svg+xml",
	}
	expected, exists := allowed[strings.ToLower(path.Ext(name))]
	return exists && contentType == expected
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for i := range left {
		difference |= left[i] ^ right[i]
	}
	return difference == 0
}

// WriteClusterSharedConfig regenerates this node's local cluster settings cache
// from the database snapshot.
func WriteClusterSharedConfig(configDir string, records map[string]string) error {
	files, err := BuildClusterSharedFiles(records)
	if err != nil {
		return err
	}
	relativePath := filepath.ToSlash(filepath.Join("server.d", "cluster.yml"))
	data, exists := files[relativePath]
	if !exists {
		data = []byte("# Generated from the cluster database. Do not edit: change shared settings in the admin panel, the CLI or the API.\n{}\n")
	}
	directory := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create cluster configuration directory: %w", err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		return fmt.Errorf("inspect cluster configuration directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("cluster configuration path is not a directory")
	}
	if err := atomicWriteConfigFile(filepath.Join(directory, "cluster.yml"), data); err != nil {
		return fmt.Errorf("write cluster configuration cache: %w", err)
	}
	return nil
}

func canonicalClusterConfigKey(key string) string {
	for _, alias := range []struct{ from, to string }{
		{"server.rate_limit.", "limit."},
		{"server.limits.", "limit."},
		{"rate_limit.", "limit."},
		{"limits.", "limit."},
		{"cors.", "web.cors."},
	} {
		if strings.HasPrefix(key, alias.from) {
			return alias.to + strings.TrimPrefix(key, alias.from)
		}
	}
	return key
}

func isNodeLocalClusterConfigKey(key string) bool {
	if key == "cluster.prune_after" {
		return false
	}
	if key == "cluster" || strings.HasPrefix(key, "cluster.") {
		return true
	}
	for _, prefix := range []string{
		"db", "server.cache", "ssl", "server.ssl",
		"proxy", "server.port", "server.address", "server.fqdn",
		"server.mode", "server.api_version", "server.base_path", "server.pid_file",
		"server.daemonize", "server.debug",
	} {
		if key == prefix || strings.HasPrefix(key, prefix+".") {
			return true
		}
	}
	return false
}
