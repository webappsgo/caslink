package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// removeUnknownConfigKeys returns the file's known settings and removes
// unknown mapping keys when the source can be rewritten safely.
func removeUnknownConfigKeys(name string, data []byte, known map[string]any) (map[string]any, []string) {
	return PruneUnknownYAML(name, data, ServerConfig{}, known)
}

// PruneUnknownYAML removes settings not declared by schema from one YAML file.
// Dynamic keys are retained unless known contains their allowed names.
func PruneUnknownYAML(name string, data []byte, schemaValue any, known map[string]any) (map[string]any, []string) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) == 0 {
		return nil, nil
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, nil
	}
	schema := configKeySchema(reflect.TypeOf(schemaValue))
	var removed []string
	if !pruneUnknownConfigNode(root, schema, known, "", &removed) {
		decoded, _, err := parseConfigFile(data)
		if err != nil {
			return nil, nil
		}
		return decoded, nil
	}
	cleaned, err := yaml.Marshal(&document)
	if err != nil {
		return nil, nil
	}
	decoded, _, err := parseConfigFile(cleaned)
	if err != nil {
		return nil, nil
	}
	if target, ok := unknownConfigWriteTarget(name); ok {
		backup := target + ".bak"
		if atomicWriteConfigFile(backup, data) == nil {
			_ = atomicWriteConfigFile(target, cleaned)
		}
	}
	return decoded, removed
}

type unknownConfigSchema struct {
	fields   map[string]*unknownConfigSchema
	dynamic  *unknownConfigSchema
	sequence *unknownConfigSchema
	any      bool
}

func configKeySchema(value reflect.Type) *unknownConfigSchema {
	for value != nil && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Slice || value.Kind() == reflect.Array || value.Kind() == reflect.Map) {
		if value.Kind() == reflect.Pointer {
			value = value.Elem()
			continue
		}
		if value.Kind() == reflect.Slice || value.Kind() == reflect.Array {
			return &unknownConfigSchema{sequence: configKeySchema(value.Elem())}
		}
		return &unknownConfigSchema{dynamic: configKeySchema(value.Elem())}
	}
	if value == reflect.TypeOf(SMTPConfig{}) {
		return &unknownConfigSchema{fields: map[string]*unknownConfigSchema{
			"host":     nil,
			"port":     nil,
			"user":     nil,
			"password": nil,
			"tls":      {fields: map[string]*unknownConfigSchema{"mode": nil}},
		}}
	}
	if value == nil {
		return &unknownConfigSchema{any: true}
	}
	if value.Kind() == reflect.Interface {
		return &unknownConfigSchema{any: true}
	}
	if value.Kind() != reflect.Struct {
		return &unknownConfigSchema{any: true}
	}
	schema := &unknownConfigSchema{fields: make(map[string]*unknownConfigSchema)}
	for index := 0; index < value.NumField(); index++ {
		field := value.Field(index)
		name := strings.Split(field.Tag.Get("yaml"), ",")[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = field.Name
		}
		if name == "inline" {
			inline := configKeySchema(field.Type)
			if inline != nil {
				for key, child := range inline.fields {
					schema.fields[key] = child
				}
			}
			continue
		}
		schema.fields[name] = configKeySchema(field.Type)
	}
	return schema
}

func pruneUnknownConfigNode(node *yaml.Node, schema *unknownConfigSchema, known map[string]any, path string, removed *[]string) bool {
	if node == nil || schema == nil || schema.any {
		return false
	}
	if node.Kind == yaml.SequenceNode && schema.sequence != nil {
		changed := false
		for _, item := range node.Content {
			changed = pruneUnknownConfigNode(item, schema.sequence, nil, path, removed) || changed
		}
		return changed
	}
	if node.Kind != yaml.MappingNode {
		return false
	}
	changed := false
	content := make([]*yaml.Node, 0, len(node.Content))
	for index := 0; index+1 < len(node.Content); index += 2 {
		keyNode, valueNode := node.Content[index], node.Content[index+1]
		key := keyNode.Value
		childPath := key
		if path != "" {
			childPath = path + "." + key
		}
		childSchema, exists := schema.fields[key]
		if strings.HasPrefix(path, "contact.") && strings.HasSuffix(path, ".webhooks") {
			exists = knownContactWebhookKey(key)
			childSchema = nil
		}
		if path == "scheduler" && key != "timezone" {
			_, exists = known[key]
			childSchema = configKeySchema(reflect.TypeOf(SchedulerTaskConfig{}))
		} else if strings.HasPrefix(path, "scheduler.") {
			_, exists = known[key]
			if path == "scheduler.public_ip_refresh" && key == "schedule" {
				exists = false
			}
		}
		if !exists && schema.dynamic != nil && (!strings.HasPrefix(path, "contact.") || !strings.HasSuffix(path, ".webhooks")) {
			if len(known) == 0 {
				exists = true
			} else {
				_, exists = known[key]
			}
			childSchema = schema.dynamic
		}
		if !exists {
			changed = true
			*removed = append(*removed, childPath)
			continue
		}
		content = append(content, keyNode, valueNode)
		childKnown, _ := known[key].(map[string]any)
		if childPath == "db.cluster" {
			changed = pruneDatabaseClusterNode(valueNode, removed, childPath) || changed
		} else {
			changed = pruneUnknownConfigNode(valueNode, childSchema, childKnown, childPath, removed) || changed
		}
	}
	if changed {
		node.Content = content
	}
	return changed
}

func knownContactWebhookKey(key string) bool {
	key = strings.TrimSuffix(key, "_secret")
	switch key {
	case "telegram", "discord", "slack", "generic":
		return true
	default:
		return false
	}
}

func pruneDatabaseClusterNode(node *yaml.Node, removed *[]string, path string) bool {
	if node.Kind != yaml.MappingNode {
		return false
	}
	changed := false
	memberSchema := configKeySchema(reflect.TypeOf(DatabaseClusterMember{}))
	for memberIndex := 0; memberIndex+1 < len(node.Content); memberIndex += 2 {
		memberName := node.Content[memberIndex].Value
		member := node.Content[memberIndex+1]
		if _, err := strconv.Atoi(memberName); err == nil {
			if member.Kind != yaml.MappingNode {
				continue
			}
			for index := 0; index+1 < len(member.Content); index += 2 {
				driver := member.Content[index].Value
				settings := member.Content[index+1]
				if !databaseClusterTypeAllowed(driver) {
					*removed = append(*removed, path+"."+memberName+"."+driver)
					member.Content = append(member.Content[:index], member.Content[index+2:]...)
					changed = true
					index -= 2
					continue
				}
				changed = pruneUnknownConfigNode(settings, memberSchema, nil, path+"."+memberName+"."+driver, removed) || changed
			}
			continue
		}
		if !databaseClusterTypeAllowed(memberName) {
			*removed = append(*removed, path+"."+memberName)
			newContent := append([]*yaml.Node(nil), node.Content[:memberIndex]...)
			newContent = append(newContent, node.Content[memberIndex+2:]...)
			node.Content = newContent
			changed = true
			memberIndex -= 2
			continue
		}
		changed = pruneUnknownConfigNode(member, memberSchema, nil, path+"."+memberName, removed) || changed
	}
	return changed
}

func databaseClusterTypeAllowed(value string) bool {
	switch strings.ToLower(value) {
	case "sqlite", "libsql", "postgres", "mysql", "mariadb", "mssql":
		return true
	default:
		return false
	}
}

func unknownConfigWriteTarget(name string) (string, bool) {
	if strings.TrimSpace(name) == "" {
		return "", false
	}
	info, err := os.Lstat(name)
	if err != nil {
		return "", false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if filepath.Base(filepath.Dir(name)) == "server.d" {
			return "", false
		}
		resolved, err := filepath.EvalSymlinks(name)
		if err != nil {
			return "", false
		}
		name = resolved
		info, err = os.Stat(name)
		if err != nil {
			return "", false
		}
	}
	if !info.Mode().IsRegular() {
		return "", false
	}
	return name, true
}
