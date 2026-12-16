package graphql

import (
	"regexp"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
)

var introspectionTypeName = regexp.MustCompile(`__type\s*\(\s*name\s*:\s*"([A-Za-z0-9_]+)"`)

type introspectionField struct {
	name        string
	description string
	typeName    string
	nonNull     bool
	args        []introspectionArgument
}

type introspectionArgument struct {
	name     string
	typeName string
	nonNull  bool
}

func introspectionTypeRef(name string, nonNull bool) map[string]interface{} {
	kind := "SCALAR"
	if name == "Query" || name == "Health" || name == "Version" || name == "URL" {
		kind = "OBJECT"
	}
	ref := map[string]interface{}{"kind": kind, "name": name, "ofType": nil}
	if nonNull {
		return map[string]interface{}{"kind": "NON_NULL", "name": nil, "ofType": ref}
	}
	return ref
}

func introspectionArgumentMap(argument introspectionArgument) map[string]interface{} {
	return map[string]interface{}{
		"name": argument.name, "description": nil, "type": introspectionTypeRef(argument.typeName, argument.nonNull),
		"defaultValue": nil,
	}
}

func introspectionFieldMap(field introspectionField) map[string]interface{} {
	args := make([]map[string]interface{}, 0, len(field.args))
	for _, argument := range field.args {
		args = append(args, introspectionArgumentMap(argument))
	}
	return map[string]interface{}{
		"name": field.name, "description": field.description, "args": args,
		"type": introspectionTypeRef(field.typeName, field.nonNull), "isDeprecated": false, "deprecationReason": nil,
	}
}

func introspectionObject(name, description string, fields []introspectionField) map[string]interface{} {
	resolvedFields := make([]map[string]interface{}, 0, len(fields))
	for _, field := range fields {
		resolvedFields = append(resolvedFields, introspectionFieldMap(field))
	}
	return map[string]interface{}{
		"kind": "OBJECT", "name": name, "description": description, "specifiedByURL": nil,
		"fields": resolvedFields, "interfaces": []interface{}{}, "possibleTypes": nil,
		"enumValues": nil, "inputFields": nil,
	}
}

func introspectionScalar(name string) map[string]interface{} {
	return map[string]interface{}{
		"kind": "SCALAR", "name": name, "description": nil, "specifiedByURL": nil,
		"fields": nil, "interfaces": nil, "possibleTypes": nil, "enumValues": nil, "inputFields": nil,
	}
}

func introspectionSchema(lang string) map[string]interface{} {
	fields := []introspectionField{
		{name: "health", description: i18n.T(lang, "graphql.field_descriptions.health"), typeName: "Health", nonNull: true},
		{name: "version", description: i18n.T(lang, "graphql.field_descriptions.version"), typeName: "Version", nonNull: true},
		{name: "url", description: i18n.T(lang, "graphql.field_descriptions.url"), typeName: "URL", args: []introspectionArgument{{name: "code", typeName: "String", nonNull: true}}},
	}
	objects := []map[string]interface{}{
		introspectionObject("Query", "The root query type.", fields),
		introspectionObject("Health", "Public health information.", []introspectionField{
			{name: "status", typeName: "String", nonNull: true}, {name: "version", typeName: "String", nonNull: true},
			{name: "mode", typeName: "String", nonNull: true}, {name: "uptime", typeName: "String", nonNull: true},
			{name: "timestamp", typeName: "String", nonNull: true},
		}),
		introspectionObject("Version", "Build and runtime version information.", []introspectionField{
			{name: "version", typeName: "String", nonNull: true}, {name: "commit", typeName: "String", nonNull: true},
			{name: "built", typeName: "String", nonNull: true}, {name: "go_version", typeName: "String", nonNull: true},
			{name: "os", typeName: "String", nonNull: true}, {name: "arch", typeName: "String", nonNull: true},
		}),
		introspectionObject("URL", "A public shortened URL.", []introspectionField{
			{name: "id", typeName: "Int", nonNull: true}, {name: "short_code", typeName: "String", nonNull: true},
			{name: "long_url", typeName: "String", nonNull: true}, {name: "title", typeName: "String"},
			{name: "description", typeName: "String"}, {name: "custom_code", typeName: "Boolean", nonNull: true},
			{name: "expires_at", typeName: "String"}, {name: "created_at", typeName: "String", nonNull: true},
			{name: "updated_at", typeName: "String", nonNull: true},
		}),
	}
	for _, name := range []string{"Boolean", "Float", "ID", "Int", "String"} {
		objects = append(objects, introspectionScalar(name))
	}
	return map[string]interface{}{
		"description":  nil,
		"queryType":    introspectionObject("Query", "The root query type.", fields),
		"mutationType": nil, "subscriptionType": nil, "types": objects, "directives": []interface{}{},
	}
}

func introspectionResponse(query, lang string) (map[string]interface{}, bool) {
	if !strings.Contains(query, "__schema") && !strings.Contains(query, "__type") {
		return nil, false
	}
	schema := introspectionSchema(lang)
	if strings.Contains(query, "__schema") {
		return map[string]interface{}{"data": map[string]interface{}{"__schema": schema}}, true
	}
	match := introspectionTypeName.FindStringSubmatch(query)
	if len(match) != 2 {
		return map[string]interface{}{"data": map[string]interface{}{"__type": nil}}, true
	}
	for _, candidate := range schema["types"].([]map[string]interface{}) {
		if candidate["name"] == match[1] {
			return map[string]interface{}{"data": map[string]interface{}{"__type": candidate}}, true
		}
	}
	return map[string]interface{}{"data": map[string]interface{}{"__type": nil}}, true
}
