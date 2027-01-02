package jsonutil

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	internalIPPattern     = regexp.MustCompile(`(?i)(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})`)
	filesystemPathPattern = regexp.MustCompile(`(?i)(?:^|[\s"'=(:,])(?:/(?:root|home|users|library|private|volumes|etc|var|tmp|opt|usr|srv|mnt|workspace|app|data|config|proc|sys)(?:/[^\s"'<>),;]*)?|[a-z]:\\(?:users|windows|program files)(?:\\[^\s"'<>),;]*)?)`)
	embeddedURLPattern    = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s<>"']+`)
)

var sensitiveQueryNames = map[string]struct{}{
	"token": {}, "session": {}, "code": {}, "key": {}, "password": {}, "secret": {},
	"auth": {}, "pwd": {}, "api_key": {}, "apikey": {}, "access_token": {}, "refresh_token": {},
}

var applicationRouteType = reflect.TypeOf(ApplicationRoute(""))

// ApplicationRoute marks a same-origin route assembled by the server.
type ApplicationRoute string

// OutputDebugProvider supplies the one debug flag permitted to retain fields
// marked dev_only in a public JSON response.
type OutputDebugProvider interface {
	PublicOutputDebugEnabled() bool
}

// Write serializes a response using the shared output sanitizer and appends
// exactly one newline.
func Write(w io.Writer, value any) error {
	return WriteWithDebug(w, value, debugOutputEnabled(w))
}

// WriteWithDebug sanitizes and writes a response value. Struct fields without
// an explicit JSON tag are omitted; map keys are treated as explicit fields.
func WriteWithDebug(w io.Writer, value any, debug bool) error {
	sanitized, err := sanitizeValue(reflect.ValueOf(value), "", debug)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(sanitized, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

// SanitizeJSON applies the string-level pipeline to an already encoded JSON
// value. Callers should prefer Write for typed response values so the
// struct-field allow-list and dev_only tags remain available.
func SanitizeText(value, fieldName string) string {
	sanitized, _ := sanitizeString(value, fieldName)
	return sanitized
}

func SanitizeJSON(data []byte) ([]byte, error) {
	var decoded any
	if err := json.Unmarshal(data, &decoded); err != nil {
		return nil, err
	}
	sanitized, err := sanitizeGeneric(decoded, "")
	if err != nil {
		return nil, err
	}
	return json.Marshal(sanitized)
}

func debugOutputEnabled(writer io.Writer) bool {
	for depth := 0; depth < 12 && writer != nil; depth++ {
		if provider, ok := writer.(OutputDebugProvider); ok {
			return provider.PublicOutputDebugEnabled()
		}
		unwrapper, ok := writer.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return false
		}
		writer = unwrapper.Unwrap()
	}
	return false
}

func sanitizeValue(value reflect.Value, fieldName string, debug bool) (any, error) {
	if !value.IsValid() {
		return nil, nil
	}
	if value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return nil, nil
		}
		if value.CanInterface() && useJSONMarshaler(value) {
			if marshaler, ok := value.Interface().(json.Marshaler); ok {
				return sanitizeMarshaled(marshaler, fieldName, debug)
			}
		}
		return sanitizeValue(value.Elem(), fieldName, debug)
	}
	if value.CanInterface() && useJSONMarshaler(value) {
		if marshaler, ok := value.Interface().(json.Marshaler); ok {
			return sanitizeMarshaled(marshaler, fieldName, debug)
		}
	}

	switch value.Kind() {
	case reflect.String:
		return sanitizeStringValue(value.String(), fieldName, value.Type() == applicationRouteType)
	case reflect.Bool:
		return value.Bool(), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return value.Int(), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return value.Uint(), nil
	case reflect.Float32, reflect.Float64:
		return value.Float(), nil
	case reflect.Slice, reflect.Array:
		if value.Kind() == reflect.Slice && value.Type().Elem().Kind() == reflect.Uint8 {
			if value.IsNil() {
				return nil, nil
			}
			encoded := make([]byte, value.Len())
			for index := range encoded {
				encoded[index] = byte(value.Index(index).Uint())
			}
			return base64.StdEncoding.EncodeToString(encoded), nil
		}
		result := make([]any, value.Len())
		for index := range result {
			item, err := sanitizeValue(value.Index(index), fieldName, debug)
			if err != nil {
				return nil, err
			}
			result[index] = item
		}
		return result, nil
	case reflect.Map:
		result := make(map[string]any, value.Len())
		iterator := value.MapRange()
		for iterator.Next() {
			keyValue := iterator.Key()
			if keyValue.Kind() != reflect.String {
				continue
			}
			key := keyValue.String()
			item, err := sanitizeValue(iterator.Value(), key, debug)
			if err != nil {
				return nil, err
			}
			result[key] = item
		}
		return result, nil
	case reflect.Struct:
		result := make(map[string]any, value.NumField())
		typeOfValue := value.Type()
		for index := 0; index < value.NumField(); index++ {
			field := typeOfValue.Field(index)
			if field.PkgPath != "" {
				continue
			}
			tag, tagged := field.Tag.Lookup("json")
			if !tagged {
				if field.Anonymous && field.Type.Kind() == reflect.Struct {
					item, err := sanitizeValue(value.Field(index), fieldName, debug)
					if err != nil {
						return nil, err
					}
					if embedded, ok := item.(map[string]any); ok {
						for name, fieldValue := range embedded {
							result[name] = fieldValue
						}
					}
				}
				continue
			}
			name, options, _ := strings.Cut(tag, ",")
			if name == "-" {
				continue
			}
			if name == "" {
				name = field.Name
			}
			if field.Tag.Get("dev_only") == "true" && !debug {
				continue
			}
			fieldValue := value.Field(index)
			if strings.Contains(options, "omitempty") && fieldValue.IsZero() {
				continue
			}
			item, err := sanitizeValue(fieldValue, name, debug)
			if err != nil {
				return nil, fmt.Errorf("sanitize JSON field %s: %w", name, err)
			}
			result[name] = item
		}
		return result, nil
	case reflect.Invalid:
		return nil, nil
	default:
		if value.CanInterface() {
			return value.Interface(), nil
		}
		return nil, nil
	}
}

func useJSONMarshaler(value reflect.Value) bool {
	for value.IsValid() && (value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer) {
		if value.IsNil() {
			return false
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return false
	}
	if value.Kind() != reflect.Struct {
		return true
	}
	typeOfValue := value.Type()
	for index := 0; index < value.NumField(); index++ {
		field := typeOfValue.Field(index)
		if field.PkgPath == "" {
			if _, tagged := field.Tag.Lookup("json"); tagged {
				return false
			}
		}
	}
	return true
}

func sanitizeMarshaled(marshaler json.Marshaler, fieldName string, debug bool) (any, error) {
	encoded, err := marshaler.MarshalJSON()
	if err != nil {
		return nil, err
	}
	var decoded any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		return nil, fmt.Errorf("decode custom JSON value: %w", err)
	}
	return sanitizeGeneric(decoded, fieldName)
}

func sanitizeGeneric(value any, fieldName string) (any, error) {
	switch typed := value.(type) {
	case string:
		return sanitizeString(typed, fieldName)
	case []any:
		result := make([]any, len(typed))
		for index, item := range typed {
			sanitized, err := sanitizeGeneric(item, fieldName)
			if err != nil {
				return nil, err
			}
			result[index] = sanitized
		}
		return result, nil
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, item := range typed {
			sanitized, err := sanitizeGeneric(item, key)
			if err != nil {
				return nil, err
			}
			result[key] = sanitized
		}
		return result, nil
	default:
		return value, nil
	}
}

func sanitizeString(value, fieldName string) (string, error) {
	return sanitizeStringValue(value, fieldName, false)
}

func sanitizeStringValue(value, fieldName string, applicationRoute bool) (string, error) {
	value = internalIPPattern.ReplaceAllString(value, "[redacted]")
	if applicationRoute && !isSafeApplicationRoute(value) {
		value = "[redacted]"
	} else if !applicationRoute {
		value = filesystemPathPattern.ReplaceAllStringFunc(value, func(match string) string {
			prefix := ""
			if len(match) > 0 && !strings.ContainsRune("/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", rune(match[0])) {
				prefix = match[:1]
			}
			return prefix + "[redacted]"
		})
	}
	if looksLikeURLField(fieldName) {
		value = redactSensitiveURLQuery(value)
	} else {
		value = redactEmbeddedURLQueries(value)
	}
	limit := 0
	byteLimit := 0
	lowerName := strings.ToLower(fieldName)
	switch {
	case looksLikeURLField(fieldName):
		limit = 256
	case strings.Contains(lowerName, "stack"):
		byteLimit = 2048
	case strings.Contains(lowerName, "message"), strings.Contains(lowerName, "sample"):
		limit = 200
	}
	if limit > 0 && utf8.RuneCountInString(value) > limit {
		runes := []rune(value)
		value = string(runes[:limit])
	}
	if byteLimit > 0 && len(value) > byteLimit {
		value = value[:byteLimit]
		for !utf8.ValidString(value) {
			value = value[:len(value)-1]
		}
	}
	return value, nil
}

func isSafeApplicationRoute(value string) bool {
	if strings.ContainsAny(value, "\\\r\n") {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Fragment != "" || !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") {
		return false
	}
	for _, segment := range strings.Split(parsed.EscapedPath(), "/") {
		decoded, err := url.PathUnescape(segment)
		if err != nil || decoded == "." || decoded == ".." || strings.ContainsRune(decoded, '/') {
			return false
		}
	}
	return true
}

func redactEmbeddedURLQueries(value string) string {
	return embeddedURLPattern.ReplaceAllStringFunc(value, func(candidate string) string {
		trimmed := strings.TrimRight(candidate, ".,;:!?)]}")
		return redactSensitiveURLQuery(trimmed) + candidate[len(trimmed):]
	})
}

func looksLikeURLField(fieldName string) bool {
	lowerName := strings.ToLower(fieldName)
	for _, part := range strings.FieldsFunc(lowerName, func(r rune) bool {
		return r == '_' || r == '-' || r == '.'
	}) {
		switch part {
		case "url", "uri", "href", "link", "endpoint", "redirect":
			return true
		}
	}
	return false
}

func redactSensitiveURLQuery(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.RawQuery == "" {
		return value
	}
	parts := strings.Split(parsed.RawQuery, "&")
	kept := parts[:0]
	for _, part := range parts {
		key := part
		if before, _, found := strings.Cut(part, "="); found {
			key = before
		}
		decodedKey, decodeErr := url.QueryUnescape(key)
		if decodeErr == nil {
			if _, sensitive := sensitiveQueryNames[strings.ToLower(decodedKey)]; sensitive {
				continue
			}
		}
		kept = append(kept, part)
	}
	parsed.RawQuery = strings.Join(kept, "&")
	return parsed.String()
}
