package urlutil

import (
	"net/url"
	"sort"
	"strings"
)

// BuildAPIURL joins an API route to a server URL and encodes path and query
// parameters without turning escaped path separators into new path segments.
func BuildAPIURL(baseURL, path string, pathParams, queryParams map[string]string) string {
	base, err := url.Parse(baseURL)
	if err != nil || base.Scheme == "" || base.Host == "" || strings.ContainsAny(path, "?#") {
		return ""
	}

	keys := make([]string, 0, len(pathParams))
	for key := range pathParams {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	replacements := make([]string, 0, len(keys)*2)
	for _, key := range keys {
		replacements = append(replacements, "{"+key+"}", url.PathEscape(pathParams[key]))
	}
	encodedRoute := strings.NewReplacer(replacements...).Replace(path)
	if encodedRoute == "" || !strings.HasPrefix(encodedRoute, "/") {
		return ""
	}

	rawPath := strings.TrimRight(base.EscapedPath(), "/") + encodedRoute
	decodedPath, err := url.PathUnescape(rawPath)
	if err != nil {
		return ""
	}
	base.Path = decodedPath
	base.RawPath = rawPath
	query := base.Query()
	for key, value := range queryParams {
		query.Set(key, value)
	}
	base.RawQuery = query.Encode()
	base.Fragment = ""
	return base.String()
}

// EncodePathSegment escapes one value used as a single URL path segment.
func EncodePathSegment(segment string) string {
	return url.PathEscape(segment)
}

// EncodeQueryValue escapes one value used in a URL query parameter.
func EncodeQueryValue(value string) string {
	return url.QueryEscape(value)
}

// BuildQueryString encodes query parameters in stable key order.
func BuildQueryString(params map[string]string) string {
	values := url.Values{}
	for key, value := range params {
		values.Set(key, value)
	}
	return values.Encode()
}
