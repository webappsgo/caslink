package graphql

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"time"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/server/model"
	"github.com/webappsgo/caslink/src/server/service"
)

// startTime marks when this process (and therefore the GraphQL resolver
// layer) started, used for the health.uptime field — mirrors handler/
// health.go's own startTime, which this package cannot import directly.
var startTime = time.Now()

// Info carries the build/runtime metadata the health/version resolvers
// expose, mirroring handler.HealthHandler/VersionHandler's fields.
type Info struct {
	Version   string
	CommitID  string
	BuildDate string
	Mode      string
}

// Resolver backs the GraphQL schema in schema.go against the real
// URL/token services. GraphQL is a public query-only surface; writes remain
// available through the REST API.
type Resolver struct {
	urlService *service.URLService
	info       Info
}

// NewResolver constructs a Resolver.
func NewResolver(urlService *service.URLService, info Info) *Resolver {
	return &Resolver{urlService: urlService, info: info}
}

// Execute parses and runs a single GraphQL query document and
// returns the canonical GraphQL response envelope:
// {"data": {...}, "errors": [...]} — errors is present only when at least
// one top-level field failed to resolve (partial-success semantics).
func (res *Resolver) Execute(r *http.Request, query string, variables map[string]interface{}) map[string]interface{} {
	doc, err := parseDocument(query)
	if err != nil {
		return map[string]interface{}{
			"data": nil,
			"errors": []map[string]interface{}{
				{"message": i18n.T(i18n.LangFromContext(r.Context()), "graphql.errors.invalid_query"), "extensions": map[string]string{"code": "GRAPHQL_PARSE_ERROR"}},
			},
		}
	}
	if len(doc.selection) == 0 {
		return map[string]interface{}{
			"data": nil,
			"errors": []map[string]interface{}{
				{"message": i18n.T(i18n.LangFromContext(r.Context()), "graphql.errors.empty_selection"), "extensions": map[string]string{"code": "GRAPHQL_VALIDATION_ERROR"}},
			},
		}
	}
	if doc.operation != "query" {
		return map[string]interface{}{
			"data": nil,
			"errors": []map[string]interface{}{
				{"message": i18n.T(i18n.LangFromContext(r.Context()), "graphql.errors.query_only"), "extensions": map[string]string{"code": "GRAPHQL_VALIDATION_ERROR"}},
			},
		}
	}

	ctx := r.Context()
	data := map[string]interface{}{}
	var errs []map[string]interface{}

	for _, f := range doc.selection {
		key := f.Name
		if f.Alias != "" {
			key = f.Alias
		}

		var val interface{}
		var ferr error
		val, ferr = res.resolveQueryField(ctx, r, f, variables)

		if ferr != nil {
			data[key] = nil
			errs = append(errs, map[string]interface{}{
				"message":    ferr.Error(),
				"path":       []string{key},
				"extensions": map[string]string{"code": "GRAPHQL_EXECUTION_ERROR"},
			})
			continue
		}
		data[key] = val
	}

	result := map[string]interface{}{"data": data}
	if len(errs) > 0 {
		result["errors"] = errs
	}
	return result
}

func (res *Resolver) resolveQueryField(ctx context.Context, r *http.Request, f astField, variables map[string]interface{}) (interface{}, error) {
	switch f.Name {
	case "health":
		return res.resolveHealth(f), nil
	case "version":
		return res.resolveVersion(f), nil
	case "url":
		return res.resolveURL(ctx, r, f, variables)
	default:
		return nil, errors.New(i18n.Tf(i18n.LangFromContext(ctx), "graphql.errors.unknown_query_field", "field", f.Name))
	}
}

// ---- health / version ----------------------------------------------------

func (res *Resolver) resolveHealth(f astField) map[string]interface{} {
	h := map[string]interface{}{
		"status":    "healthy",
		"version":   res.info.Version,
		"mode":      res.info.Mode,
		"uptime":    formatUptime(time.Since(startTime)),
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
	return project(h, f.Selection)
}

func (res *Resolver) resolveVersion(f astField) map[string]interface{} {
	v := map[string]interface{}{
		"version":    res.info.Version,
		"commit":     res.info.CommitID,
		"built":      res.info.BuildDate,
		"go_version": runtime.Version(),
		"os":         runtime.GOOS,
		"arch":       runtime.GOARCH,
	}
	return project(v, f.Selection)
}

// formatUptime renders a duration as "Xd Xh Xm Xs", matching
// handler/health.go's uptime formatting.
func formatUptime(d time.Duration) string {
	d = d.Round(time.Second)
	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	hours := d / time.Hour
	d -= hours * time.Hour
	minutes := d / time.Minute
	d -= minutes * time.Minute
	seconds := d / time.Second
	return fmt.Sprintf("%dd %dh %dm %ds", days, hours, minutes, seconds)
}

// project narrows a flat scalar-field map down to only the requested
// (possibly aliased) sub-fields. Every GraphQL object type in this schema
// (Health, Version, URL) has scalar-only fields, so no recursive
// projection is needed.
func project(obj map[string]interface{}, sel []astField) map[string]interface{} {
	if len(sel) == 0 {
		return obj
	}
	out := make(map[string]interface{}, len(sel))
	for _, f := range sel {
		alias := f.Name
		if f.Alias != "" {
			alias = f.Alias
		}
		out[alias] = obj[f.Name]
	}
	return out
}

// ---- url / urls -----------------------------------------------------------

func (res *Resolver) resolveURL(ctx context.Context, r *http.Request, f astField, variables map[string]interface{}) (interface{}, error) {
	code, err := stringArg(f, "code", variables, true, i18n.LangFromContext(ctx))
	if err != nil {
		return nil, err
	}

	u, err := res.urlService.GetURLByCode(ctx, code)
	if err != nil {
		if err == model.ErrURLNotFound || err == model.ErrURLExpired {
			return nil, nil
		}
		return nil, errors.New(i18n.T(i18n.LangFromContext(ctx), "graphql.errors.url_load_failed"))
	}
	if !service.CanView(u, false, "", 0) {
		return nil, nil
	}
	return project(urlToMap(u), f.Selection), nil
}

// urlToMap converts a model.URL into the scalar-only shape the URL GraphQL
// type exposes (id, short_code, long_url, title, description, custom_code,
// expires_at, created_at, updated_at).
func urlToMap(u *model.URL) map[string]interface{} {
	m := map[string]interface{}{
		"id":          u.ID,
		"short_code":  u.ShortCode,
		"long_url":    u.LongURL,
		"custom_code": u.CustomCode,
		"created_at":  u.CreatedAt.UTC().Format(time.RFC3339),
		"updated_at":  u.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if u.Title != nil {
		m["title"] = *u.Title
	}
	if u.Description != nil {
		m["description"] = *u.Description
	}
	if u.ExpiresAt != nil {
		m["expires_at"] = u.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return m
}

// ---- argument helpers ------------------------------------------------

func argValue(f astField, name string, variables map[string]interface{}) (interface{}, bool) {
	v, ok := f.Arguments[name]
	if !ok {
		return nil, false
	}
	return v.resolve(variables), true
}

func stringArg(f astField, name string, variables map[string]interface{}, required bool, lang string) (string, error) {
	v, ok := argValue(f, name, variables)
	s := toString(v)
	if !ok || s == "" {
		if required {
			return "", errors.New(i18n.Tf(lang, "graphql.errors.argument_required", "argument", name))
		}
		return "", nil
	}
	return s, nil
}

func toString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
