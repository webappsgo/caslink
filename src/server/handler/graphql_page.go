package handler

import (
	"net/http"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/graphql"
	"github.com/webappsgo/caslink/src/server/tmpl"
)

type graphqlConsoleData struct {
	tmpl.Data
	PageTitle     string
	GraphQLAPIURL string
	TextBrowser   bool
}

// GraphQLConsole renders the public GraphiQL tool and its text-browser fallback.
func GraphQLConsole(renderer *tmpl.Renderer, cfg *config.ServerConfig, version string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		requestedTheme := r.URL.Query().Get("theme")
		base := newPageData(cfg, r, "GraphQL", nil)
		pageTitle := strings.ReplaceAll(i18n.T(i18n.LangFromContext(r.Context()), "graphql.title"), "{app_name}", base.AppName)
		base.Version = version
		base.Theme = graphql.GetTheme(requestedTheme, base.Theme)
		_, themeStamp := graphql.GeneratedThemeCSS()
		base.GraphQLThemeURL = tmpl.TemplatePath(base.BaseURL, "/static/css/graphql-theme.css") + "?v=" + themeStamp
		textBrowser := isTextBrowser(r)
		if !textBrowser {
			base.PageScripts = []string{"docs-graphiql"}
			base.PageStylesheets = []string{
				tmpl.TemplateAsset(base.BaseURL, base.BuildStamp, "vendor/graphiql/graphiql-3.8.3.min.css"),
				base.GraphQLThemeURL,
			}
		}
		apiURL := tmpl.TemplatePath(base.BaseURL, cfg.Server.APIBasePath()+"/server/graphql")
		renderer.Render(w, "template/page/server/graphql.tmpl", graphqlConsoleData{
			Data: base, PageTitle: pageTitle, GraphQLAPIURL: apiURL, TextBrowser: textBrowser,
		})
	}
}
