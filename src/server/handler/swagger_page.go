package handler

import (
	"net/http"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/tmpl"
	appswagger "github.com/webappsgo/caslink/src/swagger"
)

type swaggerConsoleData struct {
	tmpl.Data
	PageTitle string
	SpecURL   string
}

// SwaggerConsole renders the interactive API explorer within the shared page layout.
func SwaggerConsole(renderer *tmpl.Renderer, cfg *config.ServerConfig, version string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		base := newPageData(cfg, r, "Swagger", nil)
		base.Version = version
		base.Theme = appswagger.GetTheme(r.URL.Query().Get("theme"), base.Theme)
		_, themeStamp := appswagger.GeneratedThemeCSS()
		base.SwaggerThemeURL = tmpl.TemplatePath(base.BaseURL, "/static/css/swagger-theme.css") + "?v=" + themeStamp
		base.PageStylesheets = []string{
			tmpl.TemplatePath(base.BaseURL, "/server/docs/swagger/static/swagger-ui.css"),
			base.SwaggerThemeURL,
		}
		pageTitle := strings.ReplaceAll(i18n.T(i18n.LangFromContext(r.Context()), "swagger.title"), "{app_name}", base.AppName)
		lang := i18n.LangFromContext(r.Context())
		renderer.Render(w, "template/page/server/swagger.tmpl", swaggerConsoleData{
			Data:      base,
			PageTitle: pageTitle,
			SpecURL:   tmpl.TemplatePath(base.BaseURL, cfg.Server.APIBasePath()+"/server/swagger") + "?lang=" + lang,
		})
	}
}
