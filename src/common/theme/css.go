package theme

import (
	"fmt"
	"strings"
)

// DocumentationCSS emits unlayered semantic tokens for generated API
// documentation stylesheets, allowing them to theme vendored UI rules.
func DocumentationCSS() string {
	css := `:root,html.theme-dark,html[data-theme="dark"]{__DARK_PALETTE__}
html.theme-light,html[data-theme="light"]{__LIGHT_PALETTE__}
@media(prefers-color-scheme:light){html.theme-auto,html[data-theme="auto"]{__LIGHT_PALETTE__}}
html #swagger-ui,html #swagger-ui .wrapper,html #swagger-ui .opblock-tag-section,html #swagger-ui .opblock{box-sizing:border-box;min-inline-size:0;max-inline-size:100%;inline-size:100%}
html #swagger-ui{min-block-size:60dvh}
html #swagger-ui.swagger-theme-dark{--swagger-text:var(--color-text);--swagger-link:var(--color-primary)}
html #swagger-ui.swagger-theme-light{--swagger-text:var(--color-text);--swagger-link:var(--color-primary)}
html #swagger-ui .info .title,html #swagger-ui .renderedMarkdown,html #swagger-ui .renderedMarkdown p,html #swagger-ui small,html #swagger-ui small pre,html #swagger-ui code,html #swagger-ui .opblock-summary-path,html #swagger-ui .opblock-summary-description{color:var(--swagger-text)!important}
html #swagger-ui code{background:var(--color-bg-secondary)}
html #swagger-ui a,html #swagger-ui .url{color:var(--swagger-link)!important}
html #swagger-ui .opblock-summary-method{background:var(--color-bg-secondary)!important;border:var(--border-width) solid var(--color-border)!important;color:var(--color-text)!important;font-weight:var(--font-weight-bold)}
html #swagger-ui .opblock-summary,html #swagger-ui .opblock-summary-control{display:flex;min-inline-size:0!important;max-inline-size:100%;inline-size:100%;min-block-size:var(--tap-target);box-sizing:border-box;align-items:flex-start;flex-wrap:wrap;white-space:normal!important}
html #swagger-ui .opblock-summary-method{flex:0 0 auto}
html #swagger-ui .opblock-summary-path-description-wrapper{display:flex;flex:1 1 0;min-inline-size:0;max-inline-size:100%;flex-wrap:wrap}
html #swagger-ui .opblock-summary-path,html #swagger-ui .opblock-summary-description{display:block;flex:1 1 auto;min-inline-size:0!important;max-inline-size:100%;overflow-wrap:anywhere!important;word-break:break-word;white-space:normal!important}
html #swagger-ui button.opblock-control-arrow,html #swagger-ui button.expand-operation{display:inline-flex;min-inline-size:var(--tap-target)!important;min-block-size:var(--tap-target)!important;align-items:center;justify-content:center}
html #graphiql,html #graphiql .graphiql-container,html #graphiql .graphiql-main,html #graphiql .graphiql-editor,html #graphiql .graphiql-response{min-inline-size:0;max-inline-size:100%}
html #graphiql{min-block-size:70vh}
html #graphiql .graphiql-container{color:var(--color-text)!important;background-color:var(--color-bg)!important}
html #graphiql .graphiql-logo-link{display:inline-flex;min-inline-size:var(--tap-target);min-block-size:var(--tap-target);align-items:center;justify-content:center;padding-inline:var(--space-2);color:var(--color-text)!important}
html #graphiql .CodeMirror,html #graphiql .CodeMirror-scroll{min-inline-size:0;max-inline-size:100%}
html #graphiql .CodeMirror,html #graphiql .CodeMirror-scroll{background-color:var(--color-bg-secondary)!important;color:var(--color-text)!important}
html #graphiql .CodeMirror-scroll{overflow-x:auto!important}
html #graphiql .CodeMirror-sizer{max-inline-size:100%}
html #graphiql .cm-def{color:var(--color-primary)!important}
html #graphiql .cm-string{color:var(--color-success)!important}
html #graphiql .cm-builtin{color:var(--color-warning)!important}
html #graphiql .cm-comment{color:var(--color-text)!important}
html #graphiql textarea{inline-size:100%;min-inline-size:0;min-block-size:var(--size-xl);max-inline-size:100%;font:inherit}
html #graphiql button{min-inline-size:var(--tap-target)!important;min-block-size:var(--tap-target)!important}
html #graphiql .graphiql-main{display:flex;flex-direction:column}
html #graphiql .graphiql-main>div,html #graphiql .graphiql-editor,html #graphiql .graphiql-response{inline-size:100%;max-inline-size:100%;flex:1 1 auto;min-inline-size:0}
html #graphiql .graphiql-main>div{min-inline-size:0!important;max-inline-size:100%}
html #graphiql .graphiql-editor-tools{min-inline-size:0;max-inline-size:100%;flex-wrap:wrap}
html #graphiql .graphiql-session-header{display:flex;height:auto!important;min-block-size:var(--tap-target);min-inline-size:0;max-inline-size:100%;margin-block-end:var(--space-4);padding-block-end:var(--space-2);flex-wrap:wrap;align-items:center}
html #graphiql .graphiql-session-header-right{display:flex;min-inline-size:0;max-inline-size:100%;flex-wrap:wrap;align-items:center}
html #graphiql .graphiql-toolbar{display:flex;min-inline-size:0;max-inline-size:100%;flex-wrap:wrap}
html #swagger-ui .opblock-summary-method{min-inline-size:0}
@media (min-width: 768px){html #graphiql .graphiql-main{flex-direction:row}html #graphiql .graphiql-main>div,html #graphiql .graphiql-editor,html #graphiql .graphiql-response{inline-size:auto;flex:1 1 0}}`
	return strings.NewReplacer(
		"__DARK_PALETTE__", paletteDeclarations(ThemePaletteDark),
		"__LIGHT_PALETTE__", paletteDeclarations(ThemePaletteLight),
	).Replace(css)
}

func paletteDeclarations(palette ThemePalette) string {
	return fmt.Sprintf("--color-bg:%s;--color-bg-secondary:%s;--color-bg-card:%s;--color-text:%s;--color-muted:%s;--color-border:%s;--color-success:%s;--color-warning:%s;--color-error:%s;--color-info:%s;--color-primary:%s;--color-secondary:%s;--color-accent:%s;--text:%s;--bg-surface:%s;--bg-input:%s;--link:%s;--success:%s;--warn:%s;--danger:%s;", palette.Background, palette.SurfaceAlt, palette.Surface, palette.Foreground, palette.Muted, palette.Border, palette.Success, palette.Warning, palette.Error, palette.Info, palette.Primary, palette.Secondary, palette.Accent, palette.Foreground, palette.Surface, palette.SurfaceAlt, palette.Primary, palette.Success, palette.Warning, palette.Error)
}
