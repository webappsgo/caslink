package template

import (
	"embed"
	"io/fs"
)

//go:embed layout partial page auth user org admin
var templates embed.FS

// TemplateFS returns the embedded server page templates.
func TemplateFS() fs.FS {
	return templates
}
