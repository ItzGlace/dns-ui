// Package webui embeds the built web panel (web/ compiled by build.sh into dist/).
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// FS returns the built files.
func FS() fs.FS {
	f, _ := fs.Sub(dist, "dist")
	return f
}
