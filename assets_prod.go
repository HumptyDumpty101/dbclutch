//go:build production

package main

import (
	"embed"
	"io/fs"
)

//go:embed frontend/dist
var embeddedFrontend embed.FS

var frontendAssets = productionAssets()

func productionAssets() fs.FS {
	assets, err := fs.Sub(embeddedFrontend, "frontend/dist")
	if err != nil {
		panic(err)
	}
	return assets
}
