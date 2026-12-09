//go:build !production

package main

import "os"

// Keeping development assets on disk permits binding generation from a clean checkout.
var frontendAssets = os.DirFS("frontend/dist")
