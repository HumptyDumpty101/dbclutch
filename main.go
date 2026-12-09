package main

import (
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/wailsapp/wails/v3/pkg/application"
)

const startupTimeout = 5 * time.Second

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return errors.New("could not locate the per-user configuration directory")
	}
	ctx, cancel := context.WithTimeout(context.Background(), startupTimeout)
	store, err := profiles.Open(ctx, filepath.Join(configDir, "dbclutch", "profiles.sqlite3"))
	cancel()
	if err != nil {
		return errors.New("could not open the local profile catalog")
	}
	defer store.Close()

	app := application.New(application.Options{
		Name:     "dbclutch",
		Services: []application.Service{application.NewService(profiles.NewService(store))},
		Assets:   application.AssetOptions{Handler: application.BundledAssetFileServer(frontendAssets)},
		// Runtime diagnostics may include WebView call data. Bindings return
		// deliberately redacted errors and the app has no runtime request log.
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Mac:    application.MacOptions{ApplicationShouldTerminateAfterLastWindowClosed: true},
	})
	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:     "dbclutch",
		Width:     1120,
		Height:    760,
		MinWidth:  560,
		MinHeight: 560,
		URL:       "/",
	})
	if err := app.Run(); err != nil {
		return errors.New("could not run the desktop application")
	}
	return nil
}
