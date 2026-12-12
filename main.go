package main

import (
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/backups"
	"github.com/HumptyDumpty101/dbclutch/internal/mongodb"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/wailsapp/wails/v3/pkg/application"
)

const (
	startupTimeout = 5 * time.Second
	// Recovery can rehash a large archive left at the publication boundary.
	recoveryTimeout = 24 * time.Hour
)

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
	bundleRoot, err := bundledToolsRoot()
	if err != nil {
		return errors.New("could not locate the application installation")
	}
	dataRoot := filepath.Join(configDir, "dbclutch")
	ctx, cancel := context.WithTimeout(context.Background(), startupTimeout)
	store, err := profiles.Open(ctx, filepath.Join(dataRoot, "profiles.sqlite3"))
	cancel()
	if err != nil {
		return errors.New("could not open the local profile catalog")
	}
	defer store.Close()

	recoveryCtx, cancelRecovery := context.WithTimeout(context.Background(), recoveryTimeout)
	backupManager, err := backups.Open(recoveryCtx, store, dataRoot, bundleRoot)
	cancelRecovery()
	if err != nil {
		return errors.New("could not open or recover the local backup catalog")
	}
	defer backupManager.Close()

	app := application.New(application.Options{
		Name: "dbclutch",
		Services: []application.Service{
			application.NewService(profiles.NewService(store, mongodb.TestConnection)),
			application.NewService(backupManager.Service()),
		},
		Assets: application.AssetOptions{Handler: application.BundledAssetFileServer(frontendAssets)},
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

func bundledToolsRoot() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(executable) {
		return "", errors.New("application executable path is not absolute")
	}

	directory := filepath.Dir(executable)
	contents := filepath.Dir(directory)
	if runtime.GOOS == "darwin" && filepath.Base(directory) == "MacOS" &&
		filepath.Base(contents) == "Contents" && strings.EqualFold(filepath.Ext(filepath.Dir(contents)), ".app") {
		return filepath.Join(contents, "Resources", "tools"), nil
	}
	return filepath.Join(directory, "tools"), nil
}
