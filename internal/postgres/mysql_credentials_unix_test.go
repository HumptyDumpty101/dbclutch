//go:build !windows

package postgres

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMySQLCredentialJobLifecycle(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()

	store, err := OpenCredentialStore(root)
	if err != nil {
		t.Fatal(err)
	}
	failed := errors.New("fixture failed")
	err = store.WithMySQLJob("synthetic options", []byte("synthetic CA"), func(paths MySQLCredentialPaths) error {
		for filename, want := range map[string]string{paths.Options: "synthetic options", paths.Roots: "synthetic CA"} {
			info, err := os.Stat(filename)
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatal("credential file is missing or not owner-only")
			}
			data, err := os.ReadFile(filename)
			if err != nil || string(data) != want {
				t.Fatal("invalid staged credential data")
			}
		}
		entries, err := os.ReadDir(paths.Empty)
		if err != nil || len(entries) != 0 {
			t.Fatal("native plugin directory is missing or is not empty")
		}
		return failed
	})
	if !errors.Is(err, failed) {
		t.Fatalf("job returned %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	valid := mysqlPrefix + "1d75a896-63b9-4ae1-8ee0-fb184fd217b1"
	foreign := mysqlPrefix + "2d75a896-63b9-4ae1-8ee0-fb184fd217b1"
	for _, name := range []string{valid, foreign} {
		job := filepath.Join(credentialDir, name)
		if err := root.MkdirAll(filepath.Join(job, emptyName), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(filepath.Join(job, jobMarker), []byte(markerContents(valid)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(filepath.Join(job, optionsName), []byte("synthetic crash recovery"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store, err = OpenCredentialStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(root.Name(), credentialDir))
	if err != nil || len(entries) != 1 || entries[0].Name() != foreign {
		t.Fatal("credential cleanup did not remove only correctly marked jobs")
	}
}
