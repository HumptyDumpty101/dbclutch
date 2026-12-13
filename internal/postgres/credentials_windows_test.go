package postgres

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/HumptyDumpty101/dbclutch/internal/privatefs"
)

func openTestCredentialRoot(t *testing.T) *os.Root {
	t.Helper()
	dir, err := privatefs.OpenDirectory(filepath.Join(t.TempDir(), "managed"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})
	root, err := dir.OpenRoot()
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func TestWindowsPrivateFSCredentialStore(t *testing.T) {
	root := openTestCredentialRoot(t)
	defer root.Close()
	store, err := OpenCredentialStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const secret = "synthetic credential"
	roots := []byte("synthetic roots")
	checkFile := func(t *testing.T, name, expected string) error {
		t.Helper()
		file, err := os.Open(name)
		if err != nil {
			return err
		}
		defer file.Close()
		if err := privatefs.ValidateFile(file, 1, 1); err != nil {
			return err
		}
		contents, err := os.ReadFile(name)
		if err == nil && string(contents) != expected {
			t.Error("staged fixture content changed")
		}
		return err
	}
	t.Run("PostgreSQL", func(t *testing.T) {
		err := store.withJob(secret, roots, func(path string) error {
			if err := checkFile(t, filepath.Join(path, passfileName), secret); err != nil {
				return err
			}
			return checkFile(t, filepath.Join(path, rootsName), string(roots))
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	for _, vendor := range []string{"OracleMySQL", "MariaDB"} {
		t.Run(vendor, func(t *testing.T) {
			err := store.WithMySQLJob(secret, roots, func(paths MySQLCredentialPaths) error {
				if err := checkFile(t, paths.Options, secret); err != nil {
					return err
				}
				return checkFile(t, paths.Roots, string(roots))
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("MongoDB", func(t *testing.T) {
		err := store.WithMongoDBJob(secret, roots, func(paths MongoDBCredentialPaths) error {
			if err := checkFile(t, paths.Config, secret); err != nil {
				return err
			}
			return checkFile(t, paths.Leaf, string(roots))
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	entries, err := os.ReadDir(filepath.Join(root.Name(), credentialDir))
	if err != nil || len(entries) != 0 {
		t.Fatalf("credential staging root has %d remaining entries: %v", len(entries), err)
	}
}
