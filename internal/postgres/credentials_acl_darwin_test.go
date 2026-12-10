//go:build cgo

package postgres

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCredentialStoreRejectsDarwinACL(t *testing.T) {
	t.Run("inherited staging root", func(t *testing.T) {
		root := credentialTestRoot(t)
		addCredentialTestACL(t, root.Name(), "everyone allow list,search,directory_inherit,only_inherit")
		if _, err := OpenCredentialStore(root); !errors.Is(err, ErrCredentials) {
			t.Fatalf("credential root with inherited ACL returned %v", err)
		}
		path := filepath.Join(root.Name(), credentialDir)
		assertCredentialTestMode(t, path, 0o700)
		assertCredentialTestEmptyDir(t, path)
	})

	t.Run("staging root changed after opening", func(t *testing.T) {
		root := credentialTestRoot(t)
		store, err := OpenCredentialStore(root)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := store.Close(); err != nil {
				t.Error(err)
			}
		})
		path := filepath.Join(root.Name(), credentialDir)
		addCredentialTestACL(t, path, "everyone allow list,search")
		assertCredentialTestMode(t, path, 0o700)
		err = store.withJob("synthetic passfile", nil, func(string) error {
			t.Fatal("started a native job with a non-private staging root")
			return nil
		})
		if !errors.Is(err, ErrCredentials) {
			t.Fatalf("credential job returned %v", err)
		}
		assertCredentialTestEmptyDir(t, path)
	})

	t.Run("marked job directory", func(t *testing.T) {
		root := credentialTestRoot(t)
		const name = jobPrefix + "1d75a896-63b9-4ae1-8ee0-fb184fd217b1"
		jobPath := filepath.Join(credentialDir, name)
		if err := root.MkdirAll(jobPath, 0o700); err != nil {
			t.Fatal(err)
		}
		markerPath := filepath.Join(jobPath, jobMarker)
		if err := root.WriteFile(markerPath, []byte(markerContents(name)), 0o600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root.Name(), jobPath)
		addCredentialTestACL(t, path, "everyone allow list,search")
		assertCredentialTestMode(t, path, 0o700)
		store, err := OpenCredentialStore(root)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := root.Stat(markerPath); err != nil {
			t.Fatalf("recovery touched a marked job with an ACL: %v", err)
		}
	})
}

func TestCredentialWriteRejectsInheritedDarwinACLBeforeBytes(t *testing.T) {
	root := credentialTestRoot(t)
	addCredentialTestACL(t, root.Name(), "everyone allow read,file_inherit,only_inherit")
	for _, filename := range []string{passfileName, rootsName} {
		if err := writeCredential(root, filename, []byte("synthetic credential")); !errors.Is(err, ErrCredentials) {
			t.Fatalf("credential file with inherited ACL returned %v", err)
		}
		info := assertCredentialTestMode(t, filepath.Join(root.Name(), filename), 0o600)
		if info.Size() != 0 {
			t.Fatalf("credential file contains %d bytes after rejection", info.Size())
		}
	}
}

func credentialTestRoot(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

func addCredentialTestACL(t *testing.T, path, entry string) {
	t.Helper()
	output, err := exec.CommandContext(t.Context(), "/bin/chmod", "+a", entry, path).CombinedOutput()
	if err != nil {
		t.Fatalf("create synthetic ACL: %v: %s", err, output)
	}
}

func assertCredentialTestMode(t *testing.T, path string, want fs.FileMode) fs.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != want {
		t.Fatalf("permissions after ACL change = %o, want %o", info.Mode().Perm(), want)
	}
	return info
}

func assertCredentialTestEmptyDir(t *testing.T, path string) {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected empty staging root, found %d entries: %v", len(entries), err)
	}
}
