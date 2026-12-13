package privatefs

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsPrivateFSProtectedCreation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "managed", "catalog")
	dir, err := OpenDirectory(path, true)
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
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	// SQLite and native clients also create entries through ordinary file APIs.
	if err := root.Mkdir("inherited", 0o700); err != nil {
		t.Fatal(err)
	}
	child, err := dir.OpenDirectory("inherited", false)
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	if err := root.WriteFile(`inherited\sidecar`, []byte("synthetic data"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := child.OpenFile("sidecar", FileOptions{Share: windows.FILE_SHARE_READ})
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := ValidateFile(file, 1, 1); err != nil {
		t.Fatal(err)
	}
	name, err := child.Filename("sidecar")
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(name)
	if err != nil || string(contents) != "synthetic data" {
		t.Fatalf("read authorized volume path: got %q, %v", contents, err)
	}
	if _, err := child.OpenFile("missing", FileOptions{}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected missing entry, got %v", err)
	}
	partial, err := child.OpenFile("partial", FileOptions{Access: windows.GENERIC_READ | windows.DELETE, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	renameErr := child.Rename(partial, "v", false)
	if err := errors.Join(renameErr, partial.Close()); err != nil {
		t.Fatalf("rename with a one-character destination: %v", err)
	}
	if _, err := os.Stat(filepath.Join(child.Name(), "v")); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsPrivateFSExclusiveReplay(t *testing.T) {
	dir, err := OpenDirectory(filepath.Join(t.TempDir(), "managed"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	const name = "spool"
	file, err := dir.OpenFile(name, FileOptions{Access: windows.GENERIC_READ | windows.GENERIC_WRITE,
		Create: true, DeleteOnClose: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	var flags uint32
	getHandleInformation := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetHandleInformation")
	if err := onFileHandle(file, func(handle windows.Handle) error {
		ok, _, err := getHandleInformation.Call(uintptr(handle), uintptr(unsafe.Pointer(&flags)))
		if ok == 0 {
			return err
		}
		return nil
	}); err != nil || flags&windows.HANDLE_FLAG_INHERIT != 0 {
		t.Fatalf("exclusive handle flags: %x, %v", flags, err)
	}
	if err := ValidateFile(file, 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("verified fixture"); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(file)
	if err != nil || string(data) != "verified fixture" {
		t.Fatalf("read held spool: got %q, %v", data, err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir.Name(), name)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("spool survived close: %v", err)
	}
}
