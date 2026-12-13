package profiles

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/HumptyDumpty101/dbclutch/internal/privatefs"
	"golang.org/x/sys/windows"
)

func TestWindowsCatalogOwner(t *testing.T) {
	const childPath = "DBCLUTCH_CATALOG_TEST_CHILD_PATH"
	const childBusy = "DBCLUTCH_CATALOG_TEST_CHILD_BUSY"
	if path := os.Getenv(childPath); path != "" {
		store, err := Open(t.Context(), path)
		if store != nil {
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if os.Getenv(childBusy) == "1" {
			if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
				t.Fatalf("concurrent process did not encounter owner sharing violation: %v", err)
			}
		} else if err != nil {
			t.Fatalf("catalog owner was not released: %v", err)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "dbclutch", "profiles.sqlite3")
	store, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	runChild := func(busy string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestWindowsCatalogOwner$")
		cmd.Env = append(os.Environ(), childPath+"="+path, childBusy+"="+busy)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("catalog owner child failed: %v\n%s", err, output)
		}
	}
	runChild("1")
	if err := os.Rename(path, path+".old"); err == nil {
		t.Fatal("renamed the held catalog")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	runChild("0")
}

func TestWindowsCatalogSQLiteTempStorage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dbclutch", "profiles.sqlite3")
	store, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	checkConnection := func(t *testing.T) {
		t.Helper()
		conn, err := store.db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := conn.Close(); err != nil {
				t.Error(err)
			}
		}()
		var tempStore int
		if err := conn.QueryRowContext(t.Context(), "PRAGMA temp_store").Scan(&tempStore); err != nil || tempStore != 2 {
			t.Fatalf("SQLite temp_store = %d, want MEMORY (2): %v", tempStore, err)
		}
		var journalMode string
		if err := conn.QueryRowContext(t.Context(), "PRAGMA journal_mode").Scan(&journalMode); err != nil || journalMode != "delete" {
			t.Fatalf("SQLite journal_mode = %q, want delete: %v", journalMode, err)
		}
	}
	t.Run("initialized connection", checkConnection)
	// Force database/sql to discard the idle connection from Open and create
	// a fresh one through the same DSN on the next checkout.
	store.db.SetMaxIdleConns(0)
	if open := store.db.Stats().OpenConnections; open != 0 {
		t.Fatalf("catalog still has %d open connections", open)
	}
	t.Run("replacement connection", checkConnection)
}

func TestWindowsCatalogSQLiteJournalInheritsPrivacy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dbclutch", "profiles.sqlite3")
	store, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	tx, err := store.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil {
			t.Error(err)
		}
	}()
	if _, err := tx.ExecContext(t.Context(), "CREATE TABLE privacy_fixture (value TEXT)"); err != nil {
		t.Fatal(err)
	}
	security, err := windows.GetNamedSecurityInfo(path+"-journal", windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := security.Owner()
	if err != nil || owner == nil || !user.User.Sid.Equals(owner) {
		t.Fatalf("unexpected journal owner: %v", err)
	}
	dacl, _, err := security.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 1 {
		t.Fatalf("unexpected journal DACL: %v", err)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatal(err)
	}
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERITED_ACE == 0 ||
		!user.User.Sid.Equals((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
		t.Fatal("SQLite journal did not inherit the current-user ACE")
	}
}

func TestWindowsCatalogRefusesUntrustedEntries(t *testing.T) {
	const name = "profiles.sqlite3"
	fixtureBytes := []byte("synthetic file outside catalog ownership")
	for _, entry := range []struct{ name, errorText string }{
		{"", "validate catalog directory"},
		{name, "validate catalog file"},
		{name + "-journal", "validate SQLite -journal sidecar"},
		{name + "-wal", "validate SQLite -wal sidecar"},
		{name + "-shm", "validate SQLite -shm sidecar"},
	} {
		t.Run("ACL "+entry.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "dbclutch")
			path := filepath.Join(root, name)
			prepareLegacyCatalogFile(t, path)
			entryPath := filepath.Join(root, entry.name)
			if entry.name != "" {
				if err := os.WriteFile(entryPath, fixtureBytes, 0600); err != nil {
					t.Fatal(err)
				}
			}
			giveEveryoneReadAccess(t, entryPath)
			assertWindowsCatalogRefused(t, path, entry.errorText)
			if entry.name != "" {
				if contents, err := os.ReadFile(entryPath); err != nil || !bytes.Equal(contents, fixtureBytes) {
					t.Fatalf("rejected entry was mutated: %v", err)
				}
			}
		})
		if entry.name == "" {
			continue
		}
		t.Run("hard link "+entry.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "dbclutch")
			path := filepath.Join(root, name)
			prepareLegacyCatalogFile(t, path)
			entryPath := filepath.Join(root, entry.name)
			if err := os.WriteFile(entryPath, fixtureBytes, 0600); err != nil {
				t.Fatal(err)
			}
			alias := filepath.Join(root, "second-name")
			if err := os.Link(entryPath, alias); err != nil {
				t.Fatal(err)
			}
			assertWindowsCatalogRefused(t, path, entry.errorText)
			if contents, err := os.ReadFile(alias); err != nil || !bytes.Equal(contents, fixtureBytes) {
				t.Fatalf("linked file was mutated: %v", err)
			}
		})
	}
}

func TestWindowsCatalogRefusesDirectoryJunction(t *testing.T) {
	const name = "profiles.sqlite3"
	root := t.TempDir()
	for _, relative := range []string{"", "nested"} {
		t.Run("depth "+relative, func(t *testing.T) {
			target := filepath.Join(root, "target", relative)
			original := filepath.Join(target, name)
			prepareLegacyCatalogFile(t, original)
			junction := filepath.Join(t.TempDir(), "directory-junction")
			createTestDirectoryJunction(t, junction, filepath.Join(root, "target"))
			viaJunction := filepath.Join(junction, relative, name)
			actual, actualErr := os.Stat(original)
			resolved, resolveErr := os.Stat(viaJunction)
			if err := errors.Join(actualErr, resolveErr); err != nil || !os.SameFile(actual, resolved) {
				t.Fatalf("the synthetic junction did not resolve to the fixture: %v", err)
			}
			assertWindowsCatalogRefused(t, viaJunction, "validate catalog directory")
			if info, err := os.Stat(original); err != nil || info.Size() != 0 {
				t.Fatalf("catalog at the junction target was mutated: %v", err)
			}
		})
	}
}

func assertWindowsCatalogRefused(t *testing.T, path, wantError string) {
	t.Helper()
	store, err := Open(t.Context(), path)
	if err == nil {
		t.Fatalf("untrusted catalog storage accepted (close: %v)", store.Close())
	}
	if !errors.Is(err, privatefs.ErrUnsafe) || !strings.Contains(err.Error(), wantError) {
		t.Fatalf("unexpected catalog guard failure: %v", err)
	}
}

func giveEveryoneReadAccess(t *testing.T, path string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	security, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")(A;;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := security.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func createTestDirectoryJunction(t *testing.T, path, target string) {
	t.Helper()
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	// Mount point reparse data enables a local fixture without requiring
	// Developer Mode or the symbolic-link privilege of an elevated token.
	substitute, err := windows.UTF16FromString(`\??\` + target)
	if err != nil {
		t.Fatal(err)
	}
	printName, err := windows.UTF16FromString(target)
	if err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	header := struct {
		tag                                uint32
		length, reserved                   uint16
		substituteOffset, substituteLength uint16
		printOffset, printLength           uint16
	}{
		tag:              windows.IO_REPARSE_TAG_MOUNT_POINT,
		length:           uint16(8 + 2*(len(substitute)+len(printName))),
		substituteLength: uint16(2 * (len(substitute) - 1)),
		printOffset:      uint16(2 * len(substitute)),
		printLength:      uint16(2 * (len(printName) - 1)),
	}
	if err := errors.Join(binary.Write(&data, binary.LittleEndian, header),
		binary.Write(&data, binary.LittleEndian, substitute), binary.Write(&data, binary.LittleEndian, printName)); err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	var returned uint32
	buffer := data.Bytes()
	err = windows.DeviceIoControl(handle, windows.FSCTL_SET_REPARSE_POINT, &buffer[0], uint32(len(buffer)),
		nil, 0, &returned, nil)
	if err := errors.Join(err, windows.CloseHandle(handle)); err != nil {
		t.Fatal(err)
	}
}
