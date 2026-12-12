package backups

import (
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/HumptyDumpty101/dbclutch/internal/privatefs"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"golang.org/x/sys/windows"
)

func createTestDataRoot(path string) error {
	root, err := privatefs.OpenDirectory(path, true)
	if err != nil {
		return err
	}
	return root.Close()
}

func TestWindowsBackupStorageBoundary(t *testing.T) {
	root := testDataRoot(t)
	store := openTestStore(t, root)

	t.Run("unmanaged root", func(t *testing.T) {
		expectUnsafeBackupRoot(t, store, t.TempDir())
	})
	t.Run("junction ancestor", func(t *testing.T) {
		link := filepath.Join(t.TempDir(), "junction")
		makeTestJunction(t, link, filepath.Dir(root))
		expectUnsafeBackupRoot(t, store, filepath.Join(link, filepath.Base(root)))
	})
	t.Run("linked owner file", func(t *testing.T) {
		const marker = "separate synthetic fixture"
		other := filepath.Join(root, "other-owner")
		if err := os.WriteFile(other, []byte(marker), privateFile); err != nil {
			t.Fatal(err)
		}
		owner := filepath.Join(root, lockName)
		if err := os.Link(other, owner); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := os.Remove(owner); err != nil {
				t.Error(err)
			}
		}()
		expectUnsafeBackupRoot(t, store, root)
		if got, err := os.ReadFile(other); err != nil || string(got) != marker {
			t.Fatalf("different file changed during owner validation: %v", err)
		}
	})
	t.Run("held owner and junction archive directory", func(t *testing.T) {
		profile := saveTestProfile(t, store, nil)
		manager := openTestManager(t, store, root)
		owner := filepath.Join(root, lockName)
		assertUnsharedWindowsFile(t, owner, manager.owner)
		second, err := Open(t.Context(), store, root, "")
		if err == nil {
			second.Close()
			t.Fatal("second backup manager obtained ownership")
		}

		outside := t.TempDir()
		dir, _, _ := fixturePaths(t, root, profile.ID)
		makeTestJunction(t, dir, outside)
		if op := endTestBackup(t, manager.Service(), startTestBackup(t, manager.Service(), profile)); op.Status != StatusStorage {
			t.Fatalf("junction archive directory: %+v", op)
		}
		if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
			t.Fatalf("junction target contains %d entries: %v", len(entries), err)
		}
	})
	t.Run("directory flush", func(t *testing.T) {
		manager := openTestManager(t, store, root)
		j := manager.Service().journal
		dir, err := openPrivateDir(j.archives, fixtureArchive, true)
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		for _, held := range []*storageDir{j.root, j.archives, dir} {
			if err := syncDir(held); err != nil {
				t.Fatalf("flush guarded NTFS directory: %v", err)
			}
		}
	})
}

func expectUnsafeBackupRoot(t *testing.T, store *profiles.Store, path string) {
	t.Helper()
	manager, err := Open(t.Context(), store, path, "")
	if manager != nil {
		manager.Close()
	}
	if !errors.Is(err, errUnsafeFile) {
		t.Fatalf("unsafe storage did not fail closed: %v", err)
	}
}

func TestWindowsRestoreSpoolHandle(t *testing.T) {
	dir, err := openDataRoot(testDataRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if spool, err := openRestoreSpool(dir, math.MaxInt64); !errors.Is(err, errRestoreSnapshotSpace) {
		if spool != nil {
			spool.Close()
		}
		t.Fatalf("restore capacity check: %v", err)
	}
	previous := ""
	for range 2 {
		spool, err := openRestoreSpool(dir, 1)
		if err != nil {
			t.Fatal(err)
		}
		path := spool.Name()
		t.Cleanup(func() { _ = spool.Close() })
		if filepath.Dir(path) != filepath.Join(dir.Name(), restoreSpoolDir) || !validID(filepath.Base(path)) || path == previous {
			t.Fatal("restore spool name is not unique and confined")
		}
		previous = path
		if err := privatefs.ValidateFile(spool, 1, 1); err != nil {
			t.Fatal(err)
		}
		assertUnsharedWindowsFile(t, path, spool)
		if err := spool.Close(); err != nil {
			t.Fatal(err)
		}
		mustNotExist(t, path)
	}
}

func TestWindowsRecoverArchiveLinks(t *testing.T) {
	for _, fixtures := range []struct {
		name      string
		ready     bool
		extraLink bool
	}{
		{name: "staged pair"},
		{name: "ready pair", ready: true},
		{name: "unexpected third link", extraLink: true},
	} {
		t.Run(fixtures.name, func(t *testing.T) {
			root := testDataRoot(t)
			store := openTestStore(t, root)
			profile := saveTestProfile(t, store, nil)
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			runCrashFixture(t, root, "staged")
			_, final, partial := fixturePaths(t, root, profile.ID)
			identity := testFileIdentity(t, partial)
			if err := os.Link(partial, final); err != nil {
				t.Fatal(err)
			}
			extra := partial + ".link"
			if fixtures.extraLink {
				if err := os.Link(partial, extra); err != nil {
					t.Fatal(err)
				}
			}
			store = openTestStore(t, root)
			if fixtures.ready {
				if err := store.CompleteArchive(t.Context(), fixtureArchive); err != nil {
					t.Fatal(err)
				}
			}
			wantArchives := 1
			if fixtures.extraLink {
				wantArchives = 0
			}
			for range 2 {
				manager := openTestManager(t, store, root)
				list := manager.Service().ListArchives(t.Context(), profile.ID)
				if list.Status != StatusOK || len(list.Archives) != wantArchives {
					t.Fatalf("link journal state: %+v", list)
				}
				if actual := testFileIdentity(t, final); actual != identity {
					t.Fatal("link recovery changed the verified archive identity")
				}
				assertRecoveredArchive(t, final, profile.ID)
				if fixtures.extraLink {
					for _, path := range []string{partial, extra} {
						if actual := testFileIdentity(t, path); actual != identity {
							t.Fatal("unrecognized link changed")
						}
					}
				} else {
					mustNotExist(t, partial)
					opened, err := openRestoreArchive(manager.Service().journal.archives, profile.ID, filepath.Base(final))
					if err != nil {
						t.Fatalf("reconciled archive is not single-linked: %v", err)
					}
					if err := opened.Close(); err != nil {
						t.Fatal(err)
					}
				}
				if _, pending, err := store.NextArchiveRecovery(t.Context(), ""); err != nil || pending {
					t.Fatalf("link journal did not settle: pending %t, error %v", pending, err)
				}
				if err := manager.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func testFileIdentity(t *testing.T, path string) privatefs.Identity {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := privatefs.FileIdentity(file)
	if err := errors.Join(err, file.Close()); err != nil {
		t.Fatal(err)
	}
	return identity
}

func assertUnsharedWindowsFile(t *testing.T, path string, file *os.File) {
	t.Helper()
	getHandleInformation := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetHandleInformation")
	var flags uint32
	ok, _, err := getHandleInformation.Call(file.Fd(), uintptr(unsafe.Pointer(&flags)))
	if ok == 0 || flags&windows.HANDLE_FLAG_INHERIT != 0 {
		t.Fatalf("unsafe Windows handle flags %#x: %v", flags, err)
	}
	for _, mode := range []int{os.O_RDONLY, os.O_WRONLY} {
		other, err := os.OpenFile(path, mode, 0)
		if err == nil {
			other.Close()
			t.Fatalf("opened exclusive file in mode %d", mode)
		}
	}
	if err := os.Remove(path); err == nil {
		t.Fatal("removed a held private file")
	}
	if err := os.Rename(path, path+".moved"); err == nil {
		t.Fatal("renamed a held private file")
	}
}

// A junction provides a reparse fixture without a symlink privilege.
func makeTestJunction(t *testing.T, path, target string) {
	t.Helper()
	if err := os.Mkdir(path, privateDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
	})
	substitute, err := windows.UTF16FromString(`\??\` + target)
	if err != nil {
		t.Fatal(err)
	}
	printable, err := windows.UTF16FromString(target)
	if err != nil {
		t.Fatal(err)
	}

	const headerSize = 8
	const dataHeaderSize = 8
	dataSize := dataHeaderSize + 2*(len(substitute)+len(printable))
	data := make([]byte, headerSize+dataSize)
	binary.LittleEndian.PutUint32(data, windows.IO_REPARSE_TAG_MOUNT_POINT)
	binary.LittleEndian.PutUint16(data[4:], uint16(dataSize))
	binary.LittleEndian.PutUint16(data[10:], uint16(2*(len(substitute)-1)))
	binary.LittleEndian.PutUint16(data[12:], uint16(2*len(substitute)))
	binary.LittleEndian.PutUint16(data[14:], uint16(2*(len(printable)-1)))
	for i, char := range append(substitute, printable...) {
		binary.LittleEndian.PutUint16(data[headerSize+dataHeaderSize+2*i:], char)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	var returned uint32
	err = windows.DeviceIoControl(handle, windows.FSCTL_SET_REPARSE_POINT, &data[0], uint32(len(data)),
		nil, 0, &returned, nil)
	if err = errors.Join(err, windows.CloseHandle(handle)); err != nil {
		t.Fatal(err)
	}
}
