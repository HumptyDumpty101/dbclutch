//go:build cgo

package backups

import (
	"errors"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRestoreSnapshotRejectsDarwinACL(t *testing.T) {
	root := snapshotTestRoot(t)
	data, _ := snapshotFixture(t)
	source := snapshotSource(t, root, data)
	if err := root.Mkdir(restoreSpoolDir, privateDir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root.Name(), restoreSpoolDir)
	output, err := exec.CommandContext(t.Context(), "/bin/chmod", "+a", "everyone allow read,file_inherit,only_inherit", path).CombinedOutput()
	if err != nil {
		t.Fatalf("create synthetic inherited ACL: %v: %s", err, output)
	}
	info, err := root.Stat(restoreSpoolDir)
	if err != nil || info.Mode().Perm() != privateDir {
		t.Fatalf("test ACL changed the private directory mode: %v, %v", info, err)
	}
	snapshot, err := prepareRestoreSnapshot(t.Context(), root, source, snapshotEntry(data))
	if snapshot != nil || !errors.Is(err, errUnsafeFile) {
		t.Fatalf("spool ACL returned a snapshot or wrong error: %v", err)
	}
	assertNoSpoolFiles(t, root)
}
