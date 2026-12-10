//go:build (darwin && cgo) || linux

package backups

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
)

const snapshotSourceID = "c7438535-a727-4fd3-8d72-d89f8658b770"

func snapshotFixture(t *testing.T) ([]byte, archive.Manifest) {
	t.Helper()
	var data bytes.Buffer
	fixture := preparedFixture{}
	manifest, err := archive.Write(t.Context(), &data, archive.Metadata{
		ArchiveID: fixtureArchive, SourceProfileID: snapshotSourceID, CreatedAtUTC: fixtureTime(),
		Source: fixture.Source(), Producer: fixture.Producer(),
	}, limits(), fixture.Produce)
	if err != nil {
		t.Fatal(err)
	}
	return data.Bytes(), manifest
}

func snapshotEntry(data []byte) restoreSnapshotEntry {
	digest := sha256.Sum256(data)
	return restoreSnapshotEntry{
		ArchiveID: fixtureArchive, SourceProfileID: snapshotSourceID,
		SizeBytes: int64(len(data)), SHA256: hex.EncodeToString(digest[:]),
	}
}

func snapshotTestRoot(t *testing.T) *os.Root {
	t.Helper()
	root, err := openDataRoot(testDataRoot(t))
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

func snapshotSource(t *testing.T, root *os.Root, data []byte) *os.File {
	t.Helper()
	if err := root.WriteFile("original.dbclutch", data, privateFile); err != nil {
		t.Fatal(err)
	}
	source, err := openPrivateFile(root, "original.dbclutch")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := source.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			t.Error(err)
		}
	})
	return source
}

func assertNoSpoolFiles(t *testing.T, root *os.Root) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root.Name(), restoreSpoolDir))
	if err != nil || len(entries) != 0 {
		t.Fatalf("spool directory entries = %v, %v", entries, err)
	}
}

func TestRestoreSnapshotSurvivesSourceChanges(t *testing.T) {
	for _, replace := range []bool{true, false} {
		name := "mutate open inode"
		if replace {
			name = "replace original path"
		}
		t.Run(name, func(t *testing.T) {
			data, manifest := snapshotFixture(t)
			root := snapshotTestRoot(t)
			source := snapshotSource(t, root, data)
			snapshot, err := prepareRestoreSnapshot(t.Context(), root, source, snapshotEntry(data))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := snapshot.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
					t.Error(err)
				}
			})
			assertNoSpoolFiles(t, root)
			if replace {
				if err := root.Rename("original.dbclutch", "renamed.dbclutch"); err != nil {
					t.Fatal(err)
				}
			}
			changed := bytes.Repeat([]byte{0x80}, len(data))
			if err := root.WriteFile("original.dbclutch", changed, privateFile); err != nil {
				t.Fatal(err)
			}
			want := changed
			if replace {
				want = data
			}
			opened, err := io.ReadAll(source)
			if err != nil || !bytes.Equal(opened, want) {
				t.Fatalf("source change did not affect the expected inode: %v", err)
			}
			if err := source.Close(); err != nil {
				t.Fatal(err)
			}
			if snapshot.Manifest() != manifest {
				t.Fatal("snapshot manifest differs from the verified fixture")
			}
			payload, err := snapshot.OpenPayload(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var nativeStdin bytes.Buffer
			_, copyErr := io.Copy(&nativeStdin, payload)
			if err := errors.Join(copyErr, payload.Close()); err != nil || nativeStdin.String() != fixtureNative {
				t.Fatalf("native stdin differs from fixture: %v", err)
			}
			if err := snapshot.Close(); err != nil {
				t.Fatal(err)
			}
			if payload, err := snapshot.OpenPayload(t.Context()); payload != nil || !errors.Is(err, os.ErrClosed) {
				t.Fatalf("replay from closed snapshot = %v", err)
			}
			assertNoSpoolFiles(t, root)
		})
	}
}

func TestRestoreSnapshotRejectsUnverifiedArchives(t *testing.T) {
	data, _ := snapshotFixture(t)
	container, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	offset, err := container.File[0].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	corrupt := bytes.Clone(data)
	corrupt[offset+int64(container.File[0].UncompressedSize64)-8] ^= 1
	for _, test := range []struct {
		name string
		data []byte
		edit func(*restoreSnapshotEntry)
		want error
	}{
		{name: "whole archive digest", data: data, edit: func(e *restoreSnapshotEntry) { e.SHA256 = strings.Repeat("0", 64) }, want: archive.ErrInvalid},
		{name: "catalog size", data: data, edit: func(e *restoreSnapshotEntry) { e.SizeBytes-- }, want: archive.ErrInvalid},
		{name: "archive limit", data: data, edit: func(e *restoreSnapshotEntry) { e.SizeBytes = archiveSize + 1 }, want: archive.ErrLimit},
		{name: "archive identity", data: data, edit: func(e *restoreSnapshotEntry) { e.ArchiveID = snapshotSourceID }, want: archive.ErrInvalid},
		{name: "profile identity", data: data, edit: func(e *restoreSnapshotEntry) { e.SourceProfileID = fixtureArchive }, want: archive.ErrInvalid},
		{name: "corrupt gzip with matching whole digest", data: corrupt, want: archive.ErrInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := snapshotTestRoot(t)
			source := snapshotSource(t, root, test.data)
			if err := root.Mkdir(restoreSpoolDir, privateDir); err != nil {
				t.Fatal(err)
			}
			entry := snapshotEntry(test.data)
			if test.edit != nil {
				test.edit(&entry)
			}
			snapshot, err := prepareRestoreSnapshot(t.Context(), root, source, entry)
			if snapshot != nil || !errors.Is(err, test.want) {
				t.Fatalf("prepare returned a snapshot or wrong error: %v", err)
			}
			assertNoSpoolFiles(t, root)
		})
	}
}

func TestRestoreSpoolCleanupAfterSpaceFailure(t *testing.T) {
	root := snapshotTestRoot(t)
	dir, err := openPrivateDir(root, restoreSpoolDir, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, probeErr := range []error{restoreSpaceError(restoreFreeSpaceReserve), syscall.EIO} {
		var opened *os.File
		spool, err := createRestoreSpool(dir, restoreFreeSpaceReserve, func(file *os.File, requiredBytes int64) error {
			assertNoSpoolFiles(t, root)
			opened = file
			info, err := file.Stat()
			if err != nil || info.Size() != 0 || info.Mode().Perm() != privateFile || requiredBytes != restoreFreeSpaceReserve {
				t.Fatalf("unexpected spool state before space check: %v, %v", info, err)
			}
			return probeErr
		})
		if spool != nil || !errors.Is(err, probeErr) || opened == nil {
			t.Fatalf("spool creation returned %v, %v", spool, err)
		}
		if _, err := opened.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("space rejection left descriptor open: %v", err)
		}
		assertNoSpoolFiles(t, root)
	}
}

type snapshotWriterFunc func([]byte) (int, error)

func (write snapshotWriterFunc) Write(data []byte) (int, error) { return write(data) }

type snapshotReaderAtFunc func([]byte, int64) (int, error)

func (read snapshotReaderAtFunc) ReadAt(data []byte, offset int64) (int, error) {
	return read(data, offset)
}

func TestCopyRestoreSnapshotCancellationAndFaults(t *testing.T) {
	data := bytes.Repeat([]byte{0xff}, 256<<10)
	digest := sha256.Sum256(data)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var sink bytes.Buffer
	err := copyRestoreSnapshot(ctx, snapshotWriterFunc(func(p []byte) (int, error) {
		cancel()
		return sink.Write(p)
	}), bytes.NewReader(data), int64(len(data)), digest)
	if !errors.Is(err, context.Canceled) || sink.Len() == 0 || sink.Len() >= len(data) {
		t.Fatalf("copy on cancellation wrote %d of %d bytes: %v", sink.Len(), len(data), err)
	}
	for _, fault := range []error{syscall.ENOSPC, syscall.EIO} {
		writer := snapshotWriterFunc(func(_ []byte) (int, error) { return 0, fault })
		if err := copyRestoreSnapshot(t.Context(), writer, bytes.NewReader(data), int64(len(data)), digest); !errors.Is(err, fault) {
			t.Fatalf("copy on disk fault = %v, want %v", err, fault)
		}
	}
	reader := snapshotReaderAtFunc(func(_ []byte, _ int64) (int, error) { return 0, syscall.EIO })
	if err := copyRestoreSnapshot(t.Context(), io.Discard, reader, int64(len(data)), digest); !errors.Is(err, syscall.EIO) {
		t.Fatalf("copy on source fault = %v", err)
	}
	for _, size := range []int{len(data) - 1, len(data) + 1} {
		sink.Reset()
		err := copyRestoreSnapshot(t.Context(), &sink, bytes.NewReader(data), int64(size), digest)
		if !errors.Is(err, archive.ErrInvalid) || sink.Len() != min(size, len(data)) {
			t.Fatalf("copy with altered size %d wrote %d bytes: %v", size, sink.Len(), err)
		}
	}
}
