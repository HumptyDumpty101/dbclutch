package backups

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/google/uuid"
)

const windowsRestoreChildEnv = "DBCLUTCH_TEST_WINDOWS_RESTORE_CHILD"
const windowsRestoreCrashRoot = "DBCLUTCH_TEST_WINDOWS_RESTORE_CRASH_ROOT"
const windowsRestoreTargetFile = "synthetic-restore-target"
const windowsRestoreTargetContents = "existing synthetic target contents"

func TestWindowsRestoreChild(t *testing.T) {
	if os.Getenv(windowsRestoreChildEnv) != "1" {
		t.Skip("started by the Windows restore test")
	}
	if _, err := io.Copy(os.Stdout, os.Stdin); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

type windowsRestoreFixture struct {
	service     *Service
	archivePath string
	root        string
	input       RestoreInput
	inspections atomic.Int32
	children    atomic.Int32
}

func newWindowsRestoreFixture(t *testing.T, root string) *windowsRestoreFixture {
	t.Helper()
	targetFile := filepath.Join(root, windowsRestoreTargetFile)
	if err := os.WriteFile(targetFile, []byte(windowsRestoreTargetContents), privateFile); err != nil {
		t.Fatal(err)
	}
	store := openTestStore(t, root)
	source := saveTestProfile(t, store, nil)
	targetResult, err := profiles.NewService(store).SaveProfile(t.Context(), profiles.SaveInput{
		Details: profiles.Details{Name: "Windows replay target", Endpoint: profiles.Endpoint{
			Host: "127.0.0.1", Port: 5432, Database: "restore_fixture", Username: "target_owner", TLSMode: profiles.TLSLocalOnly,
		}},
	})
	if err != nil || targetResult.Profile == nil {
		t.Fatalf("save target: %v", err)
	}
	target := *targetResult.Profile
	service := openTestManager(t, store, root).Service()
	if op := endTestBackup(t, service, startTestBackup(t, service, source)); op.Status != StatusOK || op.ArchiveID != fixtureArchive {
		t.Fatalf("publish Windows replay fixture: %+v", op)
	}

	service.newID = uuid.NewRandom
	_, archivePath, _ := fixturePaths(t, root, source.ID)
	fixture := &windowsRestoreFixture{
		service:     service,
		archivePath: archivePath,
		root:        root,
		input:       RestoreInput{ArchiveID: fixtureArchive, TargetProfileID: target.ID, TargetRevision: target.Revision, Password: fixturePassword},
	}
	service.inspectTarget = func(_ context.Context, _ string, request postgres.RestoreRequest, password string) (postgres.RestoreTarget, error) {
		fixture.inspections.Add(1)
		if request.Profile != target || request.SourceIdentity != (preparedFixture{}).Identity() ||
			request.Manifest.SourceProfileID != source.ID || password != fixturePassword {
			return postgres.RestoreTarget{}, errors.New("incorrect target or archive identity")
		}
		return postgres.RestoreTarget{}, nil
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	service.restoreNative = func(ctx context.Context, _ string, request postgres.RestoreRequest, password string,
		_ postgres.RestoreTarget, payload io.Reader) (postgres.RestoreOutcome, error) {
		fixture.children.Add(1)
		if request.Profile != target || password != fixturePassword {
			return postgres.RestoreUnknown, errors.New("incorrect target passed for replay")
		}
		// Record the bytes consumed by an actual child on stdin. The fixture
		// runs from the test executable, independent of bundled tool routes.
		child := exec.CommandContext(ctx, executable, "-test.run=^TestWindowsRestoreChild$")
		child.Env = append(os.Environ(), windowsRestoreChildEnv+"=1")
		child.Stdin = payload
		recorded, err := child.Output()
		if err != nil || !bytes.Equal(recorded, []byte(fixtureNative)) {
			t.Errorf("child recorded incorrect replay bytes, length %d: %v", len(recorded), err)
			return postgres.RestoreUnknown, errors.New("child replay did not match")
		}
		if err := os.WriteFile(targetFile, recorded, privateFile); err != nil {
			return postgres.RestoreUnknown, err
		}
		return postgres.RestoreApplied, nil
	}
	return fixture
}

func (f *windowsRestoreFixture) prepare(t *testing.T) string {
	t.Helper()
	reply := f.service.PrepareRestore(t.Context(), f.input)
	if reply.Status != StatusOK || reply.Operation == nil || reply.Operation.Phase != PhaseQueued {
		t.Fatalf("prepare Windows restore: %+v", reply)
	}
	return reply.Operation.ID
}

func assertWindowsRestoreSpoolEmpty(t *testing.T, root string) {
	t.Helper()
	files, err := os.ReadDir(filepath.Join(root, restoreSpoolDir))
	if (err != nil && !errors.Is(err, os.ErrNotExist)) || len(files) != 0 {
		t.Fatalf("Windows restore left %d spool entries: %v", len(files), err)
	}
}

func (f *windowsRestoreFixture) checkActiveSpool() error {
	files, err := os.ReadDir(filepath.Join(f.root, restoreSpoolDir))
	if err != nil {
		return err
	}
	if len(files) != 1 || files[0].IsDir() || !validID(files[0].Name()) {
		return errors.New("expected one active Windows restore spool file")
	}
	return nil
}

func assertWindowsRestoreTargetUntouched(t *testing.T, root string) {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join(root, windowsRestoreTargetFile))
	if err != nil || string(contents) != windowsRestoreTargetContents {
		t.Fatalf("existing synthetic restore target changed: %v", err)
	}
}

func TestWindowsRestoreReplay(t *testing.T) {
	t.Run("original mutation and replacement", func(t *testing.T) {
		f := newWindowsRestoreFixture(t, testDataRoot(t))
		original, err := os.ReadFile(f.archivePath)
		if err != nil {
			t.Fatal(err)
		}
		for i, replace := range []bool{false, true} {
			preview := awaitRestorePreview(t, f.service, f.prepare(t))
			if f.children.Load() != int32(i) {
				t.Fatal("child started before explicit confirmation")
			}
			if replace {
				if err := os.Rename(f.archivePath, f.archivePath+".old"); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(f.archivePath, []byte("different synthetic original"), privateFile); err != nil {
				t.Fatal(err)
			}
			if got := f.service.ConfirmRestore(t.Context(), confirmation(preview)); got.Status != StatusOK {
				t.Fatalf("Windows restore confirmation: %+v", got)
			}
			op := endTestBackup(t, f.service, preview.ID)
			if op.Phase != PhaseCompleted || op.Status != StatusOK || op.RestoreOutcome != RestoreApplied ||
				op.RestoredBytes != int64(len(fixtureNative)) || f.children.Load() != int32(i+1) {
				t.Fatalf("Windows replay result: %+v", op)
			}
			assertWindowsRestoreSpoolEmpty(t, f.root)
			if err := os.WriteFile(f.archivePath, original, privateFile); err != nil {
				t.Fatal(err)
			}
		}

		id := f.prepare(t)
		awaitRestorePreview(t, f.service, id)
		if got := f.service.CancelOperation(t.Context(), id); got.Operation == nil {
			t.Fatalf("cancel Windows preparation: %+v", got)
		}
		op := endTestBackup(t, f.service, id)
		if op.Status != StatusCancelled || op.RestoreOutcome != RestoreNotStarted ||
			f.inspections.Load() != 3 || f.children.Load() != 2 {
			t.Fatalf("Windows restore cancellation: %+v", op)
		}
		assertWindowsRestoreSpoolEmpty(t, f.root)
	})

	for _, fault := range []struct {
		name   string
		mutate func(*testing.T, *windowsRestoreFixture)
	}{
		{"corrupt compressed file", func(t *testing.T, f *windowsRestoreFixture) {
			original, err := os.ReadFile(f.archivePath)
			if err != nil {
				t.Fatal(err)
			}
			original[len(original)/2] ^= 0xff
			if err := os.WriteFile(f.archivePath, original, privateFile); err != nil {
				t.Fatal(err)
			}
		}},
		{"hard-linked archive", func(t *testing.T, f *windowsRestoreFixture) {
			if err := os.Link(f.archivePath, f.archivePath+".link"); err != nil {
				t.Fatal(err)
			}
		}},
		{"junction archive directory", func(t *testing.T, f *windowsRestoreFixture) {
			dir := filepath.Dir(f.archivePath)
			if err := os.Rename(dir, dir+".moved"); err != nil {
				t.Fatal(err)
			}
			makeTestJunction(t, dir, dir+".moved")
		}},
	} {
		t.Run(fault.name, func(t *testing.T) {
			f := newWindowsRestoreFixture(t, testDataRoot(t))
			fault.mutate(t, f)
			for range 2 {
				op := endTestBackup(t, f.service, f.prepare(t))
				if op.Phase != PhaseFailed || op.Status != StatusIntegrity || op.RestoreOutcome != RestoreNotStarted ||
					f.inspections.Load() != 0 || f.children.Load() != 0 {
					t.Fatalf("invalid Windows restore reached target operation: %+v", op)
				}
				assertWindowsRestoreSpoolEmpty(t, f.root)
				assertWindowsRestoreTargetUntouched(t, f.root)
			}
		})
	}
}

func TestWindowsRestoreSpoolCleanupAfterExpiry(t *testing.T) {
	f := newWindowsRestoreFixture(t, testDataRoot(t))
	inspect := f.service.inspectTarget
	f.service.inspectTarget = func(ctx context.Context, bundleRoot string, request postgres.RestoreRequest,
		password string) (postgres.RestoreTarget, error) {
		if err := f.checkActiveSpool(); err != nil {
			t.Error(err)
			return postgres.RestoreTarget{}, err
		}
		return inspect(ctx, bundleRoot, request, password)
	}
	// Expire as soon as the real confirmation timer starts, after verification
	// and target inspection. There is no preview polling or scheduling window.
	f.service.confirmationTTL = 0
	op := endTestBackup(t, f.service, f.prepare(t))
	if op.Phase != PhaseFailed || op.Status != StatusConfirmationExpired || op.RestoreOutcome != RestoreNotStarted ||
		op.RestorePreview != nil || op.RestoredBytes != 0 || f.inspections.Load() != 1 || f.children.Load() != 0 {
		t.Fatalf("expired Windows restore reached target writes: %+v", op)
	}
	assertWindowsRestoreSpoolEmpty(t, f.root)
	assertWindowsRestoreTargetUntouched(t, f.root)
}

func TestWindowsRestoreSpoolCleanupAfterProcessExit(t *testing.T) {
	if root := os.Getenv(windowsRestoreCrashRoot); root != "" {
		exitDuringWindowsRestore(t, root)
		return
	}
	root := testDataRoot(t)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, executable, "-test.run=^TestWindowsRestoreSpoolCleanupAfterProcessExit$")
	child.Env = append(os.Environ(), windowsRestoreCrashRoot+"="+root)
	output, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != crashExit {
		t.Fatalf("restore fixture did not exit during replay: %v\n%s", err, output)
	}
	// Check the disk before reopening the application. The child skipped its
	// Go defers, so the held handle must have cleaned up at process exit.
	assertWindowsRestoreSpoolEmpty(t, root)
	assertWindowsRestoreTargetUntouched(t, root)
}

func exitDuringWindowsRestore(t *testing.T, root string) {
	t.Helper()
	f := newWindowsRestoreFixture(t, root)
	f.service.restoreNative = func(_ context.Context, _ string, _ postgres.RestoreRequest, _ string,
		_ postgres.RestoreTarget, payload io.Reader) (postgres.RestoreOutcome, error) {
		if err := f.checkActiveSpool(); err != nil {
			t.Error(err)
			return postgres.RestoreUnknown, err
		}
		var first [1]byte
		if _, err := io.ReadFull(payload, first[:]); err != nil || first[0] != fixtureNative[0] {
			t.Errorf("restore fixture did not start verified replay: %v", err)
			return postgres.RestoreUnknown, errors.New("restore fixture did not start verified replay")
		}
		os.Exit(crashExit)
		return postgres.RestoreUnknown, nil
	}
	preview := awaitRestorePreview(t, f.service, f.prepare(t))
	if got := f.service.ConfirmRestore(t.Context(), confirmation(preview)); got.Status != StatusOK {
		t.Fatalf("confirm interrupted Windows restore: %+v", got)
	}
	op := endTestBackup(t, f.service, preview.ID)
	t.Fatalf("restore returned instead of exiting abruptly: %+v", op)
}
