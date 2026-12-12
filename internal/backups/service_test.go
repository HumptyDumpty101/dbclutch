package backups

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/google/uuid"
)

const (
	fixtureArchive  = "2751ae68-56da-40ae-8449-72a9cdbd7be9"
	fixturePassword = "synthetic-backup-password"
	fixtureNative   = "PGDMP synthetic fixture payload"
)

func fixtureTime() time.Time { return time.Date(2026, 4, 9, 3, 2, 1, 0, time.UTC) }

type preparedFixture struct {
	produce func(context.Context, io.Writer) error
}

func (p preparedFixture) Source() archive.Source {
	return archive.Source{Engine: "postgresql", Vendor: "postgresql", Database: "sample", ServerVersion: "17.6"}
}

func (p preparedFixture) Producer() archive.Producer {
	return archive.Producer{BundleID: "pg17-fixture", DumpTool: "pg_dump", DumpVersion: "17.12", RestoreVersion: "17.12", FormatID: "pg-custom"}
}

func (p preparedFixture) Identity() postgres.Identity {
	return postgres.Identity{ClusterFingerprint: strings.Repeat("a", 64), DatabaseOID: 16384}
}

func (p preparedFixture) Close() {}

func (p preparedFixture) Produce(ctx context.Context, dst io.Writer) error {
	if p.produce != nil {
		return p.produce(ctx, dst)
	}
	_, err := io.WriteString(dst, fixtureNative)
	return err
}

func testDataRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "data")
	if err := createTestDataRoot(root); err != nil {
		t.Fatal(err)
	}
	return root
}

func openTestStore(t *testing.T, root string) *profiles.Store {
	t.Helper()
	store, err := profiles.Open(t.Context(), filepath.Join(root, "profiles.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	return store
}

func saveTestProfile(t *testing.T, store *profiles.Store, edit *profiles.Profile) profiles.Profile {
	t.Helper()
	input := profiles.SaveInput{Details: profiles.Details{Name: "Replay fixture", Endpoint: profiles.Endpoint{
		Host: "127.0.0.1", Port: 5432, Database: "sample", Username: "operator", TLSMode: profiles.TLSLocalOnly,
	}}}
	if edit != nil {
		input.ID, input.Revision = edit.ID, edit.Revision
		input.Details.Endpoint.Database = "edited"
	}
	result, err := profiles.NewService(store).SaveProfile(t.Context(), input)
	if err != nil || result.Profile == nil {
		t.Fatalf("save profile: %+v, %v", result, err)
	}
	return *result.Profile
}

func openTestManager(t *testing.T, store *profiles.Store, root string) *Manager {
	t.Helper()
	manager, err := Open(t.Context(), store, root, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Error(err)
		}
	})
	s := manager.Service()
	s.now = fixtureTime
	s.newID = func() (uuid.UUID, error) { return uuid.Parse(fixtureArchive) }
	s.prepare = func(_ context.Context, _ string, _ profiles.Endpoint, _ string) (preparedBackup, error) {
		return preparedFixture{}, nil
	}
	return manager
}

func startTestBackup(t *testing.T, s *Service, profile profiles.Profile) string {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := s.StartBackup(ctx, BackupInput{ProfileID: profile.ID, Revision: profile.Revision, Password: fixturePassword})
	if result.Status != StatusOK || result.Operation == nil || result.Operation.Phase != PhaseQueued {
		t.Fatalf("start backup: %+v", result)
	}
	return result.Operation.ID
}

func endTestBackup(t *testing.T, s *Service, id string) Operation {
	t.Helper()
	s.mu.Lock()
	current := s.current
	s.mu.Unlock()
	if current != nil {
		select {
		case <-current.done:
		case <-time.After(10 * time.Second):
			t.Fatal("backup did not stop")
		}
	}
	result := s.GetOperation(t.Context(), id)
	if result.Status != StatusOK || result.Operation == nil {
		t.Fatalf("read operation: %+v", result)
	}
	return *result.Operation
}

func fixturePaths(t *testing.T, root, profileID string) (dir, final, partial string) {
	t.Helper()
	dir = filepath.Join(root, archivesDir, profileID)
	base, err := archive.Basename("Replay fixture", fixtureTime(), fixtureArchive)
	if err != nil {
		t.Fatal(err)
	}
	return dir, filepath.Join(dir, base), filepath.Join(dir, partialName(fixtureArchive))
}

func mustNotExist(t *testing.T, file string) {
	t.Helper()
	if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected storage entry %q: %v", filepath.Base(file), err)
	}
}

func TestBackupServicePublishesAndLists(t *testing.T) {
	root := testDataRoot(t)
	store := openTestStore(t, root)
	profile := saveTestProfile(t, store, nil)
	manager := openTestManager(t, store, root)
	s := manager.Service()
	id := startTestBackup(t, s, profile)
	operation := endTestBackup(t, s, id)
	if operation.Phase != PhaseCompleted || operation.Status != StatusOK || operation.ArchiveID != fixtureArchive ||
		operation.WrittenBytes <= 0 || operation.Sequence < 5 {
		t.Fatalf("operation: %+v", operation)
	}
	dir, final, partial := fixturePaths(t, root, profile.ID)
	mustNotExist(t, partial)
	info, err := os.Stat(dir)
	if err != nil || !private(info, true) {
		t.Fatalf("profile archive directory: %v", err)
	}
	file, err := os.Open(final)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !private(info, false) || info.Size() != operation.WrittenBytes {
		t.Fatalf("archive file: %v", err)
	}
	manifest, err := archive.Verify(t.Context(), file, info.Size(), limits())
	if err != nil || manifest.ArchiveID != fixtureArchive || manifest.SourceProfileID != profile.ID ||
		manifest.Payload.DecodedBytes != uint64(len(fixtureNative)) {
		t.Fatalf("archive manifest: %+v, %v", manifest, err)
	}
	list := s.ListArchives(t.Context(), profile.ID)
	if list.Status != StatusOK || len(list.Archives) != 1 || list.Archives[0].ID != fixtureArchive ||
		list.Archives[0].SizeBytes != info.Size() || list.Archives[0].FileName != filepath.Base(final) {
		t.Fatalf("archive list: %+v", list)
	}
	encoded, err := json.Marshal(struct {
		Operation Operation
		List      ArchiveListResult
	}{operation, list})
	if err != nil {
		t.Fatal(err)
	}
	for _, privateValue := range []string{fixturePassword, root, "127.0.0.1", strings.Repeat("a", 64), "operator"} {
		if strings.Contains(string(encoded), privateValue) {
			t.Fatal("private data escaped the Go binding")
		}
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTestManager(t, store, root)
	if got := reopened.Service().ListArchives(t.Context(), profile.ID); len(got.Archives) != 1 || got.Archives[0] != list.Archives[0] {
		t.Fatalf("archive list after restart: %+v", got)
	}
}

func TestBackupServiceFailurePreservesExistingFiles(t *testing.T) {
	cases := []struct {
		name     string
		want     Status
		producer func(context.Context, io.Writer) error
		filename string
		syncErr  error
	}{
		{name: "native failure", want: StatusDump, producer: func(_ context.Context, dst io.Writer) error {
			if _, err := io.WriteString(dst, fixtureNative); err != nil {
				return err
			}
			return postgres.ErrDump
		}},
		{name: "empty stream", want: StatusIntegrity, producer: func(context.Context, io.Writer) error { return nil }},
		{name: "permission", want: StatusStorage, syncErr: os.ErrPermission},
		{name: "full volume", want: StatusStorage, syncErr: syscall.ENOSPC},
		{name: "partial collision", want: StatusCollision, filename: "partial"},
		{name: "final collision", want: StatusCollision, filename: "final"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := testDataRoot(t)
			store := openTestStore(t, root)
			profile := saveTestProfile(t, store, nil)
			s := openTestManager(t, store, root).Service()
			s.prepare = func(context.Context, string, profiles.Endpoint, string) (preparedBackup, error) {
				return preparedFixture{produce: tc.producer}, nil
			}
			if tc.syncErr != nil {
				s.journal.sync = func(*storageDir) error { return tc.syncErr }
			}
			_, final, partial := fixturePaths(t, root, profile.ID)
			dir, err := openPrivateDir(s.journal.archives, profile.ID, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := dir.Close(); err != nil {
				t.Fatal(err)
			}
			preserved := ""
			switch tc.filename {
			case "partial":
				preserved = partial
			case "final":
				preserved = final
			}
			const unrelated = "unrelated fixture"
			if preserved != "" {
				if err := os.WriteFile(preserved, []byte(unrelated), privateFile); err != nil {
					t.Fatal(err)
				}
			}
			operation := endTestBackup(t, s, startTestBackup(t, s, profile))
			if operation.Phase != PhaseFailed || operation.Status != tc.want {
				t.Fatalf("unexpected operation: %+v", operation)
			}
			if result := s.ListArchives(t.Context(), profile.ID); result.Status != StatusOK || len(result.Archives) != 0 {
				t.Fatalf("failed backup appeared in list: %+v", result)
			}
			for _, name := range []string{final, partial} {
				if name != preserved {
					mustNotExist(t, name)
					continue
				}
				if bytes, err := os.ReadFile(name); err != nil || string(bytes) != unrelated {
					t.Fatalf("collision changed foreign file: %v", err)
				}
			}
		})
	}
}

func TestBackupServiceCancellationAndExclusiveOwner(t *testing.T) {
	root := testDataRoot(t)
	store := openTestStore(t, root)
	profile := saveTestProfile(t, store, nil)
	manager := openTestManager(t, store, root)
	s := manager.Service()
	entered := make(chan struct{})
	s.prepare = func(context.Context, string, profiles.Endpoint, string) (preparedBackup, error) {
		return preparedFixture{produce: func(ctx context.Context, dst io.Writer) error {
			if _, err := io.WriteString(dst, fixtureNative); err != nil {
				return err
			}
			close(entered)
			<-ctx.Done()
			return ctx.Err()
		}}, nil
	}
	id := startTestBackup(t, s, profile)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("backup did not start writing")
	}
	if second, err := Open(t.Context(), store, root, ""); err == nil {
		t.Error("concurrent app obtained ownership")
		if err := second.Close(); err != nil {
			t.Error(err)
		}
	}
	busy := s.StartBackup(t.Context(), BackupInput{ProfileID: profile.ID, Revision: profile.Revision, Password: fixturePassword})
	if busy.Status != StatusBusy {
		t.Fatalf("concurrent start: %+v", busy)
	}
	cancelled := s.CancelOperation(t.Context(), id)
	if cancelled.Operation == nil || cancelled.Operation.Phase != PhaseCancelling {
		t.Fatalf("cancel response: %+v", cancelled)
	}
	operation := endTestBackup(t, s, id)
	if operation.Phase != PhaseCancelled || operation.Status != StatusCancelled ||
		operation.Sequence <= cancelled.Operation.Sequence {
		t.Fatalf("cancelled operation: %+v", operation)
	}
	_, final, partial := fixturePaths(t, root, profile.ID)
	mustNotExist(t, final)
	mustNotExist(t, partial)
}

func TestBackupCancellationAfterLinkCompletes(t *testing.T) {
	root := testDataRoot(t)
	store := openTestStore(t, root)
	profile := saveTestProfile(t, store, nil)
	s := openTestManager(t, store, root).Service()
	_, final, _ := fixturePaths(t, root, profile.ID)
	linked, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	s.journal.sync = func(dir *storageDir) error {
		if _, err := os.Lstat(final); err == nil {
			select {
			case <-linked:
			default:
				close(linked)
			}
			select {
			case <-release:
			case <-time.After(5 * time.Second):
				return os.ErrDeadlineExceeded
			}
		}
		return syncDir(dir)
	}
	id := startTestBackup(t, s, profile)
	select {
	case <-linked:
	case <-time.After(5 * time.Second):
		t.Fatal("backup never linked")
	}
	cancelled := s.CancelOperation(t.Context(), id)
	if cancelled.Operation == nil || cancelled.Operation.Phase != PhasePublishing {
		t.Fatalf("post-publication cancellation: %+v", cancelled)
	}
	if got := s.ListArchives(t.Context(), profile.ID); len(got.Archives) != 0 {
		t.Fatalf("uncommitted archive was listed: %+v", got)
	}
	close(release)
	operation := endTestBackup(t, s, id)
	if operation.Phase != PhaseCompleted || operation.Status != StatusOK {
		t.Fatalf("publication after late cancellation: %+v", operation)
	}
}

func TestBackupRejectsSymlinkedProfileDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture requires symlink privileges")
	}
	root := testDataRoot(t)
	store := openTestStore(t, root)
	profile := saveTestProfile(t, store, nil)
	s := openTestManager(t, store, root).Service()
	outside := t.TempDir()
	dir, _, _ := fixturePaths(t, root, profile.ID)
	if err := os.Symlink(outside, dir); err != nil {
		t.Fatal(err)
	}
	if op := endTestBackup(t, s, startTestBackup(t, s, profile)); op.Status != StatusStorage {
		t.Fatalf("symlinked storage: %+v", op)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Fatalf("wrote beyond archive root: %d entries, %v", len(entries), err)
	}
}

func TestBackupRejectsProfileEditDuringPreflight(t *testing.T) {
	root := testDataRoot(t)
	store := openTestStore(t, root)
	profile := saveTestProfile(t, store, nil)
	s := openTestManager(t, store, root).Service()
	entered, proceed := make(chan profiles.Endpoint, 1), make(chan struct{})
	s.prepare = func(ctx context.Context, _ string, endpoint profiles.Endpoint, _ string) (preparedBackup, error) {
		entered <- endpoint
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-proceed:
			return preparedFixture{}, nil
		}
	}
	id := startTestBackup(t, s, profile)
	select {
	case endpoint := <-entered:
		if endpoint != profile.Details.Endpoint {
			t.Fatal("preflight did not use the selected profile revision")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("backup did not enter preflight")
	}
	saveTestProfile(t, store, &profile)
	close(proceed)
	op := endTestBackup(t, s, id)
	if op.Phase != PhaseFailed || op.Status != StatusProfileChanged {
		t.Fatalf("operation with stale source revision: %+v", op)
	}
	_, final, partial := fixturePaths(t, root, profile.ID)
	mustNotExist(t, final)
	mustNotExist(t, partial)
}

func TestBackupRecoversAfterPublicationSyncError(t *testing.T) {
	root := testDataRoot(t)
	store := openTestStore(t, root)
	profile := saveTestProfile(t, store, nil)
	manager := openTestManager(t, store, root)
	s := manager.Service()
	_, final, partial := fixturePaths(t, root, profile.ID)
	s.journal.sync = func(dir *storageDir) error {
		if _, err := os.Lstat(final); err == nil {
			return os.ErrPermission
		}
		return syncDir(dir)
	}
	op := endTestBackup(t, s, startTestBackup(t, s, profile))
	if op.Phase != PhaseFailed || op.Status != StatusRecovery {
		t.Fatalf("operation after directory sync error: %+v", op)
	}
	if result := s.ListArchives(t.Context(), profile.ID); len(result.Archives) != 0 {
		t.Fatalf("archive exposed before journal commit: %+v", result)
	}
	assertRecoveredArchive(t, final, profile.ID)
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	recovered := openTestManager(t, store, root).Service().ListArchives(t.Context(), profile.ID)
	if recovered.Status != StatusOK || len(recovered.Archives) != 1 || recovered.Archives[0].ID != fixtureArchive {
		t.Fatalf("archive absent after recovery: %+v", recovered)
	}
	mustNotExist(t, partial)
}

func awaitRestorePreview(t *testing.T, service *Service, id string) Operation {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	poll := time.NewTicker(time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("restore did not offer confirmation")
		case <-poll.C:
			reply := service.GetOperation(ctx, id)
			if reply.Operation == nil {
				t.Fatalf("poll restore: %+v", reply)
			}
			switch reply.Operation.Phase {
			case PhaseAwaitingConfirmation:
				if reply.Operation.RestorePreview == nil {
					t.Fatal("restore is awaiting confirmation without a preview")
				}
				return *reply.Operation
			case PhaseCompleted, PhaseFailed, PhaseCancelled:
				t.Fatalf("restore finished before confirmation: %+v", *reply.Operation)
			}
		}
	}
}

func confirmation(op Operation) RestoreConfirmation {
	return RestoreConfirmation{OperationID: op.ID, Token: op.RestorePreview.Token, TrustSource: true, ExclusiveTarget: true}
}
