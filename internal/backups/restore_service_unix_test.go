//go:build (darwin && cgo) || linux

package backups

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/google/uuid"
	"golang.org/x/sys/unix"
)

type restoreServiceFixture struct {
	manager  *Manager
	store    *profiles.Store
	source   profiles.Profile
	target   profiles.Profile
	input    RestoreInput
	archive  string
	root     string
	launches atomic.Int32
}

func newRestoreServiceFixture(t *testing.T, publish bool) *restoreServiceFixture {
	t.Helper()
	root := testDataRoot(t)
	store := openTestStore(t, root)
	source := saveTestProfile(t, store, nil)
	targetResult, err := profiles.NewService(store).SaveProfile(t.Context(), profiles.SaveInput{
		Details: profiles.Details{Name: "Restore fixture", Endpoint: profiles.Endpoint{
			Host: "127.0.0.1", Port: 5432, Database: "restore_fixture", Username: "target_owner", TLSMode: profiles.TLSLocalOnly,
		}},
	})
	if err != nil || targetResult.Profile == nil {
		t.Fatalf("save target fixture: %+v, %v", targetResult, err)
	}
	target := *targetResult.Profile
	manager := openTestManager(t, store, root)
	service := manager.Service()
	if publish {
		result := endTestBackup(t, service, startTestBackup(t, service, source))
		if result.Status != StatusOK || result.ArchiveID != fixtureArchive {
			t.Fatalf("publish backup fixture: %+v", result)
		}
	}
	service.newID = uuid.NewRandom
	_, filename, _ := fixturePaths(t, root, source.ID)
	fixture := &restoreServiceFixture{
		manager: manager, root: root, store: store, source: source, target: target, archive: filename,
		input: RestoreInput{ArchiveID: fixtureArchive, TargetProfileID: target.ID, TargetRevision: target.Revision, Password: fixturePassword},
	}
	service.inspectTarget = func(_ context.Context, _ string, request postgres.RestoreRequest, password string) (postgres.RestoreTarget, error) {
		if request.SourceIdentity != (preparedFixture{}).Identity() || request.Profile != target ||
			request.Manifest.SourceProfileID != source.ID || request.Manifest.Source.Database != "sample" || password != fixturePassword {
			t.Error("inspection received incorrect target or archive identity")
		}
		return postgres.RestoreTarget{}, nil
	}
	service.restoreNative = func(_ context.Context, _ string, request postgres.RestoreRequest, password string, _ postgres.RestoreTarget, reader io.Reader) (postgres.RestoreOutcome, error) {
		fixture.launches.Add(1)
		data, err := io.ReadAll(reader)
		if err != nil || string(data) != fixtureNative || request.Profile != target || password != fixturePassword {
			t.Error("native stub did not receive the original verified payload and target")
			return postgres.RestoreUnknown, errors.New("unexpected restore fixture input")
		}
		return postgres.RestoreApplied, nil
	}
	return fixture
}

func (f *restoreServiceFixture) start(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := f.manager.Service().PrepareRestore(ctx, f.input)
	if result.Status != StatusOK || result.Operation == nil || result.Operation.Kind != KindRestore ||
		result.Operation.Phase != PhaseQueued || result.Operation.ArchiveID != f.input.ArchiveID {
		t.Fatalf("queue restore: %+v", result)
	}
	return result.Operation.ID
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

func TestRestoreServiceRestoresVerifiedOriginalOnce(t *testing.T) {
	for _, replace := range []bool{false, true} {
		name := "mutated original inode"
		if replace {
			name = "swapped original path"
		}
		t.Run(name, func(t *testing.T) {
			fixture := newRestoreServiceFixture(t, true)
			service := fixture.manager.Service()
			source := fixture.source
			source.Details.Name = "Edited source display name"
			source.Details.Endpoint.Database = "changed_database"
			edited, err := profiles.NewService(fixture.store).SaveProfile(t.Context(), profiles.SaveInput{
				ID: source.ID, Revision: source.Revision, Details: source.Details,
			})
			if err != nil || edited.Profile == nil {
				t.Fatalf("edit original source: %+v, %v", edited, err)
			}
			op := awaitRestorePreview(t, service, fixture.start(t))
			preview := op.RestorePreview
			expiry, err := time.Parse(time.RFC3339Nano, preview.ExpiresAtUTC)
			if err != nil || !expiry.After(time.Now()) || !validID(preview.Token) ||
				preview.SourceDatabase != "sample" || preview.TargetDatabase != "restore_fixture" ||
				preview.ArchiveID != fixtureArchive || preview.TargetProfileID != fixture.target.ID ||
				preview.TargetRevision != fixture.target.Revision || op.RequiredBytes <= restoreFreeSpaceReserve ||
				op.WrittenBytes != 0 || op.RestoredBytes != 0 {
				t.Fatalf("unexpected confirmation: %+v, %v", *preview, err)
			}
			encoded, err := json.Marshal(op)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{fixturePassword, "target_owner", fixture.root, strings.Repeat("a", 64)} {
				if strings.Contains(string(encoded), secret) {
					t.Fatal("private data escaped restore preview")
				}
			}
			busy := service.StartBackup(t.Context(), BackupInput{ProfileID: source.ID, Revision: edited.Profile.Revision, Password: fixturePassword})
			if busy.Status != StatusBusy || service.PrepareRestore(t.Context(), fixture.input).Status != StatusBusy {
				t.Fatal("restore confirmation did not reserve the shared job slot")
			}
			input := confirmation(op)
			for _, invalid := range []RestoreConfirmation{
				{OperationID: input.OperationID, Token: input.Token, ExclusiveTarget: true},
				{OperationID: input.OperationID, Token: input.Token, TrustSource: true},
				{OperationID: input.OperationID, Token: uuid.NewString(), TrustSource: true, ExclusiveTarget: true},
			} {
				if got := service.ConfirmRestore(t.Context(), invalid); got.Status != StatusConfirmationRequired {
					t.Fatalf("invalid confirmation: %+v", got)
				}
			}
			if fixture.launches.Load() != 0 {
				t.Fatal("native started before explicit confirmation")
			}

			preview.Token = uuid.NewString()
			if replace {
				if err := os.Rename(fixture.archive, fixture.archive+".old"); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(fixture.archive, []byte("changed original"), privateFile); err != nil {
				t.Fatal(err)
			}
			const callers = 12
			results := make(chan Status, callers)
			for range callers {
				go func() { results <- service.ConfirmRestore(t.Context(), input).Status }()
			}
			accepted := 0
			for range callers {
				status := <-results
				switch status {
				case StatusOK:
					accepted++
				case StatusConfirmationRequired:
				default:
					t.Fatalf("concurrent confirmation: %s", status)
				}
			}
			final := endTestBackup(t, service, op.ID)
			if accepted != 1 || fixture.launches.Load() != 1 || final.Phase != PhaseCompleted || final.Status != StatusOK ||
				final.RestoreOutcome != RestoreApplied || final.RestorePreview != nil || final.WrittenBytes != 0 ||
				final.RestoredBytes != int64(len(fixtureNative)) || final.Sequence <= op.Sequence {
				t.Fatalf("restore result after %d accepted confirmations: %+v", accepted, final)
			}
			assertNoSpoolFiles(t, service.journal.root)
		})
	}
}

func TestRestoreServiceRejectsArchivedInputBeforeTargetPreflight(t *testing.T) {
	cases := []struct {
		name  string
		fault func(*testing.T, *restoreServiceFixture)
		want  Status
	}{
		{"corrupt archive", func(t *testing.T, f *restoreServiceFixture) {
			data, err := os.ReadFile(f.archive)
			if err != nil {
				t.Fatal(err)
			}
			data[len(data)/2] ^= 0xff
			if err := os.WriteFile(f.archive, data, privateFile); err != nil {
				t.Fatal(err)
			}
		}, StatusIntegrity},
		{"missing archive", func(t *testing.T, f *restoreServiceFixture) {
			if err := os.Remove(f.archive); err != nil {
				t.Fatal(err)
			}
		}, StatusIntegrity},
		{"archive symlink", func(t *testing.T, f *restoreServiceFixture) {
			if err := os.Rename(f.archive, f.archive+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Base(f.archive)+".old", f.archive); err != nil {
				t.Fatal(err)
			}
		}, StatusIntegrity},
		{"archive FIFO", func(t *testing.T, f *restoreServiceFixture) {
			if err := os.Remove(f.archive); err != nil {
				t.Fatal(err)
			}
			if err := unix.Mkfifo(f.archive, privateFile); err != nil {
				t.Fatal(err)
			}
		}, StatusIntegrity},
		{"profile symlink", func(t *testing.T, f *restoreServiceFixture) {
			dir := filepath.Dir(f.archive)
			if err := os.Rename(dir, dir+".old"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Base(dir)+".old", dir); err != nil {
				t.Fatal(err)
			}
		}, StatusIntegrity},
		{"same source profile", func(_ *testing.T, f *restoreServiceFixture) {
			f.input.TargetProfileID, f.input.TargetRevision = f.source.ID, f.source.Revision
		}, StatusTargetSource},
		{"stale target revision", func(t *testing.T, f *restoreServiceFixture) {
			saveTestProfile(t, f.store, &f.target)
		}, StatusProfileChanged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRestoreServiceFixture(t, true)
			service := fixture.manager.Service()
			var inspections atomic.Int32
			service.inspectTarget = func(context.Context, string, postgres.RestoreRequest, string) (postgres.RestoreTarget, error) {
				inspections.Add(1)
				return postgres.RestoreTarget{}, nil
			}
			tc.fault(t, fixture)
			op := endTestBackup(t, service, fixture.start(t))
			if op.Status != tc.want || op.RestoreOutcome != RestoreNotStarted ||
				op.RestorePreview != nil || inspections.Load() != 0 || fixture.launches.Load() != 0 {
				t.Fatalf("unsafe restore input: %+v, %d target inspections", op, inspections.Load())
			}
		})
	}
}

func TestRestoreServiceNeedsReadyCatalogAndMatchingManifestTime(t *testing.T) {
	fixture := newRestoreServiceFixture(t, false)
	service := fixture.manager.Service()
	basename := filepath.Base(fixture.archive)
	origin := (preparedFixture{}).Identity()
	entry := profiles.ArchiveReservation{
		ID: fixtureArchive, ProfileID: fixture.source.ID, ProfileRevision: fixture.source.Revision,
		Basename: basename, PartialName: partialName(fixtureArchive), CreatedAtUTC: fixtureTime().Format(catalogTime),
		ArchiveIdentity: profiles.ArchiveIdentity{Engine: profiles.EnginePostgreSQL, Vendor: profiles.VendorPostgreSQL,
			ClusterFingerprint: origin.ClusterFingerprint, DatabaseOID: origin.DatabaseOID},
	}
	if err := fixture.store.ReserveArchive(t.Context(), entry); err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	backup := preparedFixture{}
	manifest, err := archive.Write(t.Context(), &data, archive.Metadata{
		ArchiveID: entry.ID, SourceProfileID: entry.ProfileID, CreatedAtUTC: fixtureTime().Add(time.Nanosecond),
		Source: backup.Source(), Producer: backup.Producer(),
	}, limits(), backup.Produce)
	if err != nil || manifest.CreatedAtUTC.Format(catalogTime) == entry.CreatedAtUTC {
		t.Fatalf("mismatched fixture time: %v", err)
	}
	if err := os.Mkdir(filepath.Dir(fixture.archive), privateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.archive, data.Bytes(), privateFile); err != nil {
		t.Fatal(err)
	}
	assertStatus := func(want Status) {
		t.Helper()
		op := endTestBackup(t, service, fixture.start(t))
		if op.Status != want || op.RestoreOutcome != RestoreNotStarted {
			t.Fatalf("restore after catalog transition: %+v", op)
		}
	}
	assertStatus(StatusNotFound)
	if err := fixture.store.IdentifyArchivePartial(t.Context(), entry.ID, "fixture"); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data.Bytes())
	if err := fixture.store.StageArchive(t.Context(), entry.ID, int64(data.Len()), hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	assertStatus(StatusNotFound)
	if err := fixture.store.CompleteArchive(t.Context(), entry.ID); err != nil {
		t.Fatal(err)
	}
	assertStatus(StatusIntegrity)
	if fixture.launches.Load() != 0 {
		t.Fatal("native started with pending or mismatched catalog entry")
	}
}

func TestRestoreServiceDiscardsPreparedOperation(t *testing.T) {
	cases := []struct {
		name   string
		status Status
	}{
		{"target edited", StatusProfileChanged},
		{"expired", StatusConfirmationExpired},
		{"cancelled", StatusCancelled},
		{"closed", StatusCancelled},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRestoreServiceFixture(t, true)
			service := fixture.manager.Service()
			if tc.status == StatusConfirmationExpired {
				service.confirmationTTL = 250 * time.Millisecond
			}
			prepared := awaitRestorePreview(t, service, fixture.start(t))
			input := confirmation(prepared)
			switch tc.status {
			case StatusProfileChanged:
				saveTestProfile(t, fixture.store, &fixture.target)
				if got := service.ConfirmRestore(t.Context(), input); got.Status != StatusOK {
					t.Fatalf("consume stale preparation: %+v", got)
				}
			case StatusCancelled:
				if tc.name == "closed" {
					done := make(chan error, 1)
					go func() { done <- fixture.manager.Close() }()
					select {
					case err := <-done:
						if err != nil {
							t.Fatal(err)
						}
					case <-time.After(5 * time.Second):
						t.Fatal("manager close waited for an unused confirmation")
					}
				} else if got := service.CancelOperation(t.Context(), prepared.ID); got.Operation == nil ||
					got.Operation.Phase != PhaseCancelling || got.Operation.RestorePreview != nil {
					t.Fatalf("cancel preparation: %+v", got)
				}
			}
			final := endTestBackup(t, service, prepared.ID)
			if final.Status != tc.status || final.RestoreOutcome != RestoreNotStarted || final.RestorePreview != nil || fixture.launches.Load() != 0 {
				t.Fatalf("discarded restore: %+v", final)
			}
			wantReplay := StatusConfirmationRequired
			if tc.status == StatusConfirmationExpired {
				wantReplay = StatusConfirmationExpired
			}
			if got := service.ConfirmRestore(t.Context(), input); got.Status != wantReplay {
				t.Fatalf("confirm discarded operation: %+v", got)
			}
			assertNoSpoolFiles(t, service.journal.root)
		})
	}
}

func TestRestoreServicePinsTargetRevisionAndKeepsNativeOutcome(t *testing.T) {
	cases := []struct {
		name        string
		native      postgres.RestoreOutcome
		nativeError error
		wantStatus  Status
		wantOutcome RestoreOutcome
		wantWarning bool
	}{
		{"applied with cleanup fault", postgres.RestoreApplied, postgres.ErrRestoreCredentials, StatusOK, RestoreApplied, true},
		{"verified rollback after cancel", postgres.RestoreRolledBack, context.Canceled, StatusRestoreRolledBack, RestoreRolledBack, false},
		{"unknown after cancel", postgres.RestoreUnknown, context.Canceled, StatusRestoreUnknown, RestoreUnknown, false},
		{"failed fresh inspection", postgres.RestoreNotStarted, postgres.ErrTargetChanged, StatusTargetChanged, RestoreNotStarted, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newRestoreServiceFixture(t, true)
			service := fixture.manager.Service()
			entered := make(chan struct{})
			release := make(chan struct{})
			finishNative := sync.OnceFunc(func() { close(release) })
			defer finishNative()
			service.restoreNative = func(ctx context.Context, _ string, _ postgres.RestoreRequest, _ string, _ postgres.RestoreTarget, _ io.Reader) (postgres.RestoreOutcome, error) {
				close(entered)
				if errors.Is(tc.nativeError, context.Canceled) {
					<-ctx.Done()
				} else {
					select {
					case <-release:
					case <-ctx.Done():
						return postgres.RestoreNotStarted, ctx.Err()
					}
				}
				return tc.native, errors.Join(tc.nativeError, errors.New("synthetic private fault"))
			}
			prepared := awaitRestorePreview(t, service, fixture.start(t))
			if got := service.ConfirmRestore(t.Context(), confirmation(prepared)); got.Status != StatusOK {
				t.Fatalf("confirm: %+v", got)
			}
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("native restore did not start")
			}
			profileSvc := profiles.NewService(fixture.store)
			edit := profiles.SaveInput{ID: fixture.target.ID, Revision: fixture.target.Revision, Details: fixture.target.Details}
			blocked, err := profileSvc.SaveProfile(t.Context(), edit)
			if err != nil || blocked.Profile != nil || len(blocked.Errors) == 0 {
				t.Fatalf("native restore did not guard target edits: %+v, %v", blocked, err)
			}
			saveTestProfile(t, fixture.store, &fixture.source)
			if errors.Is(tc.nativeError, context.Canceled) {
				if got := service.CancelOperation(t.Context(), prepared.ID); got.Operation == nil || got.Operation.Phase != PhaseCancelling {
					t.Fatalf("cancel native restore: %+v", got)
				}
			} else {
				finishNative()
			}
			final := endTestBackup(t, service, prepared.ID)
			if final.Status != tc.wantStatus || final.RestoreOutcome != tc.wantOutcome || final.RestorePreview != nil ||
				final.CleanupWarning != tc.wantWarning {
				t.Fatalf("mapped native disposition: %+v", final)
			}
			encoded, err := json.Marshal(final)
			if err != nil || strings.Contains(string(encoded), "synthetic private fault") {
				t.Fatalf("restore reply leaked a fault: %v", err)
			}
			saved, err := profileSvc.SaveProfile(t.Context(), edit)
			if err != nil || saved.Profile == nil || saved.Profile.Revision != fixture.target.Revision+1 {
				t.Fatalf("finished operation left profile pinned: %+v, %v", saved, err)
			}
		})
	}
}
