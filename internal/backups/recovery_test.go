package backups

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
)

const (
	crashRoot  = "DBCLUTCH_TEST_CRASH_ROOT"
	crashStage = "DBCLUTCH_TEST_CRASH_STAGE"
	crashExit  = 73
)

func TestJournalRecoveryAfterProcessExit(t *testing.T) {
	tests := []struct {
		stage         string
		mutation      string
		expectReady   bool
		expectPartial bool
	}{
		{stage: "reserved"},
		{stage: "unidentified", expectPartial: true},
		{stage: "writing"},
		{stage: "writing", mutation: "foreign partial", expectPartial: true},
		{stage: "staged", expectReady: true},
		{stage: "staged", mutation: "damaged partial", expectPartial: true},
		{stage: "staged", mutation: "foreign final"},
		{stage: "published", expectReady: true},
		{stage: "ready", expectReady: true},
		{stage: "cleaned", expectReady: true},
	}
	for _, tc := range tests {
		t.Run(tc.stage+"/"+tc.mutation, func(t *testing.T) {
			root := testDataRoot(t)
			store := openTestStore(t, root)
			profile := saveTestProfile(t, store, nil)
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			runCrashFixture(t, root, tc.stage)
			store = openTestStore(t, root)
			_, final, partial := fixturePaths(t, root, profile.ID)
			const foreign = "foreign fixture bytes"
			switch tc.mutation {
			case "foreign partial":
				if err := os.Rename(partial, partial+".moved"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(partial, []byte(foreign), privateFile); err != nil {
					t.Fatal(err)
				}
			case "damaged partial", "foreign final":
				target := partial
				if tc.mutation == "foreign final" {
					target = final
				}
				if err := os.WriteFile(target, []byte(foreign), privateFile); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				manager := openTestManager(t, store, root)
				list := manager.Service().ListArchives(t.Context(), profile.ID)
				if list.Status != StatusOK || (len(list.Archives) == 1) != tc.expectReady {
					t.Fatalf("recovered catalog: %+v", list)
				}
				if tc.expectReady {
					assertRecoveredArchive(t, final, profile.ID)
				} else if tc.mutation == "foreign final" {
					if bytes, err := os.ReadFile(final); err != nil || string(bytes) != foreign {
						t.Fatalf("foreign final changed: %v", err)
					}
				} else {
					mustNotExist(t, final)
				}
				if tc.expectPartial {
					if _, err := os.Lstat(partial); err != nil {
						t.Fatalf("unverified partial was removed: %v", err)
					}
				} else {
					mustNotExist(t, partial)
				}
				if _, pending, err := store.NextArchiveRecovery(t.Context(), ""); err != nil || pending {
					t.Fatalf("journal did not settle: pending %t, error %v", pending, err)
				}
				if err := manager.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func assertRecoveredArchive(t *testing.T, path, profileID string) {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := archive.Verify(t.Context(), file, info.Size(), limits())
	if err != nil || manifest.ArchiveID != fixtureArchive || manifest.SourceProfileID != profileID {
		t.Fatalf("recovered file integrity: %+v, %v", manifest, err)
	}
}

func runCrashFixture(t *testing.T, root, stage string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	process, err := os.StartProcess(executable, []string{executable, "-test.run=^TestJournalCrashFixture$"}, &os.ProcAttr{
		Env:   append(os.Environ(), crashRoot+"="+root, crashStage+"="+stage),
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() {
		// Wait below reports failure if the helper requires termination.
		_ = process.Kill()
	})
	defer stop()
	state, err := process.Wait()
	if err != nil || state.ExitCode() != crashExit {
		t.Fatalf("journal crash fixture: %v, %v", state, err)
	}
}

func TestJournalCrashFixture(t *testing.T) {
	root := os.Getenv(crashRoot)
	if root == "" {
		t.Skip("started by parent recovery test")
	}
	stage := os.Getenv(crashStage)
	ctx := t.Context()
	store := openTestStore(t, root)
	if stage == fixtureCredentialStage {
		openTestManager(t, store, root)
		crashWithCredentials(t, root)
	}
	items, err := profiles.NewService(store).ListProfiles(ctx)
	if err != nil || len(items) != 1 {
		t.Fatalf("list fixture profile: %v", err)
	}
	profile := items[0]
	manager := openTestManager(t, store, root)
	service := manager.Service()
	j := service.journal
	_, final, partial := fixturePaths(t, root, profile.ID)
	entry := profiles.ArchiveRecovery{
		ID: fixtureArchive, ProfileID: profile.ID, Basename: filepath.Base(final), PartialName: filepath.Base(partial),
		CreatedAtUTC: fixtureTime().Format(catalogTime), State: profiles.ArchiveWriting,
	}
	prepared := preparedFixture{}
	dir, err := openPrivateDir(j.archives, profile.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	origin := prepared.Identity()
	identity := profiles.ArchiveIdentity{Engine: profile.Engine, Vendor: profile.Vendor,
		ClusterFingerprint: origin.ClusterFingerprint, DatabaseOID: origin.DatabaseOID}
	if err := service.reserve(ctx, profile, entry, identity); err != nil {
		t.Fatal(err)
	}
	exitAt(stage, "reserved")
	file, err := createPartial(dir, entry.PartialName)
	if err != nil {
		t.Fatal(err)
	}
	exitAt(stage, "unidentified")
	entry.PartialKey, err = fileKey(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.IdentifyArchivePartial(ctx, entry.ID, entry.PartialKey); err != nil {
		t.Fatal(err)
	}
	if stage == "writing" {
		if _, err := io.WriteString(file, "interrupted compressed fixture"); err != nil {
			t.Fatal(err)
		}
		os.Exit(crashExit)
	}
	manifest, err := archive.Write(ctx, file, archive.Metadata{
		ArchiveID: entry.ID, SourceProfileID: profile.ID, CreatedAtUTC: fixtureTime(),
		Source: prepared.Source(), Producer: prepared.Producer(),
	}, limits(), prepared.Produce)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Sync(); err != nil {
		t.Fatal(err)
	}
	entry.SizeBytes, entry.SHA256, err = verifyPartial(ctx, file, manifest)
	if err := errors.Join(err, file.Close(), syncDir(dir)); err != nil {
		t.Fatal(err)
	}
	if err := store.StageArchive(ctx, entry.ID, entry.SizeBytes, entry.SHA256); err != nil {
		t.Fatal(err)
	}
	exitAt(stage, "staged")
	file, err = matchingPartial(ctx, dir, entry)
	if err != nil || file == nil {
		t.Fatalf("open staged fixture: %v", err)
	}
	if err := errors.Join(publishPartial(ctx, dir, file, entry), file.Close()); err != nil {
		t.Fatal(err)
	}
	exitAt(stage, "published")
	if err := syncDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteArchive(ctx, entry.ID); err != nil {
		t.Fatal(err)
	}
	exitAt(stage, "ready")
	file, err = matchingPartial(ctx, dir, entry)
	if err != nil {
		t.Fatal(err)
	}
	if file != nil {
		if err := errors.Join(removePartial(file, dir, entry.PartialName), file.Close()); err != nil {
			t.Fatal(err)
		}
	}
	exitAt(stage, "cleaned")
	t.Fatalf("unknown crash stage %q", stage)
}

func exitAt(stage, boundary string) {
	if stage == boundary {
		// Bypass Go cleanup so the journal and OS handles reflect process exit.
		os.Exit(crashExit)
	}
}
