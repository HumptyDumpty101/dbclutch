package profiles

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveMigrationPreservesV2ProfileAndBackupIdentity(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "data", "profiles.sqlite3")
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	prepareV2Catalog(t, ctx, path)
	store, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	const profileID = "5a8f82f5-fbf1-4401-8bbc-01ea8ae51c75"
	saved, err := store.BackupProfile(ctx, profileID, 7)
	if err != nil || saved.Details.Endpoint.Database != "sample" || saved.Details.Name != "Original" {
		t.Fatalf("saved v2 profile: %+v, %v", saved, err)
	}
	info := ArchiveReservation{
		ID: "archive-fixture", ProfileID: profileID, ProfileRevision: saved.Revision,
		Basename: "backup.dbclutch", PartialName: "backup.partial", CreatedAtUTC: "2026-01-01T00:00:00Z",
		ClusterFingerprint: strings.Repeat("f", 64), DatabaseOID: 42,
	}
	if err := store.ReserveArchive(ctx, info); err != nil {
		t.Fatal(err)
	}
	updated := SaveInput{ID: profileID, Revision: saved.Revision, Details: saved.Details}
	updated.Details.Endpoint.Database = "edited"
	if _, err := store.save(ctx, updated); err != nil {
		t.Fatal(err)
	}
	stale := info
	stale.ID, stale.Basename, stale.PartialName = "stale-fixture", "stale.dbclutch", "stale.partial"
	if err := store.ReserveArchive(ctx, stale); !errors.Is(err, ErrProfileChanged) {
		t.Fatalf("stale reservation: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, "DELETE FROM profiles WHERE id=?", profileID); err == nil {
		t.Fatal("archive reference did not restrict profile deletion")
	}
	if err := store.IdentifyArchivePartial(ctx, info.ID, "key"); err != nil {
		t.Fatal(err)
	}
	if err := store.StageArchive(ctx, info.ID, 25, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteArchive(ctx, info.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var revision int
	var fingerprint string
	var databaseOID uint32
	err = reopened.db.QueryRowContext(ctx,
		"SELECT profile_revision, cluster_fingerprint, database_oid FROM archives WHERE id=?", info.ID).
		Scan(&revision, &fingerprint, &databaseOID)
	if err != nil || revision != info.ProfileRevision || fingerprint != info.ClusterFingerprint || databaseOID != info.DatabaseOID {
		t.Fatalf("backup identity changed: revision %d, oid %d, err %v", revision, databaseOID, err)
	}
}

func prepareV2Catalog(t *testing.T, ctx context.Context, path string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", catalogDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	_, err = legacy.ExecContext(ctx, createProfiles+`
		INSERT INTO profiles (id, revision, engine, vendor, name, host, port, database_name, username, tls_mode)
		VALUES ('5a8f82f5-fbf1-4401-8bbc-01ea8ae51c75', 7, 'postgresql', 'postgresql', 'Original',
			'127.0.0.1', 5432, 'sample', 'fixture', 'local-only');
		PRAGMA user_version = 2;`)
	if err != nil {
		t.Fatal(err)
	}
}
