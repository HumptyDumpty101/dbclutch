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

const createProfiles = `CREATE TABLE profiles (` + profileTableFields + `) STRICT;`

const createArchives = `
CREATE TABLE archives (
	id TEXT PRIMARY KEY NOT NULL,
	profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE RESTRICT,
	profile_revision INTEGER NOT NULL CHECK (profile_revision >= 1),
	basename TEXT NOT NULL,
	partial_name TEXT NOT NULL,
	partial_key TEXT NOT NULL DEFAULT '',
	created_at_utc TEXT NOT NULL,
	state TEXT NOT NULL DEFAULT 'writing' CHECK (state IN ('writing', 'staged', 'ready', 'failed')),
	size_bytes INTEGER NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
	sha256 TEXT NOT NULL DEFAULT '',
	cluster_fingerprint TEXT NOT NULL CHECK (length(cluster_fingerprint) = 64),
	database_oid INTEGER NOT NULL CHECK (database_oid BETWEEN 1 AND 4294967295),
	failure_code TEXT NOT NULL DEFAULT '',
	UNIQUE (profile_id, basename),
	UNIQUE (profile_id, partial_name),
	CHECK (state NOT IN ('staged', 'ready') OR (size_bytes > 0 AND length(sha256) = 64)),
	CHECK (state != 'staged' OR partial_key != ''),
	CHECK ((state = 'failed') = (failure_code != ''))
) STRICT;
CREATE INDEX archives_profile_ready ON archives(profile_id, created_at_utc DESC, id) WHERE state = 'ready';
CREATE INDEX archives_recovery ON archives(id)
	WHERE state IN ('writing', 'staged') OR partial_key != '';
`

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
		ArchiveIdentity: ArchiveIdentity{Engine: EnginePostgreSQL, Vendor: VendorPostgreSQL,
			ClusterFingerprint: strings.Repeat("f", 64), DatabaseOID: 42},
	}
	if err := store.ReserveArchive(ctx, info); err != nil {
		t.Fatal(err)
	}
	updated := SaveInput{ID: profileID, Revision: saved.Revision, Details: saved.Details, Engine: saved.Engine, Vendor: saved.Vendor}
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

func TestArchiveMigrationPreservesV4JournalAndPersistsOracleIdentity(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "data", "profiles.sqlite3")
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	prepareV2Catalog(t, ctx, path)
	legacy, err := sql.Open("sqlite", catalogDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = legacy.Close() }) // Closed before opening the migrated database.
	const pgID = "5a8f82f5-fbf1-4401-8bbc-01ea8ae51c75"
	const mysqlID = "923f9377-f084-4c69-a091-fb1ed891edcf"
	const created = "2026-01-01T00:00:00.000000000Z"
	ca := mysqlTestCertificate(t, true)
	_, err = legacy.ExecContext(ctx, createArchives+addProfileCA+`
		INSERT INTO profiles (id, revision, engine, vendor, name, host, port, database_name, username, tls_mode, ca_pem)
		VALUES (?, 3, 'mysql', 'oracle', 'Orders', 'localhost', 3306, 'Orders', 'backup', 'verify-full', ?);
		PRAGMA user_version = 4;`, mysqlID, ca)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, digest := strings.Repeat("a", 64), strings.Repeat("b", 64)
	rows := []struct {
		id      string
		state   ArchiveState
		key     string
		size    int64
		digest  string
		failure string
	}{
		{"1-writing", ArchiveWriting, "", 0, "", ""},
		{"2-staged", ArchiveStaged, "staged-key", 22, digest, ""},
		{"3-ready", ArchiveReady, "ready-key", 33, digest, ""},
		{"4-failed", ArchiveFailed, "failed-key", 44, digest, "interrupted"},
	}
	for _, row := range rows {
		if _, err := legacy.ExecContext(ctx, `INSERT INTO archives (id, profile_id, profile_revision,
			basename, partial_name, partial_key, created_at_utc, state, size_bytes, sha256,
			cluster_fingerprint, database_oid, failure_code) VALUES (?, ?, 7, ?, ?, ?, ?, ?, ?, ?, ?, 42, ?)`,
			row.id, pgID, row.id+".dbclutch", row.id+".partial", row.key, created,
			row.state, row.size, row.digest, fingerprint, row.failure); err != nil {
			t.Fatal(err)
		}
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() }) // Also closed explicitly before the restart check.
	var after string
	for _, row := range rows {
		got, pending, err := store.NextArchiveRecovery(ctx, after)
		want := ArchiveRecovery{ID: row.id, ProfileID: pgID, Basename: row.id + ".dbclutch",
			PartialName: row.id + ".partial", CreatedAtUTC: created, State: row.state, PartialKey: row.key,
			SizeBytes: row.size, SHA256: row.digest}
		if err != nil || !pending || got != want {
			t.Fatalf("legacy journal record %s changed: %+v, %v", row.id, got, err)
		}
		var failure string
		if err := store.db.QueryRowContext(ctx, "SELECT failure_code FROM archives WHERE id=?", row.id).Scan(&failure); err != nil || failure != row.failure {
			t.Fatalf("legacy journal failure code changed: %q, %v", failure, err)
		}
		after = got.ID
	}
	if err := store.CompleteArchive(ctx, "2-staged"); err != nil {
		t.Fatal(err)
	}
	oldBackup, err := store.ReadyArchive(ctx, "2-staged")
	pgOrigin := ArchiveIdentity{Engine: EnginePostgreSQL, Vendor: VendorPostgreSQL, ClusterFingerprint: fingerprint, DatabaseOID: 42}
	if err != nil || oldBackup.ArchiveIdentity != pgOrigin {
		t.Fatalf("legacy archive identity changed: %v", err)
	}

	backup := ArchiveReservation{ID: "oracle", ProfileID: mysqlID, ProfileRevision: 3, Basename: "oracle.dbclutch",
		PartialName: "oracle.partial", CreatedAtUTC: created, ArchiveIdentity: ArchiveIdentity{
			Engine: EngineMySQL, Vendor: VendorOracle, ServerFingerprint: fingerprint, LowerCaseTableNames: 0,
		}}
	for _, origin := range []ArchiveIdentity{
		pgOrigin,
		{Engine: EngineMySQL, Vendor: VendorOracle, ServerFingerprint: fingerprint, LowerCaseTableNames: 3},
		{Engine: EngineMySQL, Vendor: VendorOracle, ServerFingerprint: strings.Repeat("0", 64)},
		{Engine: EngineMySQL, Vendor: VendorOracle, ServerFingerprint: fingerprint, DatabaseOID: 42},
	} {
		invalid := backup
		invalid.ArchiveIdentity = origin
		if err := store.ReserveArchive(ctx, invalid); err == nil {
			t.Fatal("archive accepted incompatible origin fields")
		}
	}
	if err := store.ReserveArchive(ctx, backup); err != nil {
		t.Fatal(err)
	}
	if err := store.IdentifyArchivePartial(ctx, backup.ID, "oracle-key"); err != nil {
		t.Fatal(err)
	}
	if err := store.StageArchive(ctx, backup.ID, 55, digest); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteArchive(ctx, backup.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE archives SET lower_case_table_names=1 WHERE id=?", backup.ID); err == nil {
		t.Fatal("published archive origin was mutable")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if saved, err := reopened.BackupProfile(ctx, mysqlID, 3); err != nil || saved.Details.Endpoint.CAPEM != ca {
		t.Fatalf("v4 Oracle profile changed after migration: %v", err)
	}
	var caseMode sql.NullInt64
	if err := reopened.db.QueryRowContext(ctx, "SELECT lower_case_table_names FROM archives WHERE id=?", backup.ID).Scan(&caseMode); err != nil ||
		!caseMode.Valid || caseMode.Int64 != 0 {
		t.Fatalf("Oracle case mode 0 was not persisted: %+v, %v", caseMode, err)
	}
	if ready, err := reopened.ReadyArchive(ctx, backup.ID); err != nil || ready.ArchiveIdentity != backup.ArchiveIdentity {
		t.Fatalf("Oracle backup identity changed after restart: %v", err)
	}
	if previous, err := reopened.ReadyArchive(ctx, oldBackup.ID); err != nil || previous != oldBackup {
		t.Fatalf("legacy backup changed after restart: %v", err)
	}
}
