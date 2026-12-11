package profiles

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMariaDBCanonicalSelection(t *testing.T) {
	for _, test := range []struct {
		name                           string
		requested, selected, canonical string
		mode                           int
		valid                          bool
	}{
		{"case-sensitive match", "Orders", "Orders", "Orders", 0, true},
		{"case-sensitive mismatch", "orders", "Orders", "Orders", 0, false},
		{"selected schema changed", "orders", "billing", "orders", 0, false},
		{"lowercased", "Orders", "orders", "orders", 1, true},
		{"inconsistent lowercase mode", "Orders", "Orders", "Orders", 1, false},
		{"preserved spelling", "orders", "ORDERS", "Orders", 2, true},
		{"missing canonical schema", "orders", "orders", "", 0, false},
		{"reserved identity schema", "DbClutch_Identity", "dbclutch_identity", "dbclutch_identity", 1, false},
		{"catalog schema", "mysql", "mysql", "mysql", 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := validMariaDBSelection(test.requested, test.selected, test.canonical, test.mode); got != test.valid {
				t.Fatalf("expected canonical selection %t, got %t", test.valid, got)
			}
		})
	}
}

func TestMariaDBFingerprint(t *testing.T) {
	const id = "97ba00ff-b8db-4def-b83e-bf286d434a78"
	digest := sha256.Sum256([]byte("dbclutch/mariadb/instance/v1:" + id))
	for _, test := range []struct {
		name      string
		instances int
		value     string
		valid     bool
	}{
		{"one random identifier", 1, id, true},
		{"missing row", 0, "", false},
		{"duplicate rows", 2, id, false},
		{"malformed identifier", 1, "no UUID", false},
		{"uppercase identifier", 1, strings.ToUpper(id), false},
		{"nonrandom identifier", 1, "97ba00ff-b8db-1def-b83e-bf286d434a78", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := mariaDBFingerprint(test.instances, test.value)
			if test.valid {
				if err != nil || got != hex.EncodeToString(digest[:]) {
					t.Fatal("domain-separated durable fingerprint was not preserved")
				}
			} else if got != "" || !errors.Is(err, ErrMariaDBIdentity) {
				t.Fatal("invalid instance identifier was accepted")
			}
		})
	}
}

func TestMariaDBCatalogPreservesV5AndReopensNewJournal(t *testing.T) {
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
	t.Cleanup(func() { _ = legacy.Close() })
	const oldProfileID = "923f9377-f084-4c69-a091-fb1ed891edcf"
	const created = "2026-01-01T00:00:00Z"
	ca := mysqlTestCertificate(t, true)
	_, err = legacy.ExecContext(ctx, addProfileCA+createArchiveJournal+archiveIndexes+archiveIdentityTrigger+`
		INSERT INTO profiles (id, revision, engine, vendor, name, host, port, database_name, username, tls_mode, ca_pem)
		VALUES (?, 3, 'mysql', 'oracle', 'Orders', 'localhost', 3306, 'Orders', 'backup', 'verify-full', ?);
		PRAGMA user_version = 5;`, oldProfileID, ca)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, checksum := strings.Repeat("a", 64), strings.Repeat("b", 64)
	_, err = legacy.ExecContext(ctx, `INSERT INTO archives (id, profile_id, profile_revision, basename,
		partial_name, created_at_utc, state, size_bytes, sha256, engine, vendor, server_fingerprint, lower_case_table_names)
		VALUES ('previous', ?, 2, 'previous.dbclutch', 'previous.partial', ?, 'ready', 42, ?, 'mysql', 'oracle', ?, 2);`,
		oldProfileID, created, checksum, fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	oldProfile, err := store.BackupProfile(ctx, oldProfileID, 3)
	if err != nil || oldProfile.Details.Endpoint.CAPEM != ca || oldProfile.Vendor != VendorOracle {
		t.Fatal("the v5 Oracle profile changed during migration")
	}
	if _, err := store.db.ExecContext(ctx, "DELETE FROM profiles WHERE id=?", oldProfileID); err == nil {
		t.Fatal("v6 migration dropped the archive foreign key")
	}
	service := NewService(store)
	endpoint := Endpoint{Host: "localhost", Port: 3306, Database: "Orders", Username: "backup", TLSMode: TLSVerifyFull, CAPEM: ca}
	input := SaveInput{Details: Details{Name: "MariaDB Orders", Endpoint: endpoint}, Engine: EngineMariaDB, Vendor: VendorMariaDB}
	reserved := input
	reserved.Details.Endpoint.Database = "dbclutch_identity"
	if got, err := service.SaveProfile(ctx, reserved); err != nil || len(got.Errors) != 1 || got.Errors[0].Field != "database" {
		t.Fatal("the identity schema can be saved as a MariaDB profile")
	}
	if got := service.TestMariaDBConnection(ctx, reserved.Details.Endpoint, "synthetic"); got.Status != ConnectionInvalid {
		t.Fatal("the connection test accepted the identity schema")
	}
	result, err := service.SaveProfile(ctx, input)
	if err != nil || result.Profile == nil || result.Profile.Details.Endpoint != endpoint {
		t.Fatal("valid MariaDB profile was not saved")
	}
	profile := result.Profile
	backup := ArchiveReservation{ID: "new", ProfileID: profile.ID, ProfileRevision: profile.Revision, Basename: "new.dbclutch",
		PartialName: "new.partial", CreatedAtUTC: created, ArchiveIdentity: ArchiveIdentity{
			Engine: EngineMariaDB, Vendor: VendorMariaDB, ServerFingerprint: fingerprint, LowerCaseTableNames: 1,
		}}
	wrong := backup
	wrong.Vendor = VendorOracle
	if err := store.ReserveArchive(ctx, wrong); !errors.Is(err, ErrProfileChanged) {
		t.Fatal("MariaDB backup accepted Oracle profile identity")
	}
	if err := store.ReserveArchive(ctx, backup); err != nil {
		t.Fatal(err)
	}
	if err := store.IdentifyArchivePartial(ctx, backup.ID, "new-key"); err != nil {
		t.Fatal(err)
	}
	if err := store.StageArchive(ctx, backup.ID, 42, checksum); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteArchive(ctx, backup.ID); err != nil {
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
	previous, err := reopened.ReadyArchive(ctx, "previous")
	if err != nil || previous.ProfileID != oldProfileID || previous.SHA256 != checksum || previous.SizeBytes != 42 ||
		previous.ArchiveIdentity != (ArchiveIdentity{Engine: EngineMySQL, Vendor: VendorOracle, ServerFingerprint: fingerprint, LowerCaseTableNames: 2}) {
		t.Fatal("v5 Oracle journal identity changed during migration")
	}
	got, err := reopened.ReadyArchive(ctx, backup.ID)
	if err != nil || got.ArchiveIdentity != backup.ArchiveIdentity {
		t.Fatal("MariaDB backup identity changed across catalog restart")
	}
}
