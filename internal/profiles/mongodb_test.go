package profiles

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMongoDBProfileValidation(t *testing.T) {
	ca := mysqlTestCertificate(t, true)
	valid := Endpoint{
		Host: "LOCALHOST", Port: 27017, Database: "Orders-2026", AuthDatabase: "accounts", Username: "dump-user",
		TLSMode: TLSVerifyFull, CAPEM: ca,
	}
	for _, test := range []struct {
		name   string
		change func(*Endpoint)
		field  string
	}{
		{"valid", nil, ""},
		{"admin authentication database", func(e *Endpoint) { e.AuthDatabase = "admin" }, ""},
		{"unspecified authentication database", func(e *Endpoint) { e.AuthDatabase = "" }, "authDatabase"},
		{"case alias of admin", func(e *Endpoint) { e.AuthDatabase = "Admin" }, "authDatabase"},
		{"local authentication database", func(e *Endpoint) { e.AuthDatabase = "LOCAL" }, "authDatabase"},
		{"unsafe auth name", func(e *Endpoint) { e.AuthDatabase = "auth?replicaSet=other" }, "authDatabase"},
		{"identity database", func(e *Endpoint) { e.Database = "DbClutch_Meta" }, "database"},
		{"system database", func(e *Endpoint) { e.Database = "ADMIN" }, "database"},
		{"wildcard", func(e *Endpoint) { e.Database = "orders*" }, "database"},
		{"leading hyphen", func(e *Endpoint) { e.Database = "-orders" }, "database"},
		{"period", func(e *Endpoint) { e.Database = "abc.def" }, "database"},
		{"too long", func(e *Endpoint) { e.Database = strings.Repeat("a", 64) }, "database"},
		{"verified TLS required", func(e *Endpoint) { e.TLSMode = TLSLocalOnly }, "tlsMode"},
		{"CA required", func(e *Endpoint) { e.CAPEM = "" }, "caPem"},
		{"single host", func(e *Endpoint) { e.Host = "localhost,other" }, "host"},
	} {
		t.Run(test.name, func(t *testing.T) {
			endpoint := valid
			if test.change != nil {
				test.change(&endpoint)
			}
			issues, roots := ValidateMongoDBEndpoint(&endpoint)
			if test.field != "" {
				if len(issues) != 1 || issues[0].Field != test.field {
					t.Fatalf("validation issues: %v", issues)
				}
				return
			}
			if len(issues) != 0 || roots == nil || endpoint.Host != "localhost" || endpoint.Database != valid.Database || endpoint.CAPEM != ca {
				t.Fatal("valid MongoDB endpoint was rejected or changed")
			}
		})
	}
}

func TestMongoDBProfileProbeValidatesAndClassifies(t *testing.T) {
	endpoint := Endpoint{
		Host: " LOCALHOST ", Port: 27017, Database: "Orders", AuthDatabase: "accounts", Username: "fixture",
		TLSMode: TLSVerifyFull, CAPEM: mysqlTestCertificate(t, true),
	}
	called := false
	service := NewService(nil, func(ctx context.Context, got Endpoint, password string) ConnectionResult {
		called = true
		_, bounded := ctx.Deadline()
		if got.Host != "localhost" || got.AuthDatabase != endpoint.AuthDatabase || password != testCredential || !bounded {
			t.Fatal("MongoDB probe did not receive validated inputs and a bounded context")
		}
		return ConnectionResult{Status: ConnectionOK, ServerVersion: "8.0.38"}
	})
	invalid := endpoint
	invalid.AuthDatabase = ""
	if result := service.TestMongoDBConnection(t.Context(), invalid, testCredential); called || result.Status != ConnectionInvalid ||
		len(result.Errors) != 1 || result.Errors[0].Field != "authDatabase" {
		t.Fatal("MongoDB probe accepted a missing authentication database")
	}
	for _, password := range []string{testCredential + "\x00", testCredential + "\n", testCredential + "\r"} {
		if result := service.TestMongoDBConnection(t.Context(), endpoint, password); called || result.Status != ConnectionInvalid ||
			len(result.Errors) != 1 || result.Errors[0].Field != "password" {
			t.Fatal("MongoDB probe accepted a NUL or line break in the password")
		}
	}
	if result := service.TestMongoDBConnection(t.Context(), endpoint, testCredential); !called || result.Status != ConnectionOK ||
		result.ServerVersion != "8.0.38" {
		t.Fatal("MongoDB probe result did not reach the profile boundary")
	}
}

func TestMongoDBCatalogMigratesV6AndKeepsBackupIdentity(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "data", "profiles.sqlite3")
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	ca := mysqlTestCertificate(t, true)
	createMongoDBLegacyV6(t, path, ca)
	store, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	previous, err := store.ReadyArchive(ctx, "previous")
	if err != nil || previous.SizeBytes != 42 || previous.Engine != EngineMariaDB || previous.Vendor != VendorMariaDB ||
		previous.LowerCaseTableNames != 2 || previous.ServerFingerprint != strings.Repeat("a", 64) || previous.SourceDatabase != "" {
		t.Fatal("v6 backup identity changed during migration")
	}
	legacyProfile, err := store.BackupProfile(ctx, previous.ProfileID, 3)
	if err != nil || legacyProfile.Details.Endpoint.CAPEM != ca || legacyProfile.Details.Endpoint.AuthDatabase != "" {
		t.Fatal("v6 profile changed during migration")
	}
	if _, err := store.db.ExecContext(ctx, "DELETE FROM profiles WHERE id=?", previous.ProfileID); err == nil {
		t.Fatal("archive foreign key was lost during migration")
	}

	service := NewService(store, func(context.Context, Endpoint, string) ConnectionResult {
		return ConnectionResult{Status: ConnectionOK}
	})
	input := SaveInput{Engine: EngineMongoDB, Vendor: VendorMongoDB, Details: Details{Name: "Mongo Orders", Endpoint: Endpoint{
		Host: "localhost", Port: 27017, Database: "Orders", AuthDatabase: "accounts", Username: "fixture", TLSMode: TLSVerifyFull, CAPEM: ca,
	}}}
	profile := saveForTest(t, service, input)
	if got := service.TestMongoDBConnection(ctx, profile.Details.Endpoint, testCredential); got.Status != ConnectionOK {
		t.Fatal("MongoDB connection test did not accept saved profile")
	}
	reservation := ArchiveReservation{
		ID: "new", ProfileID: profile.ID, ProfileRevision: profile.Revision, Basename: "new.dbclutch", PartialName: "new.partial",
		CreatedAtUTC: "2026-01-01T00:00:00Z", ArchiveIdentity: ArchiveIdentity{Engine: EngineMongoDB, Vendor: VendorMongoDB,
			ServerFingerprint: strings.Repeat("c", 64), SourceDatabase: "Orders"},
	}
	for _, test := range []struct {
		name   string
		change func(*ArchiveReservation)
	}{
		{"missing namespace", func(r *ArchiveReservation) { r.SourceDatabase = "" }},
		{"reserved namespace", func(r *ArchiveReservation) { r.SourceDatabase = "DBCLUTCH_META" }},
		{"invalid namespace", func(r *ArchiveReservation) { r.SourceDatabase = "Orders*" }},
		{"embedded NUL", func(r *ArchiveReservation) { r.SourceDatabase = "Orders\x00hidden" }},
		{"invalid fingerprint", func(r *ArchiveReservation) { r.ServerFingerprint = strings.Repeat("g", 64) }},
		{"extra SQL identity", func(r *ArchiveReservation) { r.LowerCaseTableNames = 1 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := reservation
			test.change(&invalid)
			if err := store.ReserveArchive(ctx, invalid); err == nil {
				t.Fatal("invalid archive identity reserved")
			}
		})
	}
	if err := store.ReserveArchive(ctx, reservation); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE archives SET source_database='Different' WHERE id=?", reservation.ID); err == nil {
		t.Fatal("backup-time namespace can be edited")
	}
	if err := store.IdentifyArchivePartial(ctx, reservation.ID, "new-key"); err != nil {
		t.Fatal(err)
	}
	if err := store.StageArchive(ctx, reservation.ID, 42, strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteArchive(ctx, reservation.ID); err != nil {
		t.Fatal(err)
	}
	input.ID, input.Revision = profile.ID, profile.Revision
	input.Details.Endpoint.Database, input.Details.Endpoint.AuthDatabase = "NewOrders", "admin"
	profile = saveForTest(t, service, input)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || bytes.Contains(contents, []byte(testCredential)) {
		t.Fatal("MongoDB probe password reached SQLite or catalog could not be read")
	}
	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err := reopened.ReadyArchive(ctx, reservation.ID)
	if err != nil || got.ArchiveIdentity != reservation.ArchiveIdentity {
		t.Fatal("backup-time namespace or fingerprint changed after profile edit and restart")
	}
	saved, err := reopened.BackupProfile(ctx, profile.ID, profile.Revision)
	if err != nil || saved != profile || saved.Details.Endpoint.AuthDatabase != "admin" {
		t.Fatal("edited MongoDB profile was not retained after restart")
	}
}

func createMongoDBLegacyV6(t *testing.T, path, ca string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	legacy, err := sql.Open("sqlite", catalogDSN(path)+"&_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	const v6Profiles = `CREATE TABLE profiles (` + profileTableFields + `,
		ca_pem TEXT NOT NULL DEFAULT '' CHECK (length(CAST(ca_pem AS BLOB)) <= 65536 AND (
			(((engine='mysql' AND vendor='oracle') OR (engine='mariadb' AND vendor='mariadb'))
				AND tls_mode='verify-full' AND ca_pem!='') OR
			(engine='postgresql' AND vendor='postgresql' AND ca_pem='')
		))
	) STRICT;`
	const id = "923f9377-f084-4c69-a091-fb1ed891edcf"
	_, err = legacy.ExecContext(t.Context(), v6Profiles+createArchiveJournal+archiveIndexes+archiveIdentityTrigger+`
		INSERT INTO profiles (id, revision, engine, vendor, name, host, port, database_name, username, tls_mode, ca_pem)
		VALUES (?, 3, 'mariadb', 'mariadb', 'Orders', 'localhost', 3306, 'Orders', 'backup', 'verify-full', ?);`, id, ca)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.ExecContext(t.Context(), `INSERT INTO archives (id, profile_id, profile_revision, basename, partial_name, created_at_utc, state,
			size_bytes, sha256, engine, vendor, server_fingerprint, lower_case_table_names)
		VALUES ('previous', ?, 2, 'previous.dbclutch', 'previous.partial', '2026-01-01T00:00:00Z', 'ready',
			42, ?, 'mariadb', 'mariadb', ?, 2);
		PRAGMA user_version = 6;`, id, strings.Repeat("b", 64), strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
}
