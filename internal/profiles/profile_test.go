package profiles

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

const testCredential = "synthetic-connection-test-password"

func validInput() SaveInput {
	return SaveInput{Details: Details{
		Name:     "Fixture database",
		Endpoint: Endpoint{Host: "127.0.0.1", Port: 5432, Database: "sample", Username: "operator", TLSMode: TLSLocalOnly},
	}}
}

func TestSaveValidation(t *testing.T) {
	tests := []struct {
		name  string
		edit  func(*SaveInput)
		field string
	}{
		{"loopback IPv4", func(_ *SaveInput) {}, ""},
		{"loopback IPv6", func(in *SaveInput) { in.Details.Endpoint.Host = "::1" }, ""},
		{"DNS with TLS", func(in *SaveInput) {
			in.Details.Endpoint.Host = " Pg.Example.test "
			in.Details.Endpoint.TLSMode = TLSVerifyFull
		}, ""},
		{"Unicode name", func(in *SaveInput) { in.Details.Name = "東京の倉庫" }, ""},
		{"blank name", func(in *SaveInput) { in.Details.Name = " " }, "name"},
		{"name too long", func(in *SaveInput) { in.Details.Name = strings.Repeat("a", 81) }, "name"},
		{"name contains control", func(in *SaveInput) { in.Details.Name = "one\ntwo" }, "name"},
		{"host with port", func(in *SaveInput) { in.Details.Endpoint.Host = "test.example:5432" }, "host"},
		{"host with URL", func(in *SaveInput) { in.Details.Endpoint.Host = "postgresql://test.example/test" }, "host"},
		{"numeric host ambiguity", func(in *SaveInput) { in.Details.Endpoint.Host = "127.0.1" }, "host"},
		{"host with zone", func(in *SaveInput) { in.Details.Endpoint.Host = "::1%lo0" }, "host"},
		{"port zero", func(in *SaveInput) { in.Details.Endpoint.Port = 0 }, "port"},
		{"port overflow", func(in *SaveInput) { in.Details.Endpoint.Port = 65536 }, "port"},
		{"option-like database", func(in *SaveInput) { in.Details.Endpoint.Database = "-sample" }, "database"},
		{"database delimiter", func(in *SaveInput) { in.Details.Endpoint.Database = "sample=test" }, "database"},
		{"username whitespace", func(in *SaveInput) { in.Details.Endpoint.Username = "with space" }, "username"},
		{"TLS downgrade on remote IP", func(in *SaveInput) { in.Details.Endpoint.Host = "192.0.2.1" }, "tlsMode"},
		{"TLS downgrade on localhost name", func(in *SaveInput) { in.Details.Endpoint.Host = "localhost" }, "tlsMode"},
		{"unknown TLS mode", func(in *SaveInput) { in.Details.Endpoint.TLSMode = "prefer" }, "tlsMode"},
		{"malformed edit ID", func(in *SaveInput) { in.ID, in.Revision = "bad", 1 }, "profile"},
		{"non-v4 edit ID", func(in *SaveInput) { in.ID, in.Revision = uuid.Nil.String(), 1 }, "profile"},
		{"stale create revision", func(in *SaveInput) { in.Revision = 1 }, "profile"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := validInput()
			tt.edit(&input)
			issues := validateSave(&input)
			if tt.field == "" {
				if len(issues) != 0 {
					t.Fatalf("valid input had issues: %v", issues)
				}
				return
			}
			for _, issue := range issues {
				if issue.Field == tt.field {
					return
				}
			}
			t.Errorf("missing field issue for %q: %v", tt.field, issues)
		})
	}
}

func TestProfileLifecycle(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "app-data", "profiles.sqlite3")
	store, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(store)
	list, err := service.ListProfiles(ctx)
	if err != nil || list == nil || len(list) != 0 {
		t.Fatalf("new catalog: list=%v err=%v", list, err)
	}

	warehouse := validInput()
	warehouse.Details.Name = "  Warehouse  "
	reporting := validInput()
	reporting.Details.Name = "Reporting"
	reporting.Details.Endpoint.Host, reporting.Details.Endpoint.TLSMode = " Pg.Example.test ", TLSVerifyFull
	savedWarehouse := saveForTest(t, service, warehouse)
	savedReporting := saveForTest(t, service, reporting)
	if savedWarehouse.ID == savedReporting.ID || savedWarehouse.Revision != 1 || savedReporting.Revision != 1 {
		t.Fatal("distinct profiles did not receive distinct IDs and initial revisions")
	}
	if savedWarehouse.Details.Name != "Warehouse" || savedReporting.Details.Endpoint.Host != "pg.example.test" {
		t.Fatal("profile values were not normalized")
	}
	edit := SaveInput{ID: savedWarehouse.ID, Revision: savedWarehouse.Revision, Details: savedWarehouse.Details}
	edit.Details.Name = "Warehouse local"
	updatedWarehouse := saveForTest(t, service, edit)
	if updatedWarehouse.ID != savedWarehouse.ID || updatedWarehouse.Revision != 2 || updatedWarehouse.CreatedAt != savedWarehouse.CreatedAt {
		t.Fatal("profile edit did not preserve identity or increment revision")
	}
	stale, err := service.SaveProfile(ctx, edit)
	if err != nil || stale.Profile != nil || len(stale.Errors) != 1 || stale.Errors[0].Field != "profile" {
		t.Fatalf("unexpected stale edit result: %+v err=%v", stale, err)
	}
	invalidProbe := service.TestConnection(ctx, Endpoint{}, testCredential)
	assertRedacted(t, invalidProbe)
	if invalidProbe.Status != ConnectionInvalid {
		t.Fatalf("invalid endpoint returned %q", invalidProbe.Status)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(contents, []byte(testCredential)) {
		t.Fatal("profile catalog contains the test credential")
	}
	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err := NewService(reopened).ListProfiles(ctx)
	want := []Profile{savedReporting, updatedWarehouse}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("catalog state after restart differs: profiles=%d err=%v", len(got), err)
	}
}

func TestMigrateRoleCatalog(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "dbclutch", "profiles.sqlite3")
	prepareLegacyCatalogFile(t, path)

	const created = "2026-01-01T00:00:00.000Z"
	const updated = "2026-02-01T00:00:00.000Z"
	reporting := Profile{
		ID: "e5957f6c-2f4b-4e49-9b73-deec97992604", Revision: 4,
		Engine: EnginePostgreSQL, Vendor: VendorPostgreSQL,
		Details: Details{Name: "Reporting", Endpoint: Endpoint{
			Host: "pg.example.test", Port: 5433, Database: "reports", Username: "reader", TLSMode: TLSVerifyFull,
		}},
		CreatedAt: created, UpdatedAt: updated,
	}
	warehouse := Profile{
		ID: "36f63abd-7e6e-4121-8da8-718f536825b0", Revision: 2,
		Engine: EnginePostgreSQL, Vendor: VendorPostgreSQL, Details: validInput().Details,
		CreatedAt: created, UpdatedAt: updated,
	}
	warehouse.Details.Name = "Warehouse"

	legacy, err := sql.Open("sqlite", catalogDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	_, err = legacy.ExecContext(ctx, `
		CREATE TABLE profiles (
			id TEXT PRIMARY KEY NOT NULL,
			revision INTEGER NOT NULL CHECK (revision >= 1),
			engine TEXT NOT NULL,
			vendor TEXT NOT NULL,
			name TEXT NOT NULL,
			role TEXT NOT NULL CHECK (role IN ('source', 'target')),
			host TEXT NOT NULL,
			port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
			database_name TEXT NOT NULL,
			username TEXT NOT NULL,
			tls_mode TEXT NOT NULL CHECK (tls_mode IN ('verify-full', 'local-only')),
			created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
			updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
		) STRICT;
		PRAGMA user_version = 1;
	`)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		profile Profile
		role    string
	}{{reporting, "target"}, {warehouse, "source"}} {
		p := row.profile
		e := p.Details.Endpoint
		_, err := legacy.ExecContext(ctx, `INSERT INTO profiles
			(id, revision, engine, vendor, name, role, host, port, database_name, username, tls_mode, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			p.ID, p.Revision, p.Engine, p.Vendor, p.Details.Name, row.role, e.Host, e.Port, e.Database,
			e.Username, e.TLSMode, p.CreatedAt, p.UpdatedAt)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	migrated, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	want := []Profile{reporting, warehouse}
	service := NewService(migrated)
	if got, err := service.ListProfiles(ctx); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("migration changed saved profiles: %v, %v", got, err)
	}
	var version, roleColumns int
	if err := migrated.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != profileSchemaVersion {
		t.Fatalf("catalog version = %d, err = %v", version, err)
	}
	if err := migrated.db.QueryRowContext(ctx,
		"SELECT count(*) FROM pragma_table_info('profiles') WHERE name = 'role'").Scan(&roleColumns); err != nil || roleColumns != 0 {
		t.Fatalf("role columns = %d, err = %v", roleColumns, err)
	}
	edit := SaveInput{ID: reporting.ID, Revision: reporting.Revision, Details: reporting.Details}
	edit.Details.Endpoint.Port = 5434
	want[0] = saveForTest(t, service, edit)
	if want[0].ID != reporting.ID || want[0].Revision != reporting.Revision+1 || want[0].Details != edit.Details {
		t.Fatalf("migrated profile edit changed identity or lost details: %v", want[0])
	}
	if err := migrated.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if got, err := NewService(reopened).ListProfiles(ctx); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("migrated profiles after restart: %v, %v", got, err)
	}
}

func TestCatalogPathEscapes(t *testing.T) {
	tests := []struct {
		name     string
		pathPart string
	}{
		{"URL characters", "home%00 #+ 東"},
		{"query separator", "home?test"},
		{"query-like path", "home?mode=memory"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if runtime.GOOS == "windows" && strings.Contains(tt.pathPart, "?") {
				t.Skip("Windows reserves the question mark in file names")
			}
			ctx := context.Background()
			root := t.TempDir()
			path := filepath.Join(root, tt.pathPart, "dbclutch", "profiles.sqlite3")
			store, err := Open(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			saveForTest(t, NewService(store), validInput())

			contents, err := os.ReadFile(path)
			if err != nil || !bytes.HasPrefix(contents, []byte("SQLite format 3\x00")) {
				t.Fatalf("catalog at intended path lacks SQLite header: %v", err)
			}
			entries, err := os.ReadDir(root)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != tt.pathPart {
				t.Fatalf("catalog opened an unexpected path: %v", entries)
			}
		})
	}
}

func TestCatalogDSNPreservesWindowsPaths(t *testing.T) {
	tests := []struct {
		name string
		path string
		dsn  string
	}{
		{"drive", `C:\App Data\dbclutch\profiles.sqlite3`, "file:C:%5CApp%20Data%5Cdbclutch%5Cprofiles.sqlite3?mode=rw"},
		{"UNC", `\\server\share\profiles.sqlite3`, "file:%5C%5Cserver%5Cshare%5Cprofiles.sqlite3?mode=rw"},
		{"extended path", `\\?\C:\profiles.sqlite3`, "file:%5C%5C%3F%5CC:%5Cprofiles.sqlite3?mode=rw"},
		{"volume GUID", `\\?\Volume{00000000-0000-0000-0000-000000000000}\profiles.sqlite3`, "file:%5C%5C%3F%5CVolume%7B00000000-0000-0000-0000-000000000000%7D%5Cprofiles.sqlite3?mode=rw"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := catalogDSN(tt.path); got != tt.dsn {
				t.Errorf("DSN = %q, want %q", got, tt.dsn)
			}
		})
	}
}

func TestCatalogRejectsInsecureUnixPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows access controls do not use Unix permission bits")
	}
	tests := []struct {
		name     string
		dirMode  os.FileMode
		fileMode os.FileMode
	}{
		{"readable app directory", 0755, 0600},
		{"readable catalog file", 0700, 0644},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "dbclutch")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "profiles.sqlite3")
			if err := os.WriteFile(path, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, tt.dirMode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tt.fileMode); err != nil {
				t.Fatal(err)
			}
			if store, err := Open(context.Background(), path); err == nil {
				store.Close()
				t.Fatal("opened a catalog with insecure permissions")
			}
			info, err := os.Stat(path)
			if err != nil || info.Size() != 0 || info.Mode().Perm() != tt.fileMode {
				t.Fatalf("rejected catalog file changed: %v, %v", info, err)
			}
			info, err = os.Stat(dir)
			if err != nil || info.Mode().Perm() != tt.dirMode {
				t.Fatalf("rejected catalog directory changed: %v, %v", info, err)
			}
		})
	}
}

func prepareLegacyCatalogFile(t *testing.T, path string) {
	t.Helper()
	_, release, err := prepareCatalog(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
}

func saveForTest(t *testing.T, service *Service, input SaveInput) Profile {
	t.Helper()
	result, err := service.SaveProfile(context.Background(), input)
	if err != nil || result.Profile == nil || len(result.Errors) != 0 {
		t.Fatalf("save failed: %+v err=%v", result, err)
	}
	id, err := uuid.Parse(result.Profile.ID)
	if err != nil || id.Version() != 4 || id.Variant() != uuid.RFC4122 {
		t.Fatal("saved profile lacks an RFC 4122 version 4 UUID")
	}
	return *result.Profile
}

func assertRedacted(t *testing.T, result ConnectionResult) {
	t.Helper()
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(testCredential)) {
		t.Fatal("connection result contains the test credential")
	}
}

func TestConnectionErrorClassification(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want ConnectionStatus
	}{
		{"invalid password", fmt.Errorf("connect: %w", &pgconn.PgError{Code: "28P01", Message: testCredential}), ConnectionAuth},
		{"auth policy", &pgconn.PgError{Code: "28000", Message: testCredential}, ConnectionAuth},
		{"missing database", &pgconn.PgError{Code: "3D000", Message: testCredential}, ConnectionDatabase},
		{"other server error", &pgconn.PgError{Code: "XX000", Message: testCredential}, ConnectionUnavailable},
		{"TLS cert", fmt.Errorf("connect: %w", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}), ConnectionTLS},
		{"untyped TLS refusal", errors.New("server refused TLS connection: " + testCredential), ConnectionUnavailable},
		{"untyped auth policy", errors.New("require_auth check failed: " + testCredential), ConnectionUnavailable},
		{"timeout", context.DeadlineExceeded, ConnectionTimeout},
		{"unknown failure", errors.New(testCredential), ConnectionUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ConnectionResult{Status: connectionError(tt.err)}
			if result.Status != tt.want {
				t.Errorf("status = %q, want %q", result.Status, tt.want)
			}
			assertRedacted(t, result)
		})
	}
}

func TestCatalogErrorsStayPrivate(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, filepath.Join(t.TempDir(), "dbclutch", "profiles.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(store)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ListProfiles(ctx); !errors.Is(err, errLoadProfiles) {
		t.Fatal("list did not return the public catalog error")
	}
	if _, err := service.SaveProfile(ctx, validInput()); !errors.Is(err, errSaveProfile) {
		t.Fatal("save did not return the public catalog error")
	}
}

func TestPostgresConfigUsesOnlyExplicitEndpoint(t *testing.T) {
	const ambientService = "ignore-this-service"
	missingFile := filepath.Join(t.TempDir(), "missing")
	for name, value := range map[string]string{
		"PGSERVICE": ambientService, "PGSERVICEFILE": missingFile,
		"PGHOST": "unexpected.invalid,also-unexpected.invalid", "PGPORT": "bad-port",
		"PGDATABASE": "ignored", "PGUSER": "ignored", "PGPASSWORD": "ignored", "PGPASSFILE": missingFile,
		"PGOPTIONS": "ignored", "PGAPPNAME": "ignored", "PGTZ": "ignored",
		"PGSSLCERT": missingFile, "PGSSLKEY": missingFile, "PGSSLROOTCERT": missingFile,
		"PGSSLCERTMODE": "require", "PGSSLMODE": "allow", "PGSSLNEGOTIATION": "direct", "PGSSLSNI": "0",
		"PGTARGETSESSIONATTRS": "standby", "PGCONNECT_TIMEOUT": "bad-timeout", "PGCHANNELBINDING": "require",
		"PGMINPROTOCOLVERSION": "latest", "PGMAXPROTOCOLVERSION": "latest", "PGREQUIREAUTH": "none",
	} {
		t.Setenv(name, value)
	}
	seed, err := newPostgresSeed()
	if err != nil || seed.Password != "" || seed.TLSConfig != nil || len(seed.Fallbacks) != 0 || seed.ValidateConnect != nil ||
		seed.SSLNegotiation != "postgres" || seed.ConnectTimeout != 0 || seed.ChannelBinding != "prefer" ||
		seed.MinProtocolVersion != "3.0" || seed.MaxProtocolVersion != "3.0" || seed.RequireAuth != "scram-sha-256,md5,password" ||
		len(seed.RuntimeParams) != 1 || seed.RuntimeParams["application_name"] != "dbclutch" {
		t.Fatal("startup configuration inherited PostgreSQL settings")
	}
	if os.Getenv("PGSERVICE") != ambientService {
		t.Fatal("startup did not restore the inherited service name")
	}

	endpoint := validInput().Details.Endpoint
	endpoint.Host, endpoint.TLSMode = "pg.example.test", TLSVerifyFull
	config, err := postgresConfig(endpoint, testCredential)
	if err != nil {
		t.Fatal("failed to build explicit PostgreSQL settings")
	}
	if config.Host != endpoint.Host || config.Port != uint16(endpoint.Port) || config.User != endpoint.Username ||
		config.Database != endpoint.Database || config.Password != testCredential || len(config.Fallbacks) != 0 ||
		len(config.RuntimeParams) != 1 || config.RuntimeParams["application_name"] != "dbclutch" {
		t.Fatal("connection settings inherited profile defaults from the environment")
	}
	if config.TLSConfig == nil || config.TLSConfig.ServerName != endpoint.Host || config.TLSConfig.InsecureSkipVerify ||
		config.TLSConfig.MinVersion < tls.VersionTLS12 || config.TLSConfig.GetClientCertificate != nil {
		t.Fatal("connection does not require TLS hostname and certificate verification")
	}
	config.RuntimeParams["application_name"] = "modified"
	local, err := postgresConfig(validInput().Details.Endpoint, "another-synthetic-password")
	if err != nil || local.TLSConfig != nil || local.RuntimeParams["application_name"] != "dbclutch" || config.Password != testCredential {
		t.Fatal("connection settings were shared across requests")
	}
}

func TestConnectionRejectsInvalidPasswordsAndBusySlot(t *testing.T) {
	service := NewService(nil)
	endpoint := validInput().Details.Endpoint
	tests := []struct {
		name     string
		password string
	}{
		{"empty", ""},
		{"over byte limit", strings.Repeat("é", maxPasswordBytes/2+1)},
		{"embedded NUL", testCredential + "\x00"},
		{"invalid UTF-8", string([]byte{0xff})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := service.TestConnection(context.Background(), endpoint, tt.password)
			if result.Status != ConnectionInvalid || len(result.Errors) != 1 || result.Errors[0].Field != "password" {
				t.Fatalf("invalid password returned status %q without its field error", result.Status)
			}
			assertRedacted(t, result)
		})
	}
	service.testSlot <- struct{}{}
	defer func() { <-service.testSlot }()
	result := service.TestConnection(context.Background(), endpoint, testCredential)
	if result.Status != ConnectionBusy {
		t.Fatalf("second test returned %q while another occupied the slot", result.Status)
	}
	assertRedacted(t, result)
}
