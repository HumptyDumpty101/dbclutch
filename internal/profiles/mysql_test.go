package profiles

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
)

func TestParseMySQLIdentity(t *testing.T) {
	const stock = "MySQL Community Server - GPL"
	const serverUUID = "45cc34d5-5a62-11ef-a1b3-0242ac120002"
	digest := sha256.Sum256([]byte("dbclutch/mysql/server-uuid/v1:" + serverUUID))
	for _, test := range []struct {
		name      string
		version   string
		comment   string
		id        string
		caseMode  int
		requested string
		selected  string
		canonical string
		want      error
	}{
		{"case sensitive mixed case", "8.4.13", stock, serverUUID, 0, "Orders", "Orders", "Orders", nil},
		{"case sensitive mismatch", "8.4.13", stock, serverUUID, 0, "orders", "orders", "Orders", ErrMySQLDatabase},
		{"session changed database", "8.4.13", stock, serverUUID, 0, "orders", "other", "other", ErrMySQLDatabase},
		{"mode 1 canonical lowercase", "8.4.13", stock, serverUUID, 1, "Orders", "orders", "orders", nil},
		{"mode 1 inconsistent canonical spelling", "8.4.13", stock, serverUUID, 1, "orders", "orders", "Orders", ErrMySQLDatabase},
		{"mode 2 preserved case", "8.4.13", stock, serverUUID, 2, "orders", "ORDERS", "Orders", nil},
		{"mode 2 schema mismatch", "8.4.13", stock, serverUUID, 2, "orders", "orders", "other", ErrMySQLDatabase},
		{"invalid mode", "8.4.13", stock, serverUUID, 3, "orders", "orders", "orders", tooling.ErrUnsupported},
		{"missing canonical", "8.4.13", stock, serverUUID, 0, "orders", "orders", "", ErrMySQLDatabase},
		{"system schema", "8.4.13", stock, serverUUID, 1, "mYsql", "mYsql", "mysql", ErrMySQLDatabase},
		{"invalid schema syntax", "8.4.13", stock, serverUUID, 0, "one.two", "one.two", "one.two", ErrMySQLDatabase},
		{"missing UUID", "8.4.13", stock, "", 0, "orders", "orders", "orders", tooling.ErrUnsupported},
		{"noncanonical UUID", "8.4.13", stock, strings.ToUpper(serverUUID), 0, "orders", "orders", "orders", tooling.ErrUnsupported},
		{"zero UUID", "8.4.13", stock, "00000000-0000-0000-0000-000000000000", 0, "orders", "orders", "orders", tooling.ErrUnsupported},
		{"unsupported vendor", "8.4.13", "MariaDB Server", serverUUID, 0, "orders", "orders", "orders", tooling.ErrUnsupported},
	} {
		t.Run(test.name, func(t *testing.T) {
			identity, err := parseMySQLIdentity(test.version, test.comment, test.id, test.caseMode, test.requested, test.selected, test.canonical)
			if !errors.Is(err, test.want) {
				t.Fatalf("identity validation returned %v, expected %v", err, test.want)
			}
			if err == nil && (identity.Server.Version() != test.version || identity.Database != test.canonical ||
				identity.LowerCaseTableNames != test.caseMode || identity.ServerFingerprint != hex.EncodeToString(digest[:])) {
				t.Fatal("live MySQL identity did not preserve version, case or fingerprint")
			}
		})
	}
}

func TestMySQLCAPEM(t *testing.T) {
	ca := mysqlTestCertificate(t, true)
	leaf := mysqlTestCertificate(t, false)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("fixture placeholder")}))
	for _, test := range []struct {
		name  string
		input string
		want  string
	}{
		{"one CA", ca, ca},
		{"multiple CA blocks", ca + ca, ca + ca},
		{"CRLF and whitespace", "  \r\n\r\n" + strings.ReplaceAll(ca, "\n", "\r\n"), ca},
		{"empty", "", ""},
		{"filesystem path", "/tmp/my-cert.pem", ""},
		{"leaf certificate", leaf, ""},
		{"credential alongside CA", ca + keyPEM, ""},
		{"text before CA", "invalid\n" + ca, ""},
		{"text after CA", ca + "invalid", ""},
		{"malformed block before CA", "-----BEGIN CERTIFICATE-----\n" + ca, ""},
		{"overlapping delimiters", "-----BEGIN CERTIFICATE-----END CERTIFICATE-----", ""},
		{"footers on the same line", strings.TrimSpace(ca) + ca, ""},
		{"too many blocks", strings.Repeat(ca, maxMySQLCACerts+1), ""},
		{"too many bytes", strings.Repeat(" ", maxMySQLCAPEMBytes) + ca, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			pool, canonical, err := mysqlCAPool(test.input)
			if test.want == "" {
				if !errors.Is(err, errMySQLCA) || pool != nil || canonical != "" {
					t.Fatal("invalid CA material was accepted")
				}
			} else if err != nil || pool == nil || canonical != test.want {
				t.Fatalf("valid CA material rejected: %v", err)
			}
		})
	}
}

func TestMySQLProfileValidation(t *testing.T) {
	ca := mysqlTestCertificate(t, true)
	for _, test := range []struct {
		name   string
		mutate func(*SaveInput)
		field  string
	}{
		{"explicit Oracle CA", nil, ""},
		{"different vendor", func(input *SaveInput) { input.Vendor = "mariadb" }, "engine"},
		{"absent vendor", func(input *SaveInput) { input.Vendor = "" }, "engine"},
		{"missing CA", func(input *SaveInput) { input.Details.Endpoint.CAPEM = "" }, "caPem"},
		{"unencrypted loopback", func(input *SaveInput) { input.Details.Endpoint.TLSMode = TLSLocalOnly }, "tlsMode"},
		{"reserved schema", func(input *SaveInput) { input.Details.Endpoint.Database = "Performance_Schema" }, "database"},
		{"dotted schema", func(input *SaveInput) { input.Details.Endpoint.Database = "one.two" }, "database"},
		{"long account name", func(input *SaveInput) { input.Details.Endpoint.Username = strings.Repeat("a", 33) }, "username"},
		{"64-byte schema", func(input *SaveInput) { input.Details.Endpoint.Database = strings.Repeat("a", 64) }, ""},
		{"PG rejects MySQL CA field", func(input *SaveInput) { input.Engine, input.Vendor = "", "" }, "caPem"},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := mysqlTestInput(ca)
			if test.mutate != nil {
				test.mutate(&input)
			}
			issues := validateSave(&input)
			if test.field == "" && len(issues) == 0 {
				return
			}
			if len(issues) != 1 || issues[0].Field != test.field {
				t.Fatalf("expected field %q, got %v", test.field, issues)
			}
		})
	}
	service := &Service{}
	for _, password := range []string{"", "synthetic\nsecret", "synthetic\rsecret", "synthetic\x00secret", strings.Repeat("x", maxPasswordBytes+1)} {
		got := service.TestMySQLConnection(t.Context(), mysqlTestInput(ca).Details.Endpoint, password)
		if got.Status != ConnectionInvalid || len(got.Errors) != 1 || got.Errors[0].Field != "password" {
			t.Fatal("invalid MySQL password reached discovery or the catalog")
		}
	}
}

func TestMySQLProfileMigrationPreservesV3Archives(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "profiles.sqlite3")
	prepareV2Catalog(t, ctx, path)
	legacy, err := sql.Open("sqlite", catalogDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	_, err = legacy.ExecContext(ctx, createArchives+`
		INSERT INTO archives (id, profile_id, profile_revision, basename, partial_name, partial_key, created_at_utc,
			state, size_bytes, sha256, cluster_fingerprint, database_oid)
		VALUES ('ready', '5a8f82f5-fbf1-4401-8bbc-01ea8ae51c75', 7, 'existing.dbclutch', 'existing.partial', 'file-key',
			'2026-01-01T00:00:00Z', 'ready', 150, ?, ?, 42);
		PRAGMA user_version = 3;`, strings.Repeat("a", 64), strings.Repeat("b", 64))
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
	defer store.Close()
	archive, err := store.ReadyArchive(ctx, "ready")
	if err != nil || archive.ProfileID != "5a8f82f5-fbf1-4401-8bbc-01ea8ae51c75" || archive.DatabaseOID != 42 ||
		archive.SizeBytes != 150 || archive.SHA256 != strings.Repeat("a", 64) || archive.ClusterFingerprint != strings.Repeat("b", 64) {
		t.Fatalf("migration changed ready archive identity: %+v, %v", archive, err)
	}
	legacyProfile, err := store.BackupProfile(ctx, archive.ProfileID, 7)
	if err != nil || legacyProfile.Engine != EnginePostgreSQL || legacyProfile.Details.Endpoint.CAPEM != "" {
		t.Fatal("migration changed the existing PostgreSQL profile")
	}
	if _, err := store.db.ExecContext(ctx, "DELETE FROM profiles WHERE id=?", archive.ProfileID); err == nil {
		t.Fatal("migration removed the archive foreign key")
	}

	service := NewService(store)
	ca := mysqlTestCertificate(t, true)
	profile := saveForTest(t, service, mysqlTestInput("\n"+ca+"\n"))
	if profile.Engine != EngineMySQL || profile.Vendor != VendorOracle || profile.Details.Endpoint.CAPEM != ca {
		t.Fatal("saved Oracle profile lost its engine, vendor or canonical CA certificates")
	}
	changeEngine := SaveInput{ID: profile.ID, Revision: profile.Revision, Details: profile.Details}
	changeEngine.Details.Endpoint.CAPEM = ""
	result, err := service.SaveProfile(ctx, changeEngine)
	if err != nil || len(result.Errors) != 1 || result.Errors[0].Field != "profile" {
		t.Fatal("saved profile engine was editable")
	}
	edit := mysqlTestInput(mysqlTestCertificate(t, true))
	edit.ID, edit.Revision = profile.ID, profile.Revision
	edit.Details.Endpoint.Database = "other"
	updated := saveForTest(t, service, edit)
	if updated.Revision != profile.Revision+1 || updated.ID != profile.ID || updated.Details != edit.Details {
		t.Fatal("Oracle profile edit lost its new database or CA certificates")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if persisted, err := reopened.BackupProfile(ctx, updated.ID, updated.Revision); err != nil || persisted != updated {
		t.Fatal("Oracle profile or CA certificates changed after reopening")
	}
	if persisted, err := reopened.ReadyArchive(ctx, "ready"); err != nil || persisted != archive {
		t.Fatal("PostgreSQL archive changed after Oracle profile edit and reopening")
	}
}

func mysqlTestInput(ca string) SaveInput {
	return SaveInput{Engine: EngineMySQL, Vendor: VendorOracle, Details: Details{Name: "Oracle fixture",
		Endpoint: Endpoint{Host: "localhost", Port: 3306, Database: "Orders", Username: "reader", TLSMode: TLSVerifyFull, CAPEM: ca}}}
}

func mysqlTestCertificate(t *testing.T, isCA bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(2000000000, 0),
		BasicConstraintsValid: true, IsCA: isCA, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
