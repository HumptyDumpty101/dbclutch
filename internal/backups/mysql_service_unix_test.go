//go:build (darwin && cgo) || linux

package backups

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/mysql"
	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/google/uuid"
)

const mysqlFixturePayload = "CREATE TABLE archive_fixture (id INT PRIMARY KEY);\n"

type mysqlServiceBackup struct{}

func (mysqlServiceBackup) Source() archive.Source {
	return archive.Source{Engine: "mysql", Vendor: "oracle", Database: "Orders", ServerVersion: "8.4.9",
		Charset: "utf8mb4", Collation: "utf8mb4_0900_ai_ci"}
}

func (mysqlServiceBackup) Producer() archive.Producer {
	return archive.Producer{BundleID: "mysql-fixture", DumpTool: "mysqldump", DumpVersion: "8.4.13.1",
		RestoreVersion: "8.4.13.1", FormatID: "mysql-sql"}
}

func (mysqlServiceBackup) Identity() mysql.Identity {
	return mysql.Identity{ServerFingerprint: strings.Repeat("d", 64), LowerCaseTableNames: 0}
}

func (mysqlServiceBackup) Close() {}

func (mysqlServiceBackup) Produce(_ context.Context, dst io.Writer) error {
	_, err := io.WriteString(dst, mysqlFixturePayload)
	return err
}

func saveMySQLServiceProfile(t *testing.T, store *profiles.Store, input profiles.SaveInput) profiles.Profile {
	t.Helper()
	result, err := profiles.NewService(store).SaveProfile(t.Context(), input)
	if err != nil || result.Profile == nil {
		t.Fatalf("save Oracle fixture profile: %v, %v", result.Errors, err)
	}
	return *result.Profile
}

func mysqlServiceCA(t *testing.T) string {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: fixtureTime(), NotAfter: fixtureTime().AddDate(10, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestMySQLServiceDispatchesVerifiedSnapshotAndReportsPartialRestore(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cleanup bool
	}{
		{name: "clean staging"},
		{name: "credential cleanup warning", cleanup: true},
	} {
		t.Run(tc.name, func(t *testing.T) { testMySQLServicePartialRestore(t, tc.cleanup) })
	}
}

func testMySQLServicePartialRestore(t *testing.T, cleanupWarning bool) {
	t.Helper()
	root := testDataRoot(t)
	store := openTestStore(t, root)
	postgresProfile := saveTestProfile(t, store, nil)
	input := profiles.SaveInput{Engine: profiles.EngineMySQL, Vendor: profiles.VendorOracle,
		Details: profiles.Details{Name: "Oracle source", Endpoint: profiles.Endpoint{Host: "localhost", Port: 3306,
			Database: "Orders", Username: "backup", TLSMode: profiles.TLSVerifyFull, CAPEM: mysqlServiceCA(t)}}}
	source := saveMySQLServiceProfile(t, store, input)
	input.Details.Name, input.Details.Endpoint.Database = "Oracle target", "OrdersRestore"
	target := saveMySQLServiceProfile(t, store, input)
	service := openTestManager(t, store, root).Service()
	backup := mysqlServiceBackup{}
	prepares := 0
	service.prepare = func(context.Context, string, profiles.Endpoint, string) (preparedBackup, error) {
		t.Error("Oracle backup reached PostgreSQL")
		return nil, postgres.ErrInput
	}
	service.prepareMySQL = func(_ context.Context, _ string, endpoint profiles.Endpoint, password string) (preparedMySQLBackup, error) {
		prepares++
		if endpoint != source.Details.Endpoint || password != fixturePassword {
			t.Error("Oracle backup received an incorrect endpoint or password")
		}
		return backup, nil
	}
	startBackup := func(attest bool) Operation {
		t.Helper()
		start := service.StartBackup(t.Context(), BackupInput{ProfileID: source.ID, Revision: source.Revision,
			Password: fixturePassword, DDLPauseConfirmed: attest})
		if start.Status != StatusOK || start.Operation == nil {
			t.Fatalf("start Oracle backup: %+v", start)
		}
		return endTestBackup(t, service, start.Operation.ID)
	}
	if denied := startBackup(false); denied.Status != StatusDDLPauseRequired || prepares != 0 {
		t.Fatalf("unattested Oracle backup reached the adapter: %+v", denied)
	}
	if completed := startBackup(true); completed.Status != StatusOK || completed.ArchiveID != fixtureArchive || prepares != 1 {
		t.Fatalf("attested Oracle backup failed: %+v", completed)
	}
	entry, err := store.ReadyArchive(t.Context(), fixtureArchive)
	if err != nil || entry.Engine != profiles.EngineMySQL || entry.Vendor != profiles.VendorOracle ||
		entry.ServerFingerprint != backup.Identity().ServerFingerprint || entry.LowerCaseTableNames != 0 || entry.DatabaseOID != 0 {
		t.Fatalf("Oracle origin did not survive catalog publication: %v", err)
	}
	service.newID = uuid.NewRandom

	// Editing the reusable source profile cannot reinterpret the archived origin.
	input.ID, input.Revision, input.Details = source.ID, source.Revision, source.Details
	input.Details.Endpoint.Database = "LaterOrders"
	saveMySQLServiceProfile(t, store, input)
	startRestore := func(target profiles.Profile) string {
		t.Helper()
		start := service.PrepareRestore(t.Context(), RestoreInput{ArchiveID: entry.ID, TargetProfileID: target.ID,
			TargetRevision: target.Revision, Password: fixturePassword})
		if start.Status != StatusOK || start.Operation == nil {
			t.Fatalf("start Oracle restore: %+v", start)
		}
		return start.Operation.ID
	}
	service.inspectTarget = func(context.Context, string, postgres.RestoreRequest, string) (postgres.RestoreTarget, error) {
		t.Error("Oracle archive reached the PostgreSQL target inspector")
		return postgres.RestoreTarget{}, postgres.ErrRestoreInput
	}
	populated := true
	service.inspectMySQL = func(_ context.Context, _ string, request mysql.RestoreRequest, password string) (mysql.RestoreTarget, error) {
		if request.SourceIdentity != backup.Identity() || request.Profile != target ||
			request.Manifest.Source != backup.Source() || request.Manifest.SourceProfileID != source.ID || password != fixturePassword {
			t.Error("Oracle inspection received an incorrect target or archive identity")
		}
		if populated {
			return mysql.RestoreTarget{}, mysql.ErrTargetNotEmpty
		}
		return mysql.RestoreTarget{}, nil
	}
	if denied := endTestBackup(t, service, startRestore(postgresProfile)); denied.Status != StatusUnsupported ||
		denied.RestoreOutcome != RestoreNotStarted {
		t.Fatalf("cross-vendor target was not refused: %+v", denied)
	}
	entered := make(chan struct{})
	service.restoreMySQL = func(ctx context.Context, _ string, request mysql.RestoreRequest, password string,
		_ mysql.RestoreTarget, payload io.Reader) (mysql.RestoreOutcome, error) {
		decoded, err := io.ReadAll(payload)
		if err != nil || string(decoded) != mysqlFixturePayload || request.Profile != target || password != fixturePassword {
			t.Error("Oracle restore did not receive the verified payload and selected target")
		}
		close(entered)
		<-ctx.Done()
		result := errors.Join(ctx.Err(), errors.New("synthetic private diagnostic"))
		if cleanupWarning {
			result = errors.Join(result, mysql.ErrRestoreCredentialCleanup)
		}
		return mysql.RestorePossiblePartial, result
	}
	if denied := endTestBackup(t, service, startRestore(target)); denied.Status != StatusTargetNotEmpty ||
		denied.RestoreOutcome != RestoreNotStarted || denied.RestorePreview != nil || denied.RestoredBytes != 0 {
		t.Fatalf("populated Oracle target was not refused before replay: %+v", denied)
	}
	populated = false
	prepared := awaitRestorePreview(t, service, startRestore(target))
	if preview := prepared.RestorePreview; preview.SourceDatabase != "Orders" || preview.TargetDatabase != "OrdersRestore" ||
		preview.TargetRevision != target.Revision {
		t.Fatalf("incorrect Oracle restore preview: %+v", preview)
	}
	confirm := confirmation(prepared)
	confirm.ExclusiveTarget = false
	if denied := service.ConfirmRestore(t.Context(), confirm); denied.Status != StatusConfirmationRequired {
		t.Fatalf("Oracle restore accepted missing exclusive target attestation: %+v", denied)
	}
	managed := filepath.Join(root, archivesDir, source.ID, entry.Basename)
	if err := os.WriteFile(managed, []byte("changed after the private snapshot was verified"), privateFile); err != nil {
		t.Fatal(err)
	}
	confirm.ExclusiveTarget = true
	if accepted := service.ConfirmRestore(t.Context(), confirm); accepted.Status != StatusOK {
		t.Fatalf("confirm Oracle restore: %+v", accepted)
	}
	if reused := service.ConfirmRestore(t.Context(), confirm); reused.Status != StatusConfirmationRequired {
		t.Fatalf("Oracle restore reused confirmation: %+v", reused)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("Oracle adapter did not receive the verified payload")
	}
	if cancelling := service.CancelOperation(t.Context(), prepared.ID); cancelling.Operation == nil ||
		cancelling.Operation.Phase != PhaseCancelling {
		t.Fatalf("cancel Oracle restore: %+v", cancelling)
	}
	finished := endTestBackup(t, service, prepared.ID)
	if finished.Status != StatusRestorePossiblePartial || finished.RestoreOutcome != RestorePossiblePartial ||
		finished.Phase != PhaseFailed || finished.RestoredBytes != int64(len(mysqlFixturePayload)) || finished.CleanupWarning != cleanupWarning {
		t.Fatalf("incorrect outcome after cancelling Oracle replay: %+v", finished)
	}
	encoded, err := json.Marshal(finished)
	if err != nil || strings.Contains(string(encoded), "synthetic private diagnostic") ||
		strings.Contains(string(encoded), backup.Identity().ServerFingerprint) || strings.Contains(string(encoded), fixturePassword) {
		t.Fatalf("Oracle outcome exposed private data: %v", err)
	}
	assertNoSpoolFiles(t, service.journal.root)
}
