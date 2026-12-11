//go:build darwin && amd64 && cgo

package backups

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/mariadb"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
)

type mariaDBFixtureConfig struct {
	SourcePort int
	TargetPort int
	Password   string
	CA         string
	ToolsRoot  string
	SyncDir    string
	SourceID   string
}

type mariaDBFixtureBackup struct {
	source   archive.Source
	producer archive.Producer
	identity mariadb.Identity
}

func (b mariaDBFixtureBackup) Source() archive.Source     { return b.source }
func (b mariaDBFixtureBackup) Producer() archive.Producer { return b.producer }
func (b mariaDBFixtureBackup) Identity() mariadb.Identity { return b.identity }
func (b mariaDBFixtureBackup) Close()                     {}
func (b mariaDBFixtureBackup) Produce(_ context.Context, dst io.Writer) error {
	_, err := io.WriteString(dst, "CREATE TABLE fixture_partial (id INT PRIMARY KEY);\n"+
		"INSERT INTO fixture_partial VALUES (77);\nINSERT INTO fixture_absent VALUES (88);\n")
	return err
}

func TestNativeMariaDBManagedFixture(t *testing.T) {
	configPath := os.Getenv("DBCLUTCH_MARIADB_FIXTURE")
	if configPath == "" {
		t.Skip("requires the two disposable MariaDB instances and pinned tools")
	}
	var config mariaDBFixtureConfig
	encoded, err := os.ReadFile(configPath)
	if err != nil || json.Unmarshal(encoded, &config) != nil || config.SourcePort == config.TargetPort ||
		!filepath.IsAbs(config.ToolsRoot) || !filepath.IsAbs(config.SyncDir) || config.Password == "" {
		t.Fatal("invalid private fixture configuration")
	}
	root := testDataRoot(t)
	store := openTestStore(t, root)
	profileService := profiles.NewService(store)
	manager, err := Open(t.Context(), store, root, config.ToolsRoot)
	if err != nil {
		t.Fatal("could not open fixture archive service")
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Error("could not close fixture archive service")
		}
	})
	service := manager.Service()
	save := func(database, username string, port int, engine profiles.Engine, vendor profiles.Vendor) profiles.Profile {
		t.Helper()
		result, err := profileService.SaveProfile(t.Context(), profiles.SaveInput{Engine: engine, Vendor: vendor,
			Details: profiles.Details{Name: database + " " + username, Endpoint: profiles.Endpoint{Host: "localhost", Port: port,
				Database: database, Username: username, TLSMode: profiles.TLSVerifyFull, CAPEM: config.CA}}})
		if err != nil || result.Profile == nil {
			t.Fatal("could not save synthetic database profile")
		}
		return *result.Profile
	}
	saveMariaDB := func(database, username string, port int) profiles.Profile {
		t.Helper()
		return save(database, username, port, profiles.EngineMariaDB, profiles.VendorMariaDB)
	}
	source := saveMariaDB("dbc_source", "dbc_reader", config.SourcePort)
	unsupported := saveMariaDB("dbc_forbidden", "dbc_reader", config.SourcePort)
	sameName := saveMariaDB("dbc_source", "dbc_same", config.TargetPort)
	differentName := saveMariaDB("dbc_other", "dbc_other", config.TargetPort)
	dirty := saveMariaDB("dbc_dirty", "dbc_dirty", config.TargetPort)
	partial := saveMariaDB("dbc_partial", "dbc_partial", config.TargetPort)
	spare := saveMariaDB("dbc_spare", "dbc_spare", config.TargetPort)
	oracle := save("dbc_other", "dbc_other", config.TargetPort, profiles.EngineMySQL, profiles.VendorOracle)
	if result := profileService.TestMariaDBConnection(t.Context(), source.Details.Endpoint, config.Password); result.Status != profiles.ConnectionOK {
		t.Fatalf("MariaDB connection test: %v", result.Status)
	}
	if result := profileService.TestMySQLConnection(t.Context(), source.Details.Endpoint, config.Password); result.Status != profiles.ConnectionVersion {
		t.Fatalf("Oracle probe accepted the MariaDB instance: %v", result.Status)
	}
	backup := func(profile profiles.Profile, ddlPaused bool, password string) Operation {
		t.Helper()
		result := service.StartBackup(t.Context(), BackupInput{ProfileID: profile.ID, Revision: profile.Revision, Password: password, DDLPauseConfirmed: ddlPaused})
		if result.Operation == nil {
			t.Fatalf("could not queue fixture backup: %v", result.Status)
		}
		return endTestBackup(t, service, result.Operation.ID)
	}
	if withoutPause := backup(source, false, config.Password); withoutPause.Status != StatusDDLPauseRequired {
		t.Fatalf("backup without DDL confirmation: %v", withoutPause.Status)
	}
	if wrongPassword := backup(source, true, "not the generated fixture password"); wrongPassword.Status != StatusAuthentication {
		t.Fatalf("backup with wrong password: %v", wrongPassword.Status)
	}
	if excluded := backup(unsupported, true, config.Password); excluded.Status != StatusScope {
		t.Fatalf("rejected catalog backup: %v", excluded.Status)
	}
	completed := backup(source, true, config.Password)
	if completed.Status != StatusOK {
		t.Fatalf("MariaDB native backup: %v", completed.Status)
	}
	entry, err := store.ReadyArchive(t.Context(), completed.ArchiveID)
	if err != nil || entry.Vendor != profiles.VendorMariaDB || entry.Engine != profiles.EngineMariaDB {
		t.Fatal("catalog missed the MariaDB archive")
	}
	const markerDomain = "dbclutch/mariadb/instance/v1:"
	markerDigest := sha256.Sum256([]byte(markerDomain + config.SourceID))
	if entry.ServerFingerprint != hex.EncodeToString(markerDigest[:]) {
		t.Fatal("journal did not store the durable source fingerprint")
	}
	archivePath := filepath.Join(root, "archives", entry.ProfileID, entry.Basename)
	file, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal("could not read the managed fixture archive")
	}
	verified, err := archive.VerifyForReplay(t.Context(), bytes.NewReader(file), int64(len(file)), limits())
	if err != nil {
		t.Fatal("the managed fixture archive is invalid")
	}
	manifest := verified.Manifest()
	if manifest.Source.Database != "dbc_source" || !strings.HasPrefix(manifest.Source.ServerVersion, "11.4.") ||
		manifest.Producer.DumpTool != "mariadb-dump" || manifest.Producer.DumpVersion != "11.4.14" {
		t.Fatal("archive missed its exact MariaDB origin or producer")
	}
	payload, err := verified.Open(t.Context())
	if err != nil {
		t.Fatal("could not open verified fixture replay")
	}
	sql, readErr := io.ReadAll(payload)
	if err := payload.Close(); err != nil || readErr != nil || !bytes.HasPrefix(sql, []byte(`/*M!999999\- enable the sandbox mode */`)) ||
		bytes.Contains(sql, []byte(config.Password)) || bytes.Contains(sql, []byte(config.SourceID)) {
		t.Fatal("verified payload missed sandbox control or included private fixture data")
	}
	startRestore := func(id string, target profiles.Profile) string {
		t.Helper()
		result := service.PrepareRestore(t.Context(), RestoreInput{
			ArchiveID: id, TargetProfileID: target.ID, TargetRevision: target.Revision, Password: config.Password})
		if result.Operation == nil {
			t.Fatalf("could not queue fixture restore: %v", result.Status)
		}
		return result.Operation.ID
	}
	refuse := func(id string, target profiles.Profile, status Status) {
		t.Helper()
		denied := endTestBackup(t, service, startRestore(id, target))
		if denied.Status != status || denied.RestoreOutcome != RestoreNotStarted {
			t.Fatalf("restore preflight: got %v/%v, want %v/not_started", denied.Status, denied.RestoreOutcome, status)
		}
	}
	refuse(entry.ID, oracle, StatusUnsupported)
	refuse(entry.ID, sameName, StatusTargetSource)
	refuse(entry.ID, dirty, StatusTargetNotEmpty)
	waitMariaDBFixtureSourceOffline(t, config.SyncDir)
	apply := func(id string, target profiles.Profile, status Status, outcome RestoreOutcome) {
		t.Helper()
		preview := awaitRestorePreview(t, service, startRestore(id, target))
		if result := service.ConfirmRestore(t.Context(), confirmation(preview)); result.Status != StatusOK {
			t.Fatalf("could not confirm fixture restore: %v", result.Status)
		}
		result := endTestBackup(t, service, preview.ID)
		if result.Status != status || result.RestoreOutcome != outcome {
			t.Fatalf("restore outcome: got %v/%v, want %v/%v", result.Status, result.RestoreOutcome, status, outcome)
		}
	}
	apply(entry.ID, sameName, StatusOK, RestoreApplied)
	apply(entry.ID, differentName, StatusOK, RestoreApplied)
	pending := awaitRestorePreview(t, service, startRestore(entry.ID, spare))
	if result := service.CancelOperation(t.Context(), pending.ID); result.Status != StatusOK {
		t.Fatalf("could not cancel unconfirmed restore: %v", result.Status)
	}
	if cancelled := endTestBackup(t, service, pending.ID); cancelled.Status != StatusCancelled || cancelled.RestoreOutcome != RestoreNotStarted {
		t.Fatalf("unconfirmed restore cancellation: %v/%v", cancelled.Status, cancelled.RestoreOutcome)
	}

	// Publish a fixture-only stream through the same archive service so the
	// native client's committed prefix exercises the user-facing disposition.
	service.prepareMariaDB = func(context.Context, string, profiles.Endpoint, string) (preparedMariaDBBackup, error) {
		return mariaDBFixtureBackup{source: manifest.Source, producer: manifest.Producer,
			identity: mariadb.Identity{ServerFingerprint: entry.ServerFingerprint, LowerCaseTableNames: entry.LowerCaseTableNames}}, nil
	}
	broken := backup(source, true, config.Password)
	if broken.Status != StatusOK {
		t.Fatal("could not publish controlled failure fixture")
	}
	apply(broken.ArchiveID, partial, StatusRestorePossiblePartial, RestorePossiblePartial)
	refuse(entry.ID, partial, StatusTargetNotEmpty)
	if err := os.WriteFile(archivePath, []byte("damaged archive in isolated fixture"), 0600); err != nil {
		t.Fatal("could not damage the isolated fixture archive")
	}
	refuse(entry.ID, spare, StatusIntegrity)
}

func waitMariaDBFixtureSourceOffline(t *testing.T, directory string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(directory, "checked-duplicate"), nil, 0600); err != nil {
		t.Fatal("could not signal the fixture runner")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	poll := time.NewTicker(100 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("fixture runner did not retire the source and renew the target identity")
		case <-poll.C:
			_, err := os.Stat(filepath.Join(directory, "source-offline"))
			if err == nil {
				return
			}
			if !os.IsNotExist(err) {
				t.Fatal("could not check fixture runner status")
			}
		}
	}
}
