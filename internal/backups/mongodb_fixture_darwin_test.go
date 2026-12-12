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
	"testing"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/mongodb"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/google/uuid"
)

type mongoDBFixtureConfig struct {
	SourcePort int
	TargetPort int
	Password   string
	CA         string
	ToolsRoot  string
	SyncDir    string
	SourceID   string
}

func TestNativeMongoDBManagedFixture(t *testing.T) {
	configPath := os.Getenv("DBCLUTCH_MONGODB_FIXTURE")
	if configPath == "" {
		t.Skip("requires the pinned disposable MongoDB fixtures")
	}
	var config mongoDBFixtureConfig
	data, err := os.ReadFile(configPath)
	if err != nil || json.Unmarshal(data, &config) != nil ||
		config.SourcePort <= 0 || config.TargetPort <= 0 || config.SourcePort == config.TargetPort ||
		!filepath.IsAbs(config.ToolsRoot) || !filepath.IsAbs(config.SyncDir) || config.Password == "" {
		t.Fatal("invalid private MongoDB fixture configuration")
	}
	root := testDataRoot(t)
	store := openTestStore(t, root)
	profileService := profiles.NewService(store, mongodb.TestConnection)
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

	save := func(endpoint profiles.Endpoint, engine profiles.Engine, vendor profiles.Vendor) profiles.Profile {
		t.Helper()
		result, err := profileService.SaveProfile(t.Context(), profiles.SaveInput{
			Engine: engine, Vendor: vendor, Details: profiles.Details{Name: endpoint.Username + " " + endpoint.Database, Endpoint: endpoint},
		})
		if err != nil || result.Profile == nil {
			t.Fatal("could not save a synthetic database profile")
		}
		return *result.Profile
	}
	mongoEndpoint := func(database, user string, port int) profiles.Endpoint {
		return profiles.Endpoint{
			Host: "localhost", Port: port, Database: database, Username: user,
			AuthDatabase: "fixture_auth", CAPEM: config.CA, TLSMode: profiles.TLSVerifyFull,
		}
	}
	source := save(mongoEndpoint("source_db", "source", config.SourcePort), profiles.EngineMongoDB, profiles.VendorMongoDB)
	sourceAlias := save(mongoEndpoint("SOURCE_DB", "source_alias", config.SourcePort), profiles.EngineMongoDB, profiles.VendorMongoDB)
	scope := save(mongoEndpoint("scope_db", "scope_reader", config.SourcePort), profiles.EngineMongoDB, profiles.VendorMongoDB)
	excess := save(mongoEndpoint("source_db", "excess_reader", config.SourcePort), profiles.EngineMongoDB, profiles.VendorMongoDB)
	target := func(database string) profiles.Profile {
		t.Helper()
		return save(mongoEndpoint(database, "target_"+database, config.TargetPort), profiles.EngineMongoDB, profiles.VendorMongoDB)
	}
	sameName := target("source_db")
	caseAlias := target("SOURCE_DB")
	remapped := target("remap_db")
	populated := target("populated_db")
	emptyCollection := target("has_empty_db")
	caseConflict := target("case_conflict")
	limited := target("limited_db")
	partial := target("partial_db")
	spare := target("spare_db")
	oracle := save(profiles.Endpoint{Host: "localhost", Port: config.TargetPort, Database: "source_db", Username: "oracle",
		CAPEM: config.CA, TLSMode: profiles.TLSVerifyFull}, profiles.EngineMySQL, profiles.VendorOracle)

	ep := source.Details.Endpoint
	if result := profileService.TestMongoDBConnection(t.Context(), ep, config.Password); result.Status != profiles.ConnectionOK || result.ServerVersion != "8.0.38" {
		t.Fatalf("MongoDB source connection test: %v", result.Status)
	}
	if result := profileService.TestMongoDBConnection(t.Context(), sameName.Details.Endpoint, config.Password); result.Status != profiles.ConnectionOK {
		t.Fatalf("MongoDB empty namespace connection test: %v", result.Status)
	}
	wrongAuth := ep
	wrongAuth.AuthDatabase = "admin"
	if result := profileService.TestMongoDBConnection(t.Context(), wrongAuth, config.Password); result.Status != profiles.ConnectionAuth {
		t.Fatalf("MongoDB wrong authentication database: %v", result.Status)
	}
	wrongHost := ep
	wrongHost.Host = "127.0.0.1"
	if result := profileService.TestMongoDBConnection(t.Context(), wrongHost, config.Password); result.Status != profiles.ConnectionTLS {
		t.Fatalf("MongoDB wrong certificate name: %v", result.Status)
	}

	backup := func(profile profiles.Profile, quiescent bool, password string) Operation {
		t.Helper()
		result := service.StartBackup(t.Context(), BackupInput{
			ProfileID: profile.ID, Revision: profile.Revision, Password: password,
			DDLPauseConfirmed: true, QuiescenceConfirmed: quiescent,
		})
		if result.Operation == nil {
			t.Fatalf("could not queue MongoDB backup: %v", result.Status)
		}
		return endTestBackup(t, service, result.Operation.ID)
	}
	if result := backup(source, false, config.Password); result.Status != StatusQuiescenceRequired {
		t.Fatalf("MongoDB backup without quiescence: %v", result.Status)
	}
	if result := backup(source, true, "not the generated fixture password"); result.Status != StatusAuthentication {
		t.Fatalf("MongoDB backup with wrong password: %v", result.Status)
	}
	if result := backup(scope, true, config.Password); result.Status != StatusScope {
		t.Fatalf("MongoDB backup with unsupported collection kinds: %v", result.Status)
	}
	if result := backup(sourceAlias, true, config.Password); result.Status != StatusScope {
		t.Fatalf("MongoDB backup with a case-variant namespace: %v", result.Status)
	}
	if result := backup(excess, true, config.Password); result.Status != StatusVisibility {
		t.Fatalf("MongoDB backup with grants on an unrelated namespace: %v", result.Status)
	}
	mongoDBFixtureStep(t, config.SyncDir, "source-fcv-7")
	if result := backup(source, true, config.Password); result.Status != StatusUnsupported {
		t.Fatalf("MongoDB backup with incompatible FCV: %v", result.Status)
	}
	mongoDBFixtureStep(t, config.SyncDir, "source-fcv-8")
	completed := backup(source, true, config.Password)
	if completed.Status != StatusOK {
		t.Fatalf("MongoDB backup: %v", completed.Status)
	}
	entry, err := store.ReadyArchive(t.Context(), completed.ArchiveID)
	if err != nil || entry.Engine != profiles.EngineMongoDB || entry.Vendor != profiles.VendorMongoDB || entry.SourceDatabase != "source_db" {
		t.Fatal("MongoDB journal missed its source namespace")
	}
	archivePath := filepath.Join(root, "archives", entry.ProfileID, entry.Basename)
	assertMongoDBFixturePrivacy(t, root, archivePath, config, entry)

	startRestore := func(destination profiles.Profile, password string) string {
		t.Helper()
		result := service.PrepareRestore(t.Context(), RestoreInput{
			ArchiveID: entry.ID, TargetProfileID: destination.ID, TargetRevision: destination.Revision, Password: password,
		})
		if result.Operation == nil {
			t.Fatalf("could not queue MongoDB restore: %v", result.Status)
		}
		return result.Operation.ID
	}
	refuse := func(destination profiles.Profile, password string, status Status) {
		t.Helper()
		result := endTestBackup(t, service, startRestore(destination, password))
		if result.Status != status || result.RestoreOutcome != RestoreNotStarted {
			t.Fatalf("MongoDB restore preflight: got %v/%v, want %v/not_started", result.Status, result.RestoreOutcome, status)
		}
	}
	refuse(oracle, config.Password, StatusUnsupported)
	refuse(sameName, config.Password, StatusTargetSource)
	refuse(caseAlias, config.Password, StatusTargetSource)
	refuse(populated, config.Password, StatusTargetNotEmpty)
	refuse(emptyCollection, config.Password, StatusTargetNotEmpty)
	refuse(limited, config.Password, StatusVisibility)
	refuse(spare, "not the generated fixture password", StatusAuthentication)
	trustedBundle := service.bundleRoot
	service.bundleRoot = t.TempDir()
	refuse(spare, config.Password, StatusTools)
	service.bundleRoot = trustedBundle
	mongoDBFixtureStep(t, config.SyncDir, "target-fcv-7")
	refuse(spare, config.Password, StatusUnsupported)
	mongoDBFixtureStep(t, config.SyncDir, "target-no-marker")
	refuse(spare, config.Password, StatusTargetIdentity)
	mongoDBFixtureStep(t, config.SyncDir, "source-offline")

	confirm := func(preview Operation, status Status, outcome RestoreOutcome) {
		t.Helper()
		approval := confirmation(preview)
		if result := service.ConfirmRestore(t.Context(), approval); result.Status != StatusOK {
			t.Fatalf("could not confirm MongoDB fixture restore: %v", result.Status)
		}
		result := endTestBackup(t, service, preview.ID)
		if result.Status != status || result.RestoreOutcome != outcome {
			t.Fatalf("MongoDB restore: got %v/%v, want %v/%v", result.Status, result.RestoreOutcome, status, outcome)
		}
	}
	first := awaitRestorePreview(t, service, startRestore(sameName, config.Password))
	missingCustody := confirmation(first)
	missingCustody.ExclusiveTarget = false
	if result := service.ConfirmRestore(t.Context(), missingCustody); result.Status != StatusConfirmationRequired {
		t.Fatalf("MongoDB restore was confirmed without exclusive custody: %v", result.Status)
	}
	confirm(first, StatusOK, RestoreApplied)
	confirm(awaitRestorePreview(t, service, startRestore(remapped, config.Password)), StatusOK, RestoreApplied)
	confirm(awaitRestorePreview(t, service, startRestore(caseConflict, config.Password)), StatusRestorePossiblePartial, RestorePossiblePartial)

	late := awaitRestorePreview(t, service, startRestore(spare, config.Password))
	mongoDBFixtureStep(t, config.SyncDir, "target-late-collection")
	confirm(late, StatusTargetNotEmpty, RestoreNotStarted)
	mongoDBFixtureStep(t, config.SyncDir, "target-clear-late-collection")

	pending := awaitRestorePreview(t, service, startRestore(spare, config.Password))
	if result := service.CancelOperation(t.Context(), pending.ID); result.Status != StatusOK {
		t.Fatalf("could not cancel unconfirmed MongoDB restore: %v", result.Status)
	}
	if result := endTestBackup(t, service, pending.ID); result.Status != StatusCancelled || result.RestoreOutcome != RestoreNotStarted {
		t.Fatalf("cancelled MongoDB restore: %v/%v", result.Status, result.RestoreOutcome)
	}

	preview := awaitRestorePreview(t, service, startRestore(partial, config.Password))
	mongoDBFixtureStep(t, config.SyncDir, "fail-native-index")
	confirm(preview, StatusRestorePossiblePartial, RestorePossiblePartial)
	refuse(partial, config.Password, StatusTargetNotEmpty)

	if err := os.WriteFile(archivePath, []byte("damaged archive in disposable fixture"), 0600); err != nil {
		t.Fatal("could not damage the isolated fixture archive")
	}
	refuse(spare, config.Password, StatusIntegrity)
	files, err := os.ReadDir(filepath.Join(root, ".postgres-credentials"))
	if err != nil || len(files) != 0 {
		t.Fatal("temporary MongoDB credential jobs remain")
	}
}

func assertMongoDBFixturePrivacy(t *testing.T, root, archivePath string, config mongoDBFixtureConfig, entry profiles.RestoreArchive) {
	t.Helper()
	id, err := uuid.Parse(config.SourceID)
	if err != nil {
		t.Fatal("invalid synthetic MongoDB marker")
	}
	markerHash := sha256.Sum256(append([]byte("dbclutch/mongodb/deployment-uuid/v1:"), id[:]...))
	if entry.ServerFingerprint != hex.EncodeToString(markerHash[:]) {
		t.Fatal("MongoDB journal missed the private source fingerprint")
	}
	content, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal("could not read the MongoDB archive")
	}
	verified, err := archive.VerifyForReplay(t.Context(), bytes.NewReader(content), int64(len(content)), limits())
	if err != nil {
		t.Fatal("the managed MongoDB archive is invalid")
	}
	manifest := verified.Manifest()
	if manifest.Source.Database != "source_db" || manifest.Source.ServerVersion != "8.0.38" || manifest.Source.FCV != "8.0" ||
		manifest.Producer.DumpTool != "mongodump" || manifest.Producer.DumpVersion != "100.20.1" || manifest.Producer.RestoreVersion != "100.20.1" {
		t.Fatal("MongoDB archive missed the exact source version, FCV, or producer")
	}
	payload, err := verified.Open(t.Context())
	if err != nil {
		t.Fatal("could not open the verified MongoDB fixture payload")
	}
	native, readErr := io.ReadAll(payload)
	if err := payload.Close(); err != nil || readErr != nil {
		t.Fatal("could not read the verified MongoDB fixture payload")
	}
	private := [][]byte{id[:], []byte(config.SourceID), []byte(config.Password)}
	for _, data := range [][]byte{native, content} {
		for _, marker := range append(private, []byte(entry.ServerFingerprint), []byte("dbclutch_meta")) {
			if bytes.Contains(data, marker) {
				t.Fatal("MongoDB archive contains private operation data")
			}
		}
	}
	catalogs, err := filepath.Glob(filepath.Join(root, "profiles.sqlite3*"))
	if err != nil || len(catalogs) == 0 {
		t.Fatal("could not identify the private fixture catalog files")
	}
	for _, catalog := range catalogs {
		data, err := os.ReadFile(catalog)
		if err != nil {
			t.Fatal("could not read the private fixture catalog")
		}
		for _, marker := range private {
			if bytes.Contains(data, marker) {
				t.Fatal("MongoDB catalog contains private operation data")
			}
		}
	}
}

func mongoDBFixtureStep(t *testing.T, directory, step string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(directory, step+".request"), nil, 0600); err != nil {
		t.Fatal("could not notify the MongoDB fixture runner")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatalf("MongoDB fixture step did not complete: %s", step)
		case <-tick.C:
			_, err := os.Stat(filepath.Join(directory, step+".done"))
			if err == nil {
				return
			}
			if !os.IsNotExist(err) {
				t.Fatal("could not check MongoDB fixture runner")
			}
		}
	}
}
