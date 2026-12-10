package postgres

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
)

func restoreFixtureRequest() RestoreRequest {
	return RestoreRequest{
		Profile: profiles.Profile{
			ID: "36f63abd-7e6e-4121-8da8-718f536825b0", Revision: 1,
			Engine: profiles.EnginePostgreSQL, Vendor: profiles.VendorPostgreSQL,
			Details: profiles.Details{Endpoint: profiles.Endpoint{
				Host: "127.0.0.1", Port: 5432, Database: "reporting", Username: "restore_owner", TLSMode: profiles.TLSLocalOnly,
			}},
		},
		Manifest: archive.Manifest{
			Metadata: archive.Metadata{
				ArchiveID: "e5957f6c-2f4b-4e49-9b73-deec97992604", SourceProfileID: "fb8cf7f5-2f7e-4928-a9df-527dab515deb",
				Source: archive.Source{
					Engine: "postgresql", Vendor: "postgresql", Database: "sales", ServerVersion: "17.4",
					Charset: "UTF8", Collation: "C",
				},
				Producer: archive.Producer{
					BundleID: "postgresql-17.12-darwin-amd64-dev", DumpTool: "pg_dump", FormatID: "pg-custom",
					DumpVersion: "17.12", RestoreVersion: "17.12",
				},
			},
			Payload: archive.Payload{DecodedBytes: 10},
		},
		SourceIdentity: Identity{ClusterFingerprint: strings.Repeat("a", 64), DatabaseOID: 16394},
	}
}

func TestInspectRestoreRejectsInvalidArchiveBeforeConnecting(t *testing.T) {
	for _, test := range []struct {
		label  string
		change func(*RestoreRequest)
		want   error
	}{
		{"same profile", func(r *RestoreRequest) { r.Profile.ID = r.Manifest.SourceProfileID }, ErrTargetSource},
		{"missing identity", func(r *RestoreRequest) { r.SourceIdentity.DatabaseOID = 0 }, ErrTargetIdentity},
		{"unknown fingerprint", func(r *RestoreRequest) { r.SourceIdentity.ClusterFingerprint = strings.Repeat("0", 64) }, ErrTargetIdentity},
		{"not canonical fingerprint", func(r *RestoreRequest) { r.SourceIdentity.ClusterFingerprint = strings.Repeat("A", 64) }, ErrTargetIdentity},
		{"bad revision", func(r *RestoreRequest) { r.Profile.Revision = 0 }, ErrRestoreInput},
		{"missing bytes", func(r *RestoreRequest) { r.Manifest.Payload.DecodedBytes = 0 }, ErrRestoreInput},
		{"missing encoding", func(r *RestoreRequest) { r.Manifest.Source.Charset = "" }, ErrTargetLocale},
		{"source version", func(r *RestoreRequest) { r.Manifest.Source.ServerVersion = "16.4" }, tooling.ErrUnsupported},
		{"source vendor", func(r *RestoreRequest) { r.Manifest.Source.Vendor = "other" }, tooling.ErrUnsupported},
		{"producer version", func(r *RestoreRequest) { r.Manifest.Producer.DumpVersion = "17.11" }, tooling.ErrUnsupported},
	} {
		t.Run(test.label, func(t *testing.T) {
			request := restoreFixtureRequest()
			test.change(&request)
			if _, err := InspectRestoreTarget(t.Context(), "", request, "fixture-secret"); !errors.Is(err, test.want) {
				t.Fatalf("expected %v, got %v", test.want, err)
			}
		})
	}
}

func TestRestoreIdentity(t *testing.T) {
	server, err := tooling.PostgreSQLServer("170006", "PostgreSQL 17.6 on x86_64")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		label  string
		change func(*RestoreRequest, [][]byte, Identity)
		want   error
	}{
		{"same cluster different database", func(r *RestoreRequest, _ [][]byte, live Identity) {
			r.SourceIdentity.ClusterFingerprint = live.ClusterFingerprint
		}, nil},
		{"same database OID different cluster", func(r *RestoreRequest, _ [][]byte, live Identity) {
			r.SourceIdentity.DatabaseOID = live.DatabaseOID
		}, nil},
		{"alias of original source", func(r *RestoreRequest, _ [][]byte, live Identity) { r.SourceIdentity = live }, ErrTargetSource},
		{"unknown database OID", func(_ *RestoreRequest, row [][]byte, _ Identity) { row[0] = []byte("0") }, ErrTargetIdentity},
		{"database name mismatch", func(_ *RestoreRequest, row [][]byte, _ Identity) { row[2] = []byte("other") }, ErrTargetIdentity},
		{"encoding mismatch", func(_ *RestoreRequest, row [][]byte, _ Identity) { row[3] = []byte("LATIN1") }, ErrTargetLocale},
		{"collation mismatch", func(_ *RestoreRequest, row [][]byte, _ Identity) { row[4] = []byte("POSIX") }, ErrTargetLocale},
		{"identity refused", func(_ *RestoreRequest, row [][]byte, _ Identity) { row[5] = []byte("true") }, ErrTargetIdentity},
		{"missing owner", func(_ *RestoreRequest, row [][]byte, _ Identity) { row[6] = nil }, ErrTargetOwner},
		{"wrong owner", func(_ *RestoreRequest, row [][]byte, _ Identity) { row[7] = []byte("false") }, ErrTargetOwner},
		{"standby", func(_ *RestoreRequest, row [][]byte, _ Identity) { row[8] = []byte("true") }, ErrTargetReadOnly},
		{"unverified collation", func(_ *RestoreRequest, row [][]byte, _ Identity) { row[9] = []byte("false") }, ErrTargetLocale},
	} {
		t.Run(test.label, func(t *testing.T) {
			request := restoreFixtureRequest()
			endpoint := request.Profile.Details.Endpoint
			row := [][]byte{
				[]byte("16395"), []byte("123456"), []byte(endpoint.Database), []byte("UTF8"), []byte("C"),
				[]byte("false"), []byte("16390"), []byte("true"), []byte("false"), []byte("true"),
			}
			_, live, err := sourceIdentity(row, endpoint.Database, server)
			if err != nil {
				t.Fatal(err)
			}
			test.change(&request, row, live)
			identity, owner, err := restoreIdentity(row, endpoint, server, request)
			if !errors.Is(err, test.want) || (err == nil && (identity != live || owner != 16390)) {
				t.Fatalf("expected matching classification %v, got %v", test.want, err)
			}
		})
	}
}

func TestRestoreRejectsChangedConfirmationBeforeConnecting(t *testing.T) {
	for _, test := range []struct {
		label  string
		change func(*RestoreRequest)
	}{
		{"profile revision", func(r *RestoreRequest) { r.Profile.Revision++ }},
		{"endpoint", func(r *RestoreRequest) { r.Profile.Details.Endpoint.Port++ }},
		{"manifest", func(r *RestoreRequest) { r.Manifest.Payload.DecodedBytes++ }},
		{"source identity", func(r *RestoreRequest) { r.SourceIdentity.DatabaseOID++ }},
	} {
		t.Run(test.label, func(t *testing.T) {
			request := restoreFixtureRequest()
			confirmed := RestoreTarget{
				profileID: request.Profile.ID, revision: request.Profile.Revision, profileAddress: request.Profile.Details.Endpoint,
				manifest: request.Manifest, sourceIdentity: request.SourceIdentity,
			}
			test.change(&request)
			outcome, err := Restore(t.Context(), "", &CredentialStore{}, request, "fixture-secret", confirmed, bytes.NewReader(nil))
			if outcome != RestoreNotStarted || !errors.Is(err, ErrTargetChanged) {
				t.Fatalf("expected refusal, got %v, %v", outcome, err)
			}
		})
	}
}

func TestRestoreArgs(t *testing.T) {
	want := []string{
		"--format=custom", "--single-transaction", "--exit-on-error",
		"--no-owner", "--no-privileges", "--no-tablespaces", "--no-password", "--dbname=reporting",
	}
	if got := restoreArgs("reporting"); !slices.Equal(got, want) {
		t.Fatalf("unexpected restore argv: %v", got)
	}
}

type failedReplay struct{}

func (failedReplay) Read([]byte) (int, error) { return 0, errors.New("synthetic confidential message") }

func TestCopyRestoreInput(t *testing.T) {
	for _, test := range []struct {
		label string
		input io.Reader
		want  string
		err   error
	}{
		{"exact", strings.NewReader("abc"), "abc", nil},
		{"truncated", strings.NewReader("ab"), "ab", ErrRestoreReplay},
		{"extra", strings.NewReader("abcd"), "abc", ErrRestoreReplay},
		{"terminal error", io.MultiReader(strings.NewReader("abc"), failedReplay{}), "abc", ErrRestoreReplay},
	} {
		t.Run(test.label, func(t *testing.T) {
			var dst strings.Builder
			if err := copyRestoreInput(&dst, test.input, 3); err != test.err || dst.String() != test.want {
				t.Fatalf("expected %q and %v, got %q and %v", test.want, test.err, dst.String(), err)
			}
		})
	}
}

func TestRunRestore(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		label  string
		cancel bool
		mode   string
		run    bool
		want   error
	}{
		{"successful child", false, "read", true, nil},
		{"child failure", false, "fail", true, ErrRestoreNative},
		{"cancelled before launch", true, "read", false, context.Canceled},
	} {
		t.Run(test.label, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if test.cancel {
				cancel()
			}
			command := exec.CommandContext(ctx, executable, "-test.run=^TestRestoreNativeChild$")
			command.Env = []string{"DBCLUTCH_RESTORE_CHILD=" + test.mode}
			started, err := runRestore(ctx, command, strings.NewReader("abc"), 3)
			if started != test.run || !errors.Is(err, test.want) {
				t.Fatalf("expected %v, %v, got %v, %v", test.run, test.want, started, err)
			}
			if err != nil && strings.Contains(err.Error(), "synthetic confidential message") {
				t.Fatal("exposed child stderr")
			}
		})
	}
}

type cancelledReplay struct {
	cancel context.CancelFunc
}

func (reader cancelledReplay) Read(dst []byte) (int, error) {
	reader.cancel()
	return copy(dst, "abc"), nil
}

func TestRunRestoreCancelsAfterNativeLaunch(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	command := exec.CommandContext(ctx, executable, "-test.run=^TestRestoreNativeChild$")
	command.Env = []string{"DBCLUTCH_RESTORE_CHILD=read"}
	started, err := runRestore(ctx, command, cancelledReplay{cancel: cancel}, 3)
	if !started || !errors.Is(err, context.Canceled) || command.ProcessState == nil {
		t.Fatalf("expected cancelled and reaped native child, got %v, %v", started, err)
	}
}

func TestRestoreNativeChild(t *testing.T) {
	mode := os.Getenv("DBCLUTCH_RESTORE_CHILD")
	if mode == "" {
		return
	}
	input, err := io.ReadAll(os.Stdin)
	if err != nil || string(input) != "abc" {
		t.Fatal("unexpected stdin")
	}
	if mode == "fail" {
		t.Fatal("synthetic confidential message")
	}
}
