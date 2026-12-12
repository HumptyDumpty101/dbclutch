package tooling

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestMongoDBServer(t *testing.T) {
	for _, test := range []struct {
		name, version, fcv string
		valid              bool
	}{
		{"fixture", "8.0.38", "8.0", true},
		{"same family", "8.0.0", "8.0", true},
		{"missing FCV", "8.0.38", "", false},
		{"old FCV", "8.0.38", "7.0", false},
		{"extra FCV patch", "8.0.38", "8.0.0", false},
		{"old version", "7.0.38", "8.0", false},
		{"rapid version", "8.2.0", "8.0", false},
		{"prerelease", "8.0.38-rc1", "8.0", false},
		{"leading zero", "8.0.038", "8.0", false},
		{"oversize patch", "8.0.65536", "8.0", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, err := MongoDBServer(test.version, test.fcv)
			if !test.valid {
				if !errors.Is(err, ErrUnsupported) {
					t.Fatalf("expected unsupported server, got %v", err)
				}
				return
			}
			if err != nil || server.Engine() != MongoDB || server.Vendor() != MongoDBCommunity ||
				server.Version() != test.version || server.FCV() != test.fcv {
				t.Fatalf("unexpected server: %+v, %v", server, err)
			}
		})
	}
}

func TestMongoDBToolCompatibility(t *testing.T) {
	server, err := MongoDBServer("8.0.38", "8.0")
	must(t, err)
	entry, err := selectBundle(server, platform{os: "darwin", arch: "amd64"})
	must(t, err)
	pair := Pair{descriptor: entry}
	if pair.DumpTool() != "mongodump" || entry.restore.name != "mongorestore" || pair.DumpVersion() != "100.20.1" ||
		pair.RestoreVersion() != "100.20.1" || pair.DumpBannerVersion() != "100.20.1" || pair.RestoreBannerVersion() != "100.20.1" ||
		pair.Format() != MongoDBArchive || !pair.SupportsServer(server) {
		t.Fatal("registry metadata differs from the verified MongoDB pair")
	}
	wrongFCV := server
	wrongFCV.fcv = "7.0"
	if pair.SupportsServer(wrongFCV) {
		t.Fatal("pair accepted a different target FCV")
	}
	for _, native := range []platform{{os: "darwin", arch: "arm64"}, {os: "windows", arch: "amd64"}, {os: "linux", arch: "amd64"}} {
		if _, err := selectBundle(server, native); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("unproven platform accepted: %+v, %v", native, err)
		}
	}
	producer := Producer{BundleID: "mongodb-100.20.1-darwin-amd64-dev", DumpTool: "mongodump", DumpVersion: "100.20.1",
		RestoreVersion: "100.20.1", Format: MongoDBArchive}
	for _, test := range []struct {
		name   string
		mutate func(*Producer)
	}{
		{"exact producer", nil},
		{"unknown bundle", func(p *Producer) { p.BundleID = "unknown" }},
		{"wrong dump tool", func(p *Producer) { p.DumpTool = "mongorestore" }},
		{"wrong dump version", func(p *Producer) { p.DumpVersion = "100.20.0" }},
		{"wrong restore version", func(p *Producer) { p.RestoreVersion = "100.20.0" }},
		{"SQL format", func(p *Producer) { p.Format = MySQLSQL }},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := producer
			if test.mutate != nil {
				test.mutate(&candidate)
			}
			if acceptsProducer(entry, candidate) != (test.mutate == nil) {
				t.Fatal("unexpected producer compatibility")
			}
		})
	}
	if _, err := ResolveMongoDBRestore(t.Context(), t.TempDir(), MongoDB, PostgreSQLCommunity, server.Version(), "8.0", producer); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("incorrect vendor accepted: %v", err)
	}
	if _, err := ResolveMongoDBRestore(t.Context(), t.TempDir(), MongoDB, MongoDBCommunity, server.Version(), "", producer); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("missing archive FCV accepted: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ResolveMongoDBRestore(ctx, t.TempDir(), MongoDB, MongoDBCommunity, server.Version(), "8.0", producer); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled resolution: %v", err)
	}

	_, err = Resolve(t.Context(), t.TempDir(), server)
	wantErr := ErrUnsupported
	if runtime.GOOS == "darwin" && runtime.GOARCH == "amd64" {
		wantErr = ErrUnverified
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("unexpected result for absent tools: %v", err)
	}
}

func TestFrozenIntelMongoDBPair(t *testing.T) {
	root := os.Getenv("DBCLUTCH_TEST_INTEL_MONGODB_ROOT")
	if root == "" {
		t.Skip("set DBCLUTCH_TEST_INTEL_MONGODB_ROOT to the trusted fixture root")
	}
	server, err := MongoDBServer("8.0.38", "8.0")
	must(t, err)
	pair, err := Resolve(t.Context(), root, server)
	must(t, err)
	producer := Producer{BundleID: pair.BundleID(), DumpTool: pair.DumpTool(), DumpVersion: pair.DumpVersion(),
		RestoreVersion: pair.RestoreVersion(), Format: pair.Format()}
	restore, err := ResolveMongoDBRestore(t.Context(), root, server.Engine(), server.Vendor(), server.Version(), server.FCV(), producer)
	must(t, err)
	dumpPath, err := pair.DumpPath(t.Context())
	must(t, err)
	restorePath, err := restore.RestorePath(t.Context())
	must(t, err)
	if dumpPath != filepath.Join(root, "mongodb-100.20.1", "bin", "mongodump") ||
		restorePath != filepath.Join(root, "mongodb-100.20.1", "bin", "mongorestore") {
		t.Fatal("pinned MongoDB tools resolved outside the expected bundle paths")
	}
}
