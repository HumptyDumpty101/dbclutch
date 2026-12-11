package tooling

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMariaDBServer(t *testing.T) {
	for _, test := range []struct {
		version string
		valid   bool
	}{
		{"11.4.0-MariaDB", true},
		{"11.4.14-MariaDB-ubu2404", true},
		{"11.4.14-MariaDB-0+deb12u1-log", true},
		{"11.4.65-MariaDB+package~1", true},
		{"11.4.065-MariaDB", false},
		{"11.4.65536-MariaDB", false},
		{"11.4.14", false},
		{"11.4.14-mariadb", false},
		{"11.4.14-MariaDBbroken", false},
		{"11.4.14-MariaDB trailing", false},
		{"11.4.14-MariaDB\n", false},
		{"11.4.14-MariaDB-/path", false},
		{"11.5.0-MariaDB", false},
		{"8.4.13", false},
		{"10.11.14-MariaDB", false},
		{"5.5.5-11.4.14-MariaDB", false}, // The handshake alias is not @@version.
	} {
		t.Run(test.version, func(t *testing.T) {
			server, err := MariaDBServer(test.version)
			if !test.valid {
				if !errors.Is(err, ErrUnsupported) {
					t.Fatalf("expected unsupported server, got %v", err)
				}
				return
			}
			if err != nil || server.Engine() != MariaDB || server.Vendor() != MariaDBCommunity || server.Version() != test.version {
				t.Fatalf("unexpected MariaDB server: %+v, %v", server, err)
			}
		})
	}
}

func TestMariaDBToolCompatibility(t *testing.T) {
	server, err := MariaDBServer("11.4.14-MariaDB-ubu2404")
	must(t, err)
	oracle, err := OracleMySQLServer("8.4.13", mysqlCommunity)
	must(t, err)
	entry, err := selectBundle(server, platform{os: "darwin", arch: "amd64"})
	must(t, err)
	pair := Pair{descriptor: entry}
	if pair.DumpTool() != "mariadb-dump" || pair.DumpVersion() != "11.4.14" || pair.RestoreVersion() != "11.4.14" ||
		pair.DumpBannerVersion() != "11.4.14-MariaDB" || pair.RestoreBannerVersion() != "11.4.14-MariaDB" ||
		pair.Format() != MariaDBSQL || !pair.SupportsServer(server) || pair.SupportsServer(oracle) {
		t.Fatal("MariaDB tool proof metadata or vendor gate mismatch")
	}
	for _, native := range []platform{{os: "darwin", arch: "arm64"}, {os: "windows", arch: "amd64"}, {os: "linux", arch: "amd64"}} {
		if _, err := selectBundle(server, native); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("unproven platform accepted: %+v, %v", native, err)
		}
	}
	for _, test := range []struct {
		name   string
		mutate func(*Producer)
	}{
		{"exact release", nil},
		{"wrong dump release", func(p *Producer) { p.DumpVersion = "11.4.13" }},
		{"wrong restore release", func(p *Producer) { p.RestoreVersion = "11.4.13" }},
		{"Oracle tool", func(p *Producer) { p.DumpTool = "mysqldump" }},
		{"Oracle bundle", func(p *Producer) { p.BundleID = oracleMySQLIntelBundle.id }},
		{"Oracle format", func(p *Producer) { p.Format = MySQLSQL }},
	} {
		t.Run(test.name, func(t *testing.T) {
			producer := Producer{BundleID: pair.BundleID(), DumpTool: pair.DumpTool(), DumpVersion: pair.DumpVersion(),
				RestoreVersion: pair.RestoreVersion(), Format: pair.Format()}
			if test.mutate != nil {
				test.mutate(&producer)
			}
			if acceptsProducer(entry, producer) != (test.mutate == nil) {
				t.Fatal("unexpected MariaDB producer compatibility")
			}
		})
	}
	if _, err := mariaDBArchiveServer(MariaDB, OracleMySQL, server.Version(), ""); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unexpected archive vendor accepted: %v", err)
	}
	if _, err := mariaDBArchiveServer(MariaDB, MariaDBCommunity, server.Version(), "11.4"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unexpected archive FCV accepted: %v", err)
	}
}

func TestFrozenIntelMariaDBPair(t *testing.T) {
	root := os.Getenv("DBCLUTCH_TEST_INTEL_MARIADB_ROOT")
	if root == "" {
		t.Skip("set DBCLUTCH_TEST_INTEL_MARIADB_ROOT to the trusted fixture root")
	}
	server, err := MariaDBServer("11.4.14-MariaDB")
	must(t, err)
	pair, err := Resolve(t.Context(), root, server)
	must(t, err)
	producer := Producer{BundleID: pair.BundleID(), DumpTool: pair.DumpTool(), DumpVersion: pair.DumpVersion(),
		RestoreVersion: pair.RestoreVersion(), Format: pair.Format()}
	restore, err := ResolveMariaDBRestore(t.Context(), root, server.Engine(), server.Vendor(), server.Version(), "", producer)
	must(t, err)
	dumpPath, err := pair.DumpPath(t.Context())
	must(t, err)
	restorePath, err := restore.RestorePath(t.Context())
	must(t, err)
	if dumpPath != filepath.Join(root, "mariadb-11.4", "bin", "mariadb-dump") || restorePath != filepath.Join(root, "mariadb-11.4", "bin", "mariadb") {
		t.Fatal("pinned MariaDB tools resolved outside the expected bundle paths")
	}
}
