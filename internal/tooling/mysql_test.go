package tooling

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOracleMySQLServer(t *testing.T) {
	for _, test := range []struct {
		name    string
		version string
		comment string
		valid   bool
	}{
		{"stock community", "8.4.13", mysqlCommunity, true},
		{"stock enterprise", "8.4.13-commercial", mysqlEnterprise, true},
		{"first patch", "8.4.0", mysqlCommunity, true},
		{"unknown edition", "8.4.13", "Oracle MySQL", false},
		{"mismatched edition", "8.4.13-commercial", mysqlCommunity, false},
		{"percona", "8.4.13-3", "Percona Server (GPL)", false},
		{"mariadb version", "11.4.9-MariaDB", mysqlCommunity, false},
		{"mariadb comment", "8.4.13", "MariaDB Server", false},
		{"lakehouse proxy version", "8.4.13-Vitess", mysqlCommunity, false},
		{"8.0 series", "8.0.47", mysqlCommunity, false},
		{"future series", "9.0.0", mysqlCommunity, false},
		{"development", "8.4.13-debug", mysqlCommunity, false},
		{"noncanonical patch", "8.4.013", mysqlCommunity, false},
		{"pinned source update is tool-only", "8.4.13.1", mysqlCommunity, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, err := OracleMySQLServer(test.version, test.comment)
			if test.valid {
				if err != nil || server.Engine() != MySQL || server.Vendor() != OracleMySQL || server.Version() != test.version {
					t.Fatalf("unexpected Oracle server: %+v, %v", server, err)
				}
			} else if !errors.Is(err, ErrUnsupported) {
				t.Fatalf("expected unsupported Oracle server: %v", err)
			}
		})
	}
}

func TestMySQLToolCompatibility(t *testing.T) {
	server, err := OracleMySQLServer("8.4.13", mysqlCommunity)
	must(t, err)
	intel := platform{os: "darwin", arch: "amd64"}
	entry, err := selectBundle(server, intel)
	must(t, err)
	pair := Pair{descriptor: entry}
	if pair.DumpTool() != "mysqldump" || pair.DumpVersion() != "8.4.13.1" || pair.RestoreVersion() != "8.4.13.1" ||
		pair.DumpBannerVersion() != "8.4.13" || pair.RestoreBannerVersion() != "8.4.13" || pair.Format() != MySQLSQL ||
		entry.dump.path != "mysql-8.4/bin/mysqldump" || entry.restore.path != "mysql-8.4/bin/mysql" {
		t.Fatal("Oracle tool proof metadata mismatch")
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
		{"exact source release", nil},
		{"banner-only dump", func(p *Producer) { p.DumpVersion = "8.4.13" }},
		{"banner-only restore", func(p *Producer) { p.RestoreVersion = "8.4.13" }},
		{"cross-vendor tool", func(p *Producer) { p.DumpTool = "mariadb-dump" }},
		{"cross-engine bundle", func(p *Producer) { p.BundleID = bundles[0].id }},
		{"cross-engine format", func(p *Producer) { p.Format = PostgreSQLCustom }},
	} {
		t.Run(test.name, func(t *testing.T) {
			producer := Producer{BundleID: pair.BundleID(), DumpTool: pair.DumpTool(), DumpVersion: pair.DumpVersion(),
				RestoreVersion: pair.RestoreVersion(), Format: pair.Format()}
			if test.mutate != nil {
				test.mutate(&producer)
			}
			if acceptsProducer(entry, producer) != (test.mutate == nil) {
				t.Fatal("unexpected Oracle producer compatibility")
			}
		})
	}
	if _, err := mysqlArchiveServer(MySQL, "mariadb", "8.4.13", ""); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unexpected archive vendor accepted: %v", err)
	}
	if _, err := mysqlArchiveServer(MySQL, OracleMySQL, "8.4.13", "8.4"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unexpected archive FCV accepted: %v", err)
	}
}

func TestFrozenIntelMySQLPair(t *testing.T) {
	root := os.Getenv("DBCLUTCH_TEST_INTEL_MYSQL_ROOT")
	if root == "" {
		t.Skip("set DBCLUTCH_TEST_INTEL_MYSQL_ROOT to the trusted fixture root")
	}
	server, err := OracleMySQLServer("8.4.13", mysqlCommunity)
	must(t, err)
	pair, err := Resolve(t.Context(), root, server)
	must(t, err)
	producer := Producer{BundleID: pair.BundleID(), DumpTool: pair.DumpTool(), DumpVersion: pair.DumpVersion(),
		RestoreVersion: pair.RestoreVersion(), Format: pair.Format()}
	restore, err := ResolveMySQLRestore(t.Context(), root, server.Engine(), server.Vendor(), server.Version(), "", producer)
	must(t, err)
	dumpPath, err := pair.DumpPath(t.Context())
	must(t, err)
	restorePath, err := restore.RestorePath(t.Context())
	must(t, err)
	if dumpPath != filepath.Join(root, "mysql-8.4", "bin", "mysqldump") || restorePath != filepath.Join(root, "mysql-8.4", "bin", "mysql") {
		t.Fatal("pinned Oracle tools resolved outside the expected bundle paths")
	}
}
