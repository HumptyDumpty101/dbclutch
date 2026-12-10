package tooling

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPostgreSQLServer(t *testing.T) {
	for _, test := range []struct {
		label  string
		number string
		banner string
		exact  string
	}{
		{"proof patch", "170012", "PostgreSQL 17.12 (Debian 17.12-1) on x86_64", "17.12"},
		{"different patch", "170019", "PostgreSQL 17.19 on aarch64", "17.19"},
		{"major baseline", "170000", "PostgreSQL 17.0 on x86_64", "17.0"},
		{"older major", "160008", "PostgreSQL 16.8 on x86_64", ""},
		{"future major", "180002", "PostgreSQL 18.2 on x86_64", ""},
		{"vendor", "170012", "MariaDB 17.12 on x86_64", ""},
		{"inconsistent", "170012", "PostgreSQL 17.13 on x86_64", ""},
		{"development release", "170012", "PostgreSQL 17.12beta2 on x86_64", ""},
		{"malformed", "+170012", "PostgreSQL 17.12 on x86_64", ""},
	} {
		t.Run(test.label, func(t *testing.T) {
			server, err := PostgreSQLServer(test.number, test.banner)
			if test.exact == "" {
				if !errors.Is(err, ErrUnsupported) {
					t.Fatalf("expected unsupported version, got %v", err)
				}
				return
			}
			if err != nil || server.Version() != test.exact || server.Engine() != PostgreSQL || server.Vendor() != PostgreSQLCommunity {
				t.Fatalf("unexpected selection: %+v, %v", server, err)
			}
		})
	}
}

func TestSelectBundle(t *testing.T) {
	proof := platform{os: "darwin", arch: "amd64"}
	for _, test := range []struct {
		label   string
		engine  Engine
		vendor  Vendor
		family  ServerFamily
		fcv     string
		native  platform
		allowed bool
	}{
		{"proof", PostgreSQL, PostgreSQLCommunity, PostgreSQL17, "", proof, true},
		{"arm64", PostgreSQL, PostgreSQLCommunity, PostgreSQL17, "", platform{os: "darwin", arch: "arm64"}, false},
		{"windows", PostgreSQL, PostgreSQLCommunity, PostgreSQL17, "", platform{os: "windows", arch: "amd64"}, false},
		{"linux", PostgreSQL, PostgreSQLCommunity, PostgreSQL17, "", platform{os: "linux", arch: "amd64"}, false},
		{"vendor mismatch", PostgreSQL, "unverified", PostgreSQL17, "", proof, false},
		{"engine mismatch", "unverified", PostgreSQLCommunity, PostgreSQL17, "", proof, false},
		{"family mismatch", PostgreSQL, PostgreSQLCommunity, "postgresql-18", "", proof, false},
		{"unexpected fcv", PostgreSQL, PostgreSQLCommunity, PostgreSQL17, "17.0", proof, false},
	} {
		t.Run(test.label, func(t *testing.T) {
			entry, err := selectBundle(Server{engine: test.engine, vendor: test.vendor, family: test.family, fcv: test.fcv}, test.native)
			if !test.allowed {
				if !errors.Is(err, ErrUnsupported) {
					t.Fatalf("expected unsupported tuple, got %v", err)
				}
				return
			}
			if err != nil || entry.dump.version != "17.12" || entry.restore.version != "17.12" || entry.format != PostgreSQLCustom {
				t.Fatalf("unexpected bundle: %+v, %v", entry, err)
			}
		})
	}
}

func TestExecutableVerification(t *testing.T) {
	for _, test := range []struct {
		label   string
		change  func(*testing.T, string, *Pair)
		allowed bool
	}{
		{"verified", nil, true},
		{"relative root", func(t *testing.T, root string, pair *Pair) { pair.root = "bin" }, false},
		{"noncanonical root", func(t *testing.T, root string, pair *Pair) { pair.root += string(filepath.Separator) + "." }, false},
		{"symlink root", func(t *testing.T, root string, pair *Pair) {
			link := filepath.Join(root, "redirect")
			must(t, os.Symlink(root, link))
			pair.root = link
		}, false},
		{"symlink directory", func(t *testing.T, root string, pair *Pair) {
			bin := filepath.Join(root, "bin")
			must(t, os.Rename(bin, bin+"-real"))
			must(t, os.Symlink(bin+"-real", bin))
		}, false},
		{"symlink file", func(t *testing.T, root string, pair *Pair) {
			dump := filepath.Join(root, "bin", "pg_dump")
			must(t, os.Rename(dump, dump+"-real"))
			must(t, os.Symlink(dump+"-real", dump))
		}, false},
		{"writable directory", func(t *testing.T, root string, pair *Pair) {
			must(t, os.Chmod(filepath.Join(root, "bin"), 0o777))
		}, false},
		{"writable executable", func(t *testing.T, root string, pair *Pair) {
			must(t, os.Chmod(filepath.Join(root, "bin", "pg_dump"), 0o777))
		}, false},
		{"nonexecutable file", func(t *testing.T, root string, pair *Pair) {
			must(t, os.Chmod(filepath.Join(root, "bin", "pg_dump"), 0o600))
		}, false},
		{"missing pg_restore", func(t *testing.T, root string, pair *Pair) {
			must(t, os.Remove(filepath.Join(root, "bin", "pg_restore")))
		}, false},
		{"modified bytes", func(t *testing.T, root string, pair *Pair) {
			must(t, os.WriteFile(filepath.Join(root, "bin", "pg_dump"), []byte("bbbb"), 0o700))
		}, false},
		{"oversized bytes", func(t *testing.T, root string, pair *Pair) {
			must(t, os.WriteFile(filepath.Join(root, "bin", "pg_dump"), []byte("aaaaa"), 0o700))
		}, false},
	} {
		t.Run(test.label, func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("POSIX executable modes")
			}
			pair := testPair(t)
			if test.change != nil {
				test.change(t, pair.root, &pair)
			}
			err := pair.verify(t.Context(), pair.descriptor.dump, pair.descriptor.restore)
			if (test.allowed && err != nil) || (!test.allowed && !errors.Is(err, ErrUnverified)) {
				t.Fatalf("verification result: %v", err)
			}
		})
	}
}

func TestDumpPathRechecksBytesAndCancellation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX executable modes")
	}
	pair := testPair(t)
	path, err := pair.DumpPath(t.Context())
	if err != nil || path != filepath.Join(pair.root, "bin", "pg_dump") {
		t.Fatalf("expected absolute pinned dump path, got %v", err)
	}
	must(t, os.WriteFile(path, []byte("bbbb"), 0o700))
	if _, err := pair.DumpPath(t.Context()); !errors.Is(err, ErrUnverified) {
		t.Fatalf("expected fresh byte validation, got %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := pair.DumpPath(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

func TestPostgreSQLArchiveServer(t *testing.T) {
	for _, test := range []struct {
		label   string
		engine  Engine
		vendor  Vendor
		version string
		fcv     string
		allowed bool
	}{
		{"same major", PostgreSQL, PostgreSQLCommunity, "17.4", "", true},
		{"zero patch", PostgreSQL, PostgreSQLCommunity, "17.0", "", true},
		{"wrong engine", "mysql", PostgreSQLCommunity, "17.4", "", false},
		{"wrong vendor", PostgreSQL, "other", "17.4", "", false},
		{"wrong family", PostgreSQL, PostgreSQLCommunity, "16.4", "", false},
		{"unexpected FCV", PostgreSQL, PostgreSQLCommunity, "17.4", "17.0", false},
		{"noncanonical patch", PostgreSQL, PostgreSQLCommunity, "17.04", "", false},
		{"development build", PostgreSQL, PostgreSQLCommunity, "17.4beta2", "", false},
	} {
		t.Run(test.label, func(t *testing.T) {
			server, err := postgreSQLArchiveServer(test.engine, test.vendor, test.version, test.fcv)
			if test.allowed && (err != nil || server.family != PostgreSQL17 || server.Version() != test.version) {
				t.Fatalf("expected accepted archive patch, got %v", err)
			}
			if !test.allowed && !errors.Is(err, ErrUnsupported) {
				t.Fatalf("expected unsupported archive server, got %v", err)
			}
		})
	}
}

func TestRestoreProducerCompatibility(t *testing.T) {
	target := bundles[0]
	for _, test := range []struct {
		label  string
		change func(*Producer)
	}{
		{"exact registration", nil},
		{"unknown bundle", func(producer *Producer) { producer.BundleID = "unregistered" }},
		{"wrong dump tool", func(producer *Producer) { producer.DumpTool = "pg_restore" }},
		{"wrong dump patch", func(producer *Producer) { producer.DumpVersion = "17.11" }},
		{"wrong restore patch", func(producer *Producer) { producer.RestoreVersion = "17.11" }},
		{"wrong format", func(producer *Producer) { producer.Format = "pg-plain" }},
	} {
		t.Run(test.label, func(t *testing.T) {
			producer := Producer{
				BundleID: target.id, DumpTool: target.dump.name, DumpVersion: target.dump.version,
				RestoreVersion: target.restore.version, Format: target.format,
			}
			if test.change != nil {
				test.change(&producer)
			}
			if acceptsProducer(target, producer) != (test.change == nil) {
				t.Fatal("unexpected producer compatibility")
			}
		})
	}
}

func TestRestorePathRechecksBytes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX executable modes")
	}
	pair := testPair(t)
	path, err := pair.RestorePath(t.Context())
	if err != nil || path != filepath.Join(pair.root, "bin", "pg_restore") {
		t.Fatalf("expected absolute pinned restore path, got %v", err)
	}
	must(t, os.WriteFile(path, []byte("bbbb"), 0o700))
	if _, err := pair.RestorePath(t.Context()); !errors.Is(err, ErrUnverified) {
		t.Fatalf("expected fresh byte validation, got %v", err)
	}
}

func TestFrozenIntelPair(t *testing.T) {
	root := os.Getenv("DBCLUTCH_TEST_INTEL_BUNDLE")
	if root == "" {
		t.Skip("set DBCLUTCH_TEST_INTEL_BUNDLE to the frozen Intel fixture")
	}
	server, err := PostgreSQLServer("170012", "PostgreSQL 17.12 on x86_64")
	must(t, err)
	pair, err := Resolve(t.Context(), root, server)
	must(t, err)
	if pair.DumpVersion() != "17.12" || pair.RestoreVersion() != "17.12" {
		t.Fatal("unexpected verified version")
	}
	_, err = pair.DumpPath(t.Context())
	must(t, err)
}

func testPair(t *testing.T) Pair {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	must(t, os.Mkdir(filepath.Join(root, "bin"), 0o700))
	tools := make([]executable, 0, 2)
	for _, name := range []string{"pg_dump", "pg_restore"} {
		relative := "bin/" + name
		data := []byte("aaaa")
		must(t, os.WriteFile(nativePath(root, relative), data, 0o700))
		digest := sha256.Sum256(data)
		tools = append(tools, executable{path: relative, digest: hex.EncodeToString(digest[:]), size: int64(len(data))})
	}
	return Pair{root: root, descriptor: bundle{id: "test", dump: tools[0], restore: tools[1]}}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
