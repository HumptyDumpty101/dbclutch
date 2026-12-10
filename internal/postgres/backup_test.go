package postgres

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestInputBeforeConnection(t *testing.T) {
	valid := profiles.Endpoint{Host: "127.0.0.1", Port: 5432, Database: "fixture", Username: "backup", TLSMode: profiles.TLSLocalOnly}
	for _, test := range []struct {
		label    string
		change   func(*profiles.Endpoint)
		password string
	}{
		{"URI database", func(endpoint *profiles.Endpoint) { endpoint.Database = "postgresql://ambiguous" }, "synthetic"},
		{"option database", func(endpoint *profiles.Endpoint) { endpoint.Database = "--verbose" }, "synthetic"},
		{"system database", func(endpoint *profiles.Endpoint) { endpoint.Database = "template1" }, "synthetic"},
		{"multi-host", func(endpoint *profiles.Endpoint) { endpoint.Host = "127.0.0.1,127.0.0.2" }, "synthetic"},
		{"invalid port", func(endpoint *profiles.Endpoint) { endpoint.Port = 0 }, "synthetic"},
		{"remote plaintext", func(endpoint *profiles.Endpoint) { endpoint.Host = "192.0.2.1" }, "synthetic"},
		{"empty password", nil, ""},
		{"newline password", nil, "line1\nline2"},
		{"CR password", nil, "line1\rline2"},
		{"null password", nil, "start\x00end"},
	} {
		t.Run(test.label, func(t *testing.T) {
			endpoint := valid
			if test.change != nil {
				test.change(&endpoint)
			}
			_, err := PrepareBackup(t.Context(), t.TempDir(), nil, endpoint, test.password)
			if !errors.Is(err, ErrInput) {
				t.Fatalf("expected rejected input, got %v", err)
			}
		})
	}
}

func TestDumpArgumentsAndEnvironment(t *testing.T) {
	const secret = " password:with\\separators* "
	endpoint := profiles.Endpoint{Host: "backup.example", Port: 6432, Database: "tenant-01", Username: "backup@local", TLSMode: profiles.TLSVerifyFull}
	dir := t.TempDir()
	t.Setenv("PGPASSWORD", secret)
	t.Setenv("PGSERVICE", "inherited")
	t.Setenv("LD_PRELOAD", "untrusted")
	got := dumpArgs(endpoint.Database, "00000004-00000051-1")
	expected := []string{"--format=custom", "--compress=none", "--no-password", "--no-privileges",
		"--lock-wait-timeout=8s", "--snapshot=00000004-00000051-1", "--dbname=tenant-01"}
	if !slices.Equal(got, expected) {
		t.Fatalf("unexpected flags: %q", got)
	}
	env := dumpEnv(dir, endpoint, "192.0.2.10")
	for _, required := range []string{
		"PATH=", "HOME=" + dir, "PGHOST=backup.example", "PGHOSTADDR=192.0.2.10", "PGPORT=6432",
		"PGUSER=backup@local", "PGPASSFILE=" + filepath.Join(dir, "passfile"),
		"PGSSLMODE=verify-full", "PGSSLROOTCERT=" + filepath.Join(dir, "roots.pem"), "PGSSLCERTMODE=disable",
	} {
		if !slices.Contains(env, required) {
			t.Fatalf("missing child setting %q", required)
		}
	}
	joined := strings.Join(append(got, env...), "\n")
	for _, forbidden := range []string{secret, "PGPASSWORD=", "PGSERVICE=", "LD_PRELOAD="} {
		if strings.Contains(joined, forbidden) {
			t.Fatal("child inherited an unapproved secret or setting")
		}
	}
	endpoint.TLSMode = profiles.TLSLocalOnly
	endpoint.Host = "::1"
	env = dumpEnv(dir, endpoint, "::1")
	if !slices.Contains(env, "PGSSLMODE=disable") || slices.ContainsFunc(env, func(entry string) bool { return strings.HasPrefix(entry, "PGSSLROOTCERT=") }) {
		t.Fatal("unexpected loopback-only TLS settings")
	}
}

func TestPassfileEntry(t *testing.T) {
	for _, test := range []struct{ host, password, expected string }{
		{"127.0.0.1", "p:ass\\word", `127.0.0.1:5432:fixture:backup:p\:ass\\word`},
		{"::1", ` 'space" * # `, `\:\:1:5432:fixture:backup: 'space" * # `},
		{"backup.example", "a\\:b", `backup.example:5432:fixture:backup:a\\\:b`},
	} {
		t.Run(test.host, func(t *testing.T) {
			endpoint := profiles.Endpoint{Host: test.host, Port: 5432, Database: "fixture", Username: "backup"}
			if got := passfileEntry(endpoint, test.password); got != test.expected+"\n" {
				t.Fatal("passfile escaping failed")
			}
		})
	}
}

func TestScopeResult(t *testing.T) {
	for _, test := range []struct {
		label, unsupported, readable string
		want                         error
	}{
		{"allowed", "false", "true", nil},
		{"foreign server or extension", "true", "true", ErrScope},
		{"row security or rules", "true", "false", ErrScope},
		{"insufficient read privileges", "false", "false", ErrVisibility},
		{"unverified result", "", "true", ErrVisibility},
	} {
		t.Run(test.label, func(t *testing.T) {
			if err := checkScope([][]byte{[]byte(test.unsupported), []byte(test.readable)}); !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}

func TestScopeQueryOrdinaryReader(t *testing.T) {
	// Supply a disposable PostgreSQL 17 database with supported objects and
	// their read privileges granted to an ordinary login.
	fixture := os.Getenv("DBCLUTCH_TEST_PG_SCOPE_DSN")
	if fixture == "" {
		t.Skip("set DBCLUTCH_TEST_PG_SCOPE_DSN to an ordinary reader in the PostgreSQL 17 fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	conn, err := pgconn.Connect(ctx, fixture)
	if err != nil {
		t.Fatal("cannot connect to the PostgreSQL scope fixture")
	}
	t.Cleanup(func() {
		closeCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := conn.Close(closeCtx); err != nil {
			t.Error("cannot close the PostgreSQL scope fixture connection")
		}
	})
	fixtureInfo, err := queryRow(ctx, conn, `SELECT pg_catalog.current_setting('server_version_num'),
		pg_catalog.current_setting('is_superuser')`, 2)
	if err != nil || !bytes.HasPrefix(fixtureInfo[0], []byte("17")) || string(fixtureInfo[1]) != "off" {
		t.Fatal("scope fixture requires a PostgreSQL 17 server and a non-superuser login")
	}
	if err := beginSnapshot(ctx, conn); err != nil {
		t.Fatalf("cannot start the scope fixture snapshot: %v", err)
	}
	row, err := queryRow(ctx, conn, scopeSQL, 2)
	if err != nil {
		var postgresErr *pgconn.PgError
		if errors.As(err, &postgresErr) {
			t.Fatalf("scope query failed with SQLSTATE %s", postgresErr.Code)
		}
		t.Fatal("scope query could not verify the fixture")
	}
	if err := checkScope(row); err != nil {
		t.Fatalf("scope query rejected the supported fixture: %v", err)
	}
}

func TestSourceIdentity(t *testing.T) {
	server, err := tooling.PostgreSQLServer("170012", "PostgreSQL 17.12 on x86_64")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		label, oid, system, actual, guard, locale string
		allowed                                   bool
	}{
		{"verified", "16384", "484487028664", "fixture", "false", "en_US.utf8", true},
		{"unsigned bit pattern", "16384", "-1", "fixture", "false", "C", true},
		{"different canonical name", "16384", "484487028664", "other", "false", "C", false},
		{"unverified role or readonly replica", "16384", "484487028664", "fixture", "true", "C", false},
		{"zero OID", "0", "484487028664", "fixture", "false", "C", false},
		{"missing control identity", "16384", "", "fixture", "false", "C", false},
		{"invalid locale", "16384", "484487028664", "fixture", "false", "C\n", false},
	} {
		t.Run(test.label, func(t *testing.T) {
			row := [][]byte{[]byte(test.oid), []byte(test.system), []byte(test.actual), []byte("UTF8"), []byte(test.locale), []byte(test.guard)}
			source, identity, err := sourceIdentity(row, "fixture", server)
			if !test.allowed {
				if !errors.Is(err, ErrIdentity) {
					t.Fatalf("expected ambiguous identity to fail, got %v", err)
				}
				return
			}
			if err != nil || len(identity.ClusterFingerprint) != 64 || identity.DatabaseOID != 16384 ||
				source.ServerVersion != "17.12" || source.Database != "fixture" || source.Charset != "UTF8" || source.Collation != test.locale {
				t.Fatal("verified source metadata is incomplete")
			}
			if strings.Contains(fmt.Sprint(source), test.system) {
				t.Fatal("archive source contains private catalog identity")
			}
		})
	}
}

type endpointConn struct {
	net.Conn
	remote net.Addr
}

func (conn endpointConn) RemoteAddr() net.Addr { return conn.remote }

func TestVettedEndpoint(t *testing.T) {
	for _, test := range []struct {
		label, host, addr string
		tls               profiles.TLSMode
		remotePort        int
		want              error
	}{
		{"loopback", "127.0.0.1", "127.0.0.1", profiles.TLSLocalOnly, 5432, nil},
		{"IPv4 mapped", "127.0.0.1", "::ffff:127.0.0.1", profiles.TLSLocalOnly, 5432, nil},
		{"different IP", "127.0.0.1", "127.0.0.2", profiles.TLSLocalOnly, 5432, ErrIdentity},
		{"different port", "127.0.0.1", "127.0.0.1", profiles.TLSLocalOnly, 5433, ErrIdentity},
		{"plain DNS connection under verify-full", "pg.example", "192.0.2.1", profiles.TLSVerifyFull, 5432, ErrTLS},
	} {
		t.Run(test.label, func(t *testing.T) {
			conn := endpointConn{remote: &net.TCPAddr{IP: net.ParseIP(test.addr), Port: test.remotePort}}
			address, _, err := vettedNetwork(conn, profiles.Endpoint{Host: test.host, Port: 5432, TLSMode: test.tls})
			if !errors.Is(err, test.want) || (err == nil && address != "127.0.0.1") {
				t.Fatalf("unexpected endpoint result: %q, %v", address, err)
			}
		})
	}
}

func TestVerifiedRoots(t *testing.T) {
	leaf, rootA, rootB := &x509.Certificate{Raw: []byte("leaf")}, &x509.Certificate{Raw: []byte("root-a")}, &x509.Certificate{Raw: []byte("root-b")}
	got, err := verifiedRoots(tls.ConnectionState{HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{
		{leaf, rootA}, {leaf, rootA}, {leaf, rootB},
	}})
	if err != nil {
		t.Fatal(err)
	}
	first, rest := pem.Decode(got)
	second, rest := pem.Decode(rest)
	if first == nil || second == nil || len(rest) != 0 || !bytes.Equal(first.Bytes, rootA.Raw) || !bytes.Equal(second.Bytes, rootB.Raw) {
		t.Fatal("expected only the distinct trust anchors")
	}
	if _, err := verifiedRoots(tls.ConnectionState{HandshakeComplete: true}); !errors.Is(err, ErrTLS) {
		t.Fatalf("expected absent trust anchors to fail, got %v", err)
	}
}

func TestStreamChild(t *testing.T) {
	for _, test := range []struct {
		mode string
		want error
	}{
		{"success", nil},
		{"exit-error", ErrDump},
		{"sink-error", ErrDump},
		{"cancellation", context.Canceled},
	} {
		t.Run(test.mode, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			})
			credentials, err := OpenCredentialStore(root)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := credentials.Close(); err != nil {
					t.Error(err)
				}
			})
			ctx, stop := context.WithTimeout(t.Context(), 8*time.Second)
			defer stop()
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFixtureChild$")
			var data bytes.Buffer
			var dst io.Writer = &data
			switch test.mode {
			case "sink-error":
				dst = testSink(func(data []byte) (int, error) { return 0, io.ErrClosedPipe })
			case "cancellation":
				dst = testSink(func(data []byte) (int, error) { cancel(); return len(data), nil })
			}
			err = credentials.withJob("synthetic passfile", []byte("synthetic roots"), func(dir string) error {
				cmd.Env = append(dumpEnv(dir, profiles.Endpoint{TLSMode: profiles.TLSVerifyFull}, "192.0.2.10"),
					"DBCLUTCH_FIXTURE_CHILD="+test.mode)
				cmd.Dir = dir
				return streamChild(ctx, cmd, dst)
			})
			if !errors.Is(err, test.want) || cmd.ProcessState == nil {
				t.Fatalf("unexpected child outcome or child not reaped: %v", err)
			}
			if (test.mode == "success" || test.mode == "exit-error") && data.String() != "synthetic stream" {
				t.Fatal("expected the native stdout bytes")
			}
			entries, err := fs.ReadDir(credentials.root.FS(), ".")
			if err != nil || len(entries) != 0 {
				t.Fatalf("native credentials remain after child exit: %d entries, %v", len(entries), err)
			}
		})
	}
}

type testSink func([]byte) (int, error)

func (sink testSink) Write(data []byte) (int, error) { return sink(data) }

func TestFixtureChild(t *testing.T) {
	mode := os.Getenv("DBCLUTCH_FIXTURE_CHILD")
	if mode == "" {
		return
	}
	for variable, want := range map[string]string{"PGPASSFILE": "synthetic passfile", "PGSSLROOTCERT": "synthetic roots"} {
		data, err := os.ReadFile(os.Getenv(variable))
		if err != nil || string(data) != want {
			os.Exit(13)
		}
	}
	if _, err := io.WriteString(os.Stdout, "synthetic stream"); err != nil {
		os.Exit(10)
	}
	switch mode {
	case "success":
		os.Exit(0)
	case "exit-error":
		// A nonzero child exit must invalidate even a fully streamed prefix.
		os.Exit(11)
	default:
		<-time.After(30 * time.Second)
		os.Exit(12)
	}
}
