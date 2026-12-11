package mariadb

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
)

func fixtureCatalog(t *testing.T) catalog {
	t.Helper()
	server, err := tooling.MariaDBServer("11.4.14-MariaDB")
	if err != nil {
		t.Fatal(err)
	}
	return catalog{
		identity:    profiles.MariaDBIdentity{Server: server, ServerFingerprint: strings.Repeat("a", 64), Database: "test_target"},
		actorDigest: fingerprint("test@%"), loginDigest: fingerprint("test@192.0.2.10"),
		comment: "MariaDB Server", charset: "utf8mb4", collation: "utf8mb4_unicode_ci",
		leafFingerprint: strings.Repeat("b", 64),
	}
}

func TestNativeOptions(t *testing.T) {
	if got := clientOptions("ordinary_user", ` lead#;"\tail' `); got != "[client]\nuser=\"ordinary_user\"\npassword=\" lead#;\\\"\\\\tail' \"\n" {
		t.Fatal("option value did not preserve quoting or the line boundary")
	}
	for _, tc := range []struct {
		name  string
		flags []string
	}{
		{"dump", []string{"--single-transaction"}},
		{"restore", restoreArgs("test_target")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const bundle = "/trusted/tools/mariadb"
			leaf := fixtureCatalog(t).leafFingerprint
			paths := postgres.MySQLCredentialPaths{Directory: "/private", Options: "/private/client.cnf", Roots: "/private/ca.pem", Empty: "/private/empty"}
			endpoint := profiles.Endpoint{Host: " LOCALHOST ", Port: 3306}
			command := nativeCommand(t.Context(), bundle, paths, endpoint, leaf, tc.flags)
			if command.Path != bundle || command.Dir != paths.Empty || command.Args[1] != "--defaults-file="+paths.Options {
				t.Fatal("native executable or configuration isolation is incorrect")
			}
			for _, arg := range []string{"--ssl-ca=" + paths.Roots, "--ssl-verify-server-cert", "--ssl-fp=" + leaf, "--protocol=TCP", "--host=localhost", "--plugin-dir=" + paths.Empty} {
				if !slices.Contains(command.Args, arg) {
					t.Errorf("native arguments lack %q", arg)
				}
			}
		})
	}
}

func TestRestoreSandboxArguments(t *testing.T) {
	args := restoreArgs("selected")
	for _, flag := range []string{"--batch", "--binary-mode", "--sandbox", "--local-infile=0", "--skip-reconnect", "--skip-force", "--database=selected"} {
		if !slices.Contains(args, flag) {
			t.Errorf("restore missing %q", flag)
		}
	}
}

func TestDumpGuard(t *testing.T) {
	state := fixtureCatalog(t)
	// An all-underscore schema maximizes the encoded literal grant key.
	state.identity.Database = strings.Repeat("_", 64)
	state.identity.LowerCaseTableNames = 2
	flags, err := dumpArgs(state)
	if err != nil || !strings.HasPrefix(flags[0], "--init-command=SET @dbc_source_verified=IF(") ||
		!strings.HasSuffix(flags[0], ",1,(SELECT 1 UNION ALL SELECT 2))") {
		t.Fatal("dump does not use the proven bounded MariaDB SET guard")
	}
	if len(strings.TrimPrefix(flags[0], "--init-command=")) > maxInitBytes || flags[len(flags)-1] != state.identity.Database {
		t.Fatal("the guard exceeded the native limit or the database was not bound")
	}
	for _, flag := range []string{"--single-transaction", "--skip-add-drop-table", "--skip-lock-tables", "--skip-triggers"} {
		if !slices.Contains(flags, flag) {
			t.Errorf("dump missing %q", flag)
		}
	}
}

func TestRestoreNativeControl(t *testing.T) {
	target := RestoreTarget{state: fixtureCatalog(t)}
	cases := []struct {
		mode    string
		input   string
		want    RestoreOutcome
		wantErr error
	}{
		{"success", "archive", RestoreApplied, nil},
		{"crlf", "archive", RestoreApplied, nil},
		{"refused", "archive", RestoreNotStarted, ErrTargetChanged},
		{"public-grant", "archive", RestoreNotStarted, ErrTargetChanged},
		{"missing-marker", "archive", RestoreNotStarted, ErrTargetChanged},
		{"failed-after-ack", "archive", RestorePossiblePartial, ErrRestoreNative},
		{"truncated-replay", "ar", RestorePossiblePartial, ErrRestoreReplay},
		{"long-replay", "archive-extra", RestorePossiblePartial, ErrRestoreReplay},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			ctx, timeout := context.WithTimeout(t.Context(), 8*time.Second)
			defer timeout()
			childCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			command := exec.CommandContext(childCtx, os.Args[0], "-test.run=^TestRestoreFixtureProcess$")
			command.Env = []string{"DBCLUTCH_TEST_MARIADB_RESTORE=" + tc.mode}
			command.WaitDelay = reapDelay
			payload := strings.NewReader(tc.input)
			outcome, err := runRestore(ctx, cancel, command, target, payload, int64(len("archive")))
			if outcome != tc.want || !errors.Is(err, tc.wantErr) || command.ProcessState == nil {
				t.Fatalf("restore outcome %d, reaped=%t, error %v", outcome, command.ProcessState != nil, err)
			}
			if outcome == RestoreNotStarted && payload.Len() != len(tc.input) {
				t.Fatal("read payload before the native session was approved")
			}
		})
	}
}

func TestRestoreCancellationAfterApproval(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	childCtx, stopChild := context.WithCancel(ctx)
	defer stopChild()
	command := exec.CommandContext(childCtx, os.Args[0], "-test.run=^TestRestoreFixtureProcess$")
	command.Env = []string{"DBCLUTCH_TEST_MARIADB_RESTORE=success"}
	command.WaitDelay = reapDelay
	payload := cancelOnRead{cancel: cancel}
	state := RestoreTarget{state: fixtureCatalog(t)}
	outcome, err := runRestore(ctx, stopChild, command, state, payload, int64(len("archive")))
	if outcome != RestorePossiblePartial || !errors.Is(err, context.Canceled) || command.ProcessState == nil {
		t.Fatalf("cancellation outcome %d, reaped=%t, error %v", outcome, command.ProcessState != nil, err)
	}
}

type cancelOnRead struct{ cancel context.CancelFunc }

func (payload cancelOnRead) Read([]byte) (int, error) {
	payload.cancel()
	return 0, context.Canceled
}

func TestRestoreFixtureProcess(_ *testing.T) {
	mode := os.Getenv("DBCLUTCH_TEST_MARIADB_RESTORE")
	if mode == "" {
		return
	}
	input := bufio.NewReaderSize(os.Stdin, 8192)
	public, err := input.ReadString('\n')
	if err != nil || public != "SHOW GRANTS FOR PUBLIC;\n" {
		os.Exit(1)
	}
	query, err := input.ReadString(';')
	if err != nil || len(query) > 8192 || !strings.HasPrefix(query, "SELECT IF(") ||
		!strings.Contains(query, "SHA2(CURRENT_USER(),256)") || !strings.Contains(query, "AND BINARY DATABASE()") {
		os.Exit(2)
	}
	marker := regexp.MustCompile(`,0x([a-f0-9]{64}),'refused'\);$`).FindStringSubmatch(query)
	if len(marker) != 2 {
		os.Exit(3)
	}
	value, err := hex.DecodeString(marker[1])
	if err != nil {
		os.Exit(4)
	}
	end := "\n"
	switch mode {
	case "crlf":
		end = "\r\n"
	case "refused":
		value = []byte("refused")
	case "missing-marker":
		os.Exit(0)
	case "public-grant":
		value = append([]byte("GRANT SELECT ON `other`.* TO PUBLIC\n"), value...)
	}
	if _, err := io.WriteString(os.Stdout, string(value)+end); err != nil {
		os.Exit(5)
	}
	payload, err := io.ReadAll(input)
	if err != nil || mode == "failed-after-ack" || string(payload) != "\narchive" {
		os.Exit(6)
	}
	os.Exit(0)
}

func TestPortableDDL(t *testing.T) {
	for _, tc := range []struct {
		ddl  string
		want bool
	}{
		{"CREATE TABLE `ta``ble` (`TABLESPACE` int) COMMENT='INDEX DIRECTORY'", true},
		{"CREATE TABLE `tab` (`id` int) /*!50100 TABLESPACE `other` */", false},
		{"CREATE TABLE `tab` (`id` int) PARTITION p0 DATA DIRECTORY = '/fixture'", false},
		{"CREATE TABLE `tab` (`id` int) ENCRYPTED=YES", false},
		{"CREATE TABLE `tab` (`id` int) PAGE_COMPRESSED=1", false},
	} {
		if got := portableDDL(tc.ddl); got != tc.want {
			t.Errorf("portableDDL(%q) = %t, want %t", tc.ddl, got, tc.want)
		}
	}
}
