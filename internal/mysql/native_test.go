package mysql

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
)

func TestClientOptions(t *testing.T) {
	got := clientOptions("ordinary_user", ` lead#;"\tail' `)
	want := "[client]\nuser=\"ordinary_user\"\npassword=\" lead#;\\\"\\\\tail' \"\n"
	if got != want || strings.Count(got, "\n") != 3 {
		t.Fatal("option value did not preserve quoting or the line boundary")
	}
}

func TestLayoutClauses(t *testing.T) {
	cases := []struct {
		name, ddl string
		refused   bool
	}{
		{"quoted tokens", "CREATE TABLE `TABLESPACE` (`DATA DIRECTORY` int) COMMENT='INDEX DIRECTORY'", false},
		{"doubled backticks", "CREATE TABLE `ta``ble` (`TABLESPACE` int)", false},
		{"explicit tablespace", "CREATE TABLE `tab` (`id` int) /*!50100 TABLESPACE `remote` */", true},
		{"partition data placement", "CREATE TABLE `tab` (`id` int) PARTITION p0 DATA DIRECTORY = '/fixture'", true},
		{"secondary engine", "CREATE TABLE `tab` (`id` int) SECONDARY_ENGINE=OTHER", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := layoutClauses.MatchString(quotedDDLValue.ReplaceAllString(tc.ddl, "''")); got != tc.refused {
				t.Fatalf("classification = %t, want %t", got, tc.refused)
			}
		})
	}
}

func TestRestoreNativeControl(t *testing.T) {
	server, err := tooling.OracleMySQLServer("8.4.13", "MySQL Community Server - GPL")
	if err != nil {
		t.Fatal(err)
	}
	state := catalog{
		identity: profiles.MySQLIdentity{Server: server, ServerFingerprint: strings.Repeat("a", 64), Database: "test_target"},
		actor:    "test@192.0.2.10", login: "test@192.0.2.10", comment: "MySQL Community Server - GPL",
		charset: "utf8mb4", collation: "utf8mb4_0900_ai_ci",
	}
	target := RestoreTarget{state: state, grants: state.expectedRestoreGrants("`")}
	cases := []struct {
		mode    string
		input   string
		want    RestoreOutcome
		wantErr error
	}{
		{"success", "archive", RestoreApplied, nil},
		{"crlf", "archive", RestoreApplied, nil},
		{"refused", "archive", RestoreNotStarted, ErrTargetChanged},
		{"oversized-frame", "archive", RestoreNotStarted, ErrTargetChanged},
		{"extra-schema-grant", "archive", RestoreNotStarted, ErrTargetChanged},
		{"role-grant", "archive", RestoreNotStarted, ErrTargetChanged},
		{"grant-option", "archive", RestoreNotStarted, ErrTargetChanged},
		{"wildcard-grant", "archive", RestoreNotStarted, ErrTargetChanged},
		{"missing-grants", "archive", RestoreNotStarted, ErrTargetChanged},
		{"missing-nonce", "archive", RestoreNotStarted, ErrTargetChanged},
		{"failed-after-ack", "archive", RestorePossiblePartial, ErrRestoreNative},
		{"truncated-replay", "ar", RestorePossiblePartial, ErrRestoreReplay},
		{"long-replay", "archive-extra", RestorePossiblePartial, ErrRestoreReplay},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			ctx, timeout := context.WithTimeout(t.Context(), 5*time.Second)
			defer timeout()
			childCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			command := exec.CommandContext(childCtx, os.Args[0], "-test.run=^TestRestoreFixtureProcess$")
			command.Env = []string{"DBCLUTCH_TEST_MYSQL_RESTORE=" + tc.mode}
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

func TestRestoreFixtureProcess(t *testing.T) {
	mode := os.Getenv("DBCLUTCH_TEST_MYSQL_RESTORE")
	if mode == "" {
		return
	}
	var sql bytes.Buffer
	var b [1]byte
	lines := 0
	for {
		if _, err := io.ReadFull(os.Stdin, b[:]); err != nil || sql.Len() > 8192 {
			os.Exit(1)
		}
		if b[0] == '\n' {
			lines++
		}
		if lines == 3 {
			break
		}
		sql.WriteByte(b[0])
	}
	marker := regexp.MustCompile(`,0x([a-f0-9]{64}),'refused'\);$`).FindStringSubmatch(sql.String())
	if len(marker) != 2 || !strings.HasPrefix(sql.String(), "SET SESSION sql_quote_show_create = 1;\nSHOW GRANTS;\nSELECT IF(") ||
		!strings.Contains(sql.String(), "BINARY CURRENT_USER()") || !strings.Contains(sql.String(), "COUNT(User) FROM mysql.user") ||
		!strings.Contains(sql.String(), "AND BINARY DATABASE()") {
		os.Exit(2)
	}
	value, err := hex.DecodeString(marker[1])
	if err != nil {
		os.Exit(3)
	}
	grants := []string{
		"GRANT USAGE ON *.* TO `test`@`192.0.2.10`",
		"GRANT SHOW_ROUTINE ON *.* TO `test`@`192.0.2.10`",
		"GRANT SELECT, INSERT, CREATE, REFERENCES, SHOW VIEW, EVENT, TRIGGER ON `test\\\\_target`.* TO `test`@`192.0.2.10`",
		"GRANT SELECT (`Db`, `Host`, `User`) ON `mysql`.`db` TO `test`@`192.0.2.10`",
		"GRANT SELECT (`User`) ON `mysql`.`user` TO `test`@`192.0.2.10`",
	}
	end := "\n"
	switch mode {
	case "crlf":
		end = "\r\n"
	case "oversized-frame":
		value = []byte(strings.Repeat("x", 256))
	case "refused":
		value = []byte("refused")
	case "extra-schema-grant":
		grants = append(grants, "GRANT INSERT ON `other`.* TO `test`@`192.0.2.10`")
	case "role-grant":
		grants = append(grants, "GRANT `fixture_role`@`%` TO `test`@`192.0.2.10`")
	case "grant-option":
		grants[3] += " WITH GRANT OPTION"
	case "wildcard-grant":
		grants[2] = strings.ReplaceAll(grants[2], `\\`, "")
	case "missing-grants":
		grants = nil
	case "missing-nonce":
		value = nil
	}
	if _, err := io.WriteString(os.Stdout, strings.Join(append(grants, string(value)), end)+end); err != nil {
		os.Exit(4)
	}
	payload, err := io.ReadAll(os.Stdin)
	if err != nil || mode == "failed-after-ack" || string(payload) != "archive" {
		os.Exit(5)
	}
	os.Exit(0)
}
