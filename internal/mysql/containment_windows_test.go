package mysql

import (
	"bufio"
	"context"
	"io"
	"os/exec"
	"strings"
	"testing"

	"github.com/HumptyDumpty101/dbclutch/internal/nativechild/testfixture"
	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
)

func TestWindowsOracleMySQLContainment(t *testing.T) {
	store, err := postgres.OpenCredentialStore(testfixture.CredentialRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	// The runner checks report per-job credential cleanup directly.
	// Store release is best effort during fixture teardown.
	defer store.Close()
	stage := func(run func(string, string) error) error {
		return store.WithMySQLJob("synthetic credential", []byte("synthetic roots"), func(paths postgres.MySQLCredentialPaths) error {
			return run(paths.Options, paths.Empty)
		})
	}
	testfixture.CheckDump(t, stage, runDump, ErrDump)
	target := windowsRestoreTarget(t)
	testfixture.CheckRestore(t, stage, func(ctx context.Context, cancel context.CancelFunc, command *exec.Cmd, input io.Reader, size int64) (RestoreOutcome, error) {
		return runRestore(ctx, cancel, command, target, input, size)
	}, testfixture.RestoreResults[RestoreOutcome]{Success: RestoreApplied, Partial: RestorePossiblePartial, Native: ErrRestoreNative, Replay: ErrRestoreReplay})
}

func windowsRestoreTarget(t *testing.T) RestoreTarget {
	t.Helper()
	server, err := tooling.OracleMySQLServer("8.4.13", "MySQL Community Server - GPL")
	if err != nil {
		t.Fatal(err)
	}
	state := catalog{
		identity: profiles.MySQLIdentity{Server: server, ServerFingerprint: strings.Repeat("a", 64), Database: "test_target"},
		actor:    "test@192.0.2.10", login: "test@192.0.2.10", comment: "MySQL Community Server - GPL",
		charset: "utf8mb4", collation: "utf8mb4_0900_ai_ci",
	}
	return RestoreTarget{state: state, grants: state.expectedRestoreGrants("`")}
}

func TestWindowsNativeFixtureProcess(t *testing.T) {
	testfixture.Run(func(input *bufio.Reader) error {
		var prefix strings.Builder
		// strings.Builder writes always return a nil error.
		for _, grant := range windowsRestoreTarget(t).grants {
			prefix.WriteString(strings.ReplaceAll(grant, `\`, `\\`))
			prefix.WriteByte('\n')
		}
		return testfixture.Gate(input, 3, prefix.String())
	})
}
