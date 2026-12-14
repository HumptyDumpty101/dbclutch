package mariadb

import (
	"bufio"
	"context"
	"io"
	"os/exec"
	"testing"

	"github.com/HumptyDumpty101/dbclutch/internal/nativechild/testfixture"
	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
)

func TestWindowsMariaDBContainment(t *testing.T) {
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
	target := RestoreTarget{state: fixtureCatalog(t)}
	testfixture.CheckRestore(t, stage, func(ctx context.Context, cancel context.CancelFunc, command *exec.Cmd, input io.Reader, size int64) (RestoreOutcome, error) {
		return runRestore(ctx, cancel, command, target, input, size)
	}, testfixture.RestoreResults[RestoreOutcome]{Success: RestoreApplied, Partial: RestorePossiblePartial, Native: ErrRestoreNative, Replay: ErrRestoreReplay})
}

func TestWindowsNativeFixtureProcess(_ *testing.T) {
	testfixture.Run(func(input *bufio.Reader) error {
		return testfixture.Gate(input, 2, "")
	})
}
