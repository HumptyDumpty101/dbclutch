package mongodb

import (
	"context"
	"io"
	"os/exec"
	"testing"

	"github.com/HumptyDumpty101/dbclutch/internal/nativechild/testfixture"
	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
)

func TestWindowsMongoDBContainment(t *testing.T) {
	store, err := postgres.OpenCredentialStore(testfixture.CredentialRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	// The runner checks report per-job credential cleanup directly.
	// Store release is best effort during fixture teardown.
	defer store.Close()
	stage := func(run func(string, string) error) error {
		return store.WithMongoDBJob("synthetic credential", []byte("synthetic leaf"), func(paths postgres.MongoDBCredentialPaths) error {
			return run(paths.Config, paths.Empty)
		})
	}
	testfixture.CheckDump(t, stage, runDump, ErrDump)
	testfixture.CheckRestore(t, stage, func(ctx context.Context, _ context.CancelFunc, command *exec.Cmd, input io.Reader, size int64) (RestoreOutcome, error) {
		return runRestore(ctx, command, input, size)
	}, testfixture.RestoreResults[RestoreOutcome]{Success: RestoreApplied, Partial: RestorePossiblePartial, Native: ErrRestoreNative, Replay: ErrRestoreReplay})
}

func TestWindowsNativeFixtureProcess(_ *testing.T) {
	testfixture.Run(nil)
}
