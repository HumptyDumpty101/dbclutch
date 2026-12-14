package postgres

import (
	"context"
	"io"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/HumptyDumpty101/dbclutch/internal/nativechild/testfixture"
)

func TestWindowsPostgreSQLContainment(t *testing.T) {
	store, err := OpenCredentialStore(testfixture.CredentialRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	// The runner checks report per-job credential cleanup directly.
	// Store release is best effort during fixture teardown.
	defer store.Close()
	stage := func(run func(string, string) error) error {
		return store.withJob("synthetic credential", nil, func(dir string) error {
			return run(filepath.Join(dir, passfileName), dir)
		})
	}
	testfixture.CheckDump(t, stage, streamChild, ErrDump)
	testfixture.CheckRestore(t, stage, func(ctx context.Context, _ context.CancelFunc, command *exec.Cmd, input io.Reader, size int64) (bool, error) {
		return runRestore(ctx, command, input, size)
	}, testfixture.RestoreResults[bool]{Success: true, Partial: true, Native: ErrRestoreNative, Replay: ErrRestoreReplay})
}

func TestWindowsNativeFixtureProcess(_ *testing.T) {
	testfixture.Run(nil)
}
