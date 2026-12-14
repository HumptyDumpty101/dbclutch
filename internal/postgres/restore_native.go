package postgres

import (
	"context"
	"errors"
	"io"
	"os/exec"

	"github.com/HumptyDumpty101/dbclutch/internal/nativechild"
)

type RestoreOutcome int

const (
	RestoreNotStarted RestoreOutcome = iota
	RestoreApplied
	RestoreRolledBack
	RestoreUnknown
)

var (
	ErrRestoreCredentials = errors.New("could not manage private PostgreSQL restore credentials")
	ErrRestoreNative      = errors.New("PostgreSQL restore failed")
	ErrRestoreReplay      = errors.New("could not stream the verified PostgreSQL archive")
)

// Restore rechecks the confirmed target and streams its verified archive into the pinned native tool.
func Restore(ctx context.Context, bundleRoot string, credentials *CredentialStore, request RestoreRequest, password string,
	confirmed RestoreTarget, payload io.Reader) (RestoreOutcome, error) {
	if payload == nil {
		return RestoreNotStarted, ErrRestoreInput
	}
	if credentials == nil {
		return RestoreNotStarted, ErrRestoreCredentials
	}
	// The caller reloads the actual profile under its operation guard. Refuse
	// changed confirmation inputs before dialing even when the live target is empty.
	if !confirmed.matches(request) {
		return RestoreNotStarted, ErrTargetChanged
	}
	pair, err := restorePair(ctx, bundleRoot, request)
	if err != nil {
		return RestoreNotStarted, err
	}
	tool, err := pair.RestorePath(ctx)
	if err != nil {
		return RestoreNotStarted, err
	}
	fresh, roots, err := inspectRestoreTarget(ctx, pair, request, password)
	if err != nil {
		return RestoreNotStarted, err
	}
	if fresh != confirmed {
		return RestoreNotStarted, ErrTargetChanged
	}

	endpoint := fresh.endpoint
	started := false
	var nativeErr error
	cleanupErr := credentials.withJob(passfileEntry(endpoint, password), roots, func(dir string) error {
		// Custody of the database and a stable direct endpoint are required
		// across connections. Pin the vetted IP while libpq verifies the original host.
		command := exec.CommandContext(ctx, tool, restoreArgs(endpoint.Database)...)
		command.Env = append(dumpEnv(dir, endpoint, fresh.address), "PGTARGETSESSIONATTRS=read-write")
		command.Dir = dir
		started, nativeErr = runRestore(ctx, command, payload, int64(request.Manifest.Payload.DecodedBytes))
		return nil
	})
	if cleanupErr != nil {
		cleanupErr = ErrRestoreCredentials
	}
	result := errors.Join(nativeErr, cleanupErr)
	switch {
	case !started:
		return RestoreNotStarted, result
	case nativeErr == nil:
		return RestoreApplied, result
	}
	// The operation context may be cancelled. An independent bounded check
	// is needed before a failure can be reported as leaving a stock target.
	after, _, err := inspectRestoreTarget(context.WithoutCancel(ctx), pair, request, password)
	if err != nil || after != confirmed {
		return RestoreUnknown, result
	}
	return RestoreRolledBack, result
}

func (target RestoreTarget) matches(request RestoreRequest) bool {
	return target.profileID != "" && target.profileID == request.Profile.ID &&
		target.revision == request.Profile.Revision && target.profileAddress == request.Profile.Details.Endpoint &&
		target.manifest == request.Manifest &&
		target.sourceIdentity == request.SourceIdentity
}

func restoreArgs(database string) []string {
	// Leaving out a positional filename makes pg_restore read from stdin.
	return []string{
		"--format=custom", "--single-transaction", "--exit-on-error",
		"--no-owner", "--no-privileges", "--no-tablespaces", "--no-password", "--dbname=" + database,
	}
}

func runRestore(ctx context.Context, command *exec.Cmd, payload io.Reader, size int64) (bool, error) {
	command.WaitDelay = reapDelay
	configureChild(command)
	child, err := nativechild.Prepare(command)
	if err != nil {
		return false, ErrRestoreNative
	}
	defer child.Close()
	// Nil stdout and stderr discard native diagnostics that can contain
	// archive content or connection details.
	stdin, err := command.StdinPipe()
	if err != nil {
		return false, ErrRestoreNative
	}
	if err := child.Start(ctx); err != nil {
		_ = stdin.Close() // Starting failed, so no bytes or result depend on the pipe.
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, ErrRestoreNative
	}
	stop := context.AfterFunc(ctx, func() {
		_ = stdin.Close() // Wake a blocked pipe write on cancellation.
	})
	defer stop()

	copyErr := copyRestoreInput(stdin, payload, size)
	closeErr := stdin.Close()
	if copyErr != nil || closeErr != nil {
		// The stop request is best effort because the replay failure already
		// determines the result unless the context was canceled. The wait
		// below still reaps the exact root.
		_ = child.Cancel()
	}
	waitErr := child.Wait()
	switch {
	case copyErr == nil && closeErr == nil && waitErr == nil:
		return true, nil
	case ctx.Err() != nil:
		return true, ctx.Err()
	case copyErr != nil || closeErr != nil:
		return true, errors.Join(ErrRestoreNative, ErrRestoreReplay)
	default:
		return true, ErrRestoreNative
	}
}

func copyRestoreInput(dst io.Writer, payload io.Reader, size int64) error {
	count, err := io.Copy(dst, io.LimitReader(payload, size))
	if err != nil || count != size {
		return ErrRestoreReplay
	}
	// Force replay's terminal integrity check even when the last data read
	// filled the limit. Extra bytes never reach the native tool.
	var extra [1]byte
	if _, err := io.ReadFull(payload, extra[:]); err != io.EOF {
		return ErrRestoreReplay
	}
	return nil
}
