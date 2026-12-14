package mysql

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os/exec"
	"strings"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/nativechild"
	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"
)

type RestoreOutcome int

const (
	RestoreNotStarted RestoreOutcome = iota
	RestoreApplied
	RestorePossiblePartial
)

var (
	ErrRestoreInput             = errors.New("invalid Oracle MySQL restore input")
	ErrTargetSource             = errors.New("the Oracle MySQL target is the backup source")
	ErrTargetLocale             = errors.New("the Oracle MySQL target charset, collation, or identifier case behavior is incompatible")
	ErrTargetNotEmpty           = errors.New("the Oracle MySQL target must be empty")
	ErrTargetReadOnly           = errors.New("the Oracle MySQL target is read-only")
	ErrTargetChanged            = errors.New("the confirmed Oracle MySQL target changed or could not be verified on the native session")
	ErrRestoreCredentials       = errors.New("could not manage private Oracle MySQL restore credentials")
	ErrRestoreCredentialCleanup = errors.New("could not clear private Oracle MySQL restore credentials")
	ErrRestoreNative            = errors.New("Oracle MySQL restore failed")
	ErrRestoreReplay            = errors.New("could not stream the verified Oracle MySQL archive")
)

type RestoreRequest struct {
	Profile        profiles.Profile
	Manifest       archive.Manifest
	SourceIdentity Identity
}

type RestoreTarget struct {
	request RestoreRequest
	state   catalog
	grants  restoreGrants
}

func (target RestoreTarget) ServerVersion() string { return target.state.identity.Server.Version() }

// InspectRestoreTarget checks eligibility for an app archive and its backup-time identity.
func InspectRestoreTarget(ctx context.Context, bundleRoot string, request RestoreRequest, password string) (RestoreTarget, error) {
	pair, err := restorePair(ctx, bundleRoot, request)
	if err != nil {
		return RestoreTarget{}, err
	}
	if _, err := pair.RestorePath(ctx); err != nil {
		return RestoreTarget{}, err
	}
	return inspectRestoreTarget(ctx, pair, request, password)
}

func restorePair(ctx context.Context, bundleRoot string, request RestoreRequest) (tooling.Pair, error) {
	if err := ctx.Err(); err != nil {
		return tooling.Pair{}, err
	}
	profile, manifest := request.Profile, request.Manifest
	if !validID(profile.ID) || profile.Revision <= 0 || profile.Revision > math.MaxInt32 ||
		!validID(manifest.SourceProfileID) || !validID(manifest.ArchiveID) ||
		manifest.Payload.DecodedBytes == 0 || manifest.Payload.DecodedBytes > math.MaxInt64 {
		return tooling.Pair{}, ErrRestoreInput
	}
	if profile.ID == manifest.SourceProfileID {
		return tooling.Pair{}, ErrTargetSource
	}
	if profile.Engine != profiles.EngineMySQL || profile.Vendor != profiles.VendorOracle {
		return tooling.Pair{}, tooling.ErrUnsupported
	}
	source, producer := manifest.Source, manifest.Producer
	if !namePattern.MatchString(source.Database) || !request.SourceIdentity.valid() {
		return tooling.Pair{}, ErrRestoreInput
	}
	if !localePattern.MatchString(source.Charset) || !localePattern.MatchString(source.Collation) {
		return tooling.Pair{}, ErrTargetLocale
	}
	return tooling.ResolveMySQLRestore(ctx, bundleRoot, tooling.Engine(source.Engine), tooling.Vendor(source.Vendor),
		source.ServerVersion, source.FCV, tooling.Producer{
			BundleID: producer.BundleID, DumpTool: producer.DumpTool, DumpVersion: producer.DumpVersion,
			RestoreVersion: producer.RestoreVersion, Format: tooling.Format(producer.FormatID),
		})
}

func validID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id.String() == value && id.Version() == 4 && id.Variant() == uuid.RFC4122
}

func (identity Identity) valid() bool {
	const fingerprintSize = 32
	digest, err := hex.DecodeString(identity.ServerFingerprint)
	return err == nil && len(digest) == fingerprintSize && [fingerprintSize]byte(digest) != [fingerprintSize]byte{} &&
		hex.EncodeToString(digest) == identity.ServerFingerprint &&
		identity.LowerCaseTableNames >= 0 && identity.LowerCaseTableNames <= 2
}

func inspectRestoreTarget(ctx context.Context, pair tooling.Pair, request RestoreRequest, password string) (RestoreTarget, error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	endpoint := request.Profile.Details.Endpoint
	db, conn, err := connect(ctx, endpoint, password)
	if err != nil {
		return RestoreTarget{}, err
	}
	defer closeSession(db, conn)
	state, err := inspectCatalog(ctx, conn, endpoint, true)
	if err != nil {
		return RestoreTarget{}, err
	}
	if !pair.SupportsServer(state.identity.Server) {
		return RestoreTarget{}, tooling.ErrUnsupported
	}
	source, live := request.Manifest.Source, state.identity
	sameDatabase := live.Database == source.Database
	if live.LowerCaseTableNames != 0 {
		sameDatabase = strings.EqualFold(live.Database, source.Database)
	}
	if live.ServerFingerprint == request.SourceIdentity.ServerFingerprint && sameDatabase {
		return RestoreTarget{}, ErrTargetSource
	}
	if live.LowerCaseTableNames != request.SourceIdentity.LowerCaseTableNames ||
		state.charset != source.Charset || state.collation != source.Collation {
		return RestoreTarget{}, ErrTargetLocale
	}
	grants, err := verifyRestoreGrants(ctx, conn, state)
	if err != nil {
		return RestoreTarget{}, err
	}
	if err := verifyGrants(ctx, conn, state, true); err != nil {
		return RestoreTarget{}, err
	}
	var empty, readWrite bool
	if err := conn.QueryRowContext(ctx, "SELECT ("+state.scope(true)+"), ("+writable+")").Scan(&empty, &readWrite); err != nil {
		return RestoreTarget{}, safeError(ctx, err, ErrVisibility)
	}
	if !empty {
		return RestoreTarget{}, ErrTargetNotEmpty
	}
	if !readWrite {
		return RestoreTarget{}, ErrTargetReadOnly
	}
	return RestoreTarget{request: request, state: state, grants: grants}, nil
}

// Restore repeats the confirmed checks on the same non-reconnecting session that receives the archive.
func Restore(ctx context.Context, bundleRoot string, credentials *postgres.CredentialStore, request RestoreRequest, password string,
	confirmed RestoreTarget, payload io.Reader) (RestoreOutcome, error) {
	if payload == nil {
		return RestoreNotStarted, ErrRestoreInput
	}
	if credentials == nil {
		return RestoreNotStarted, ErrRestoreCredentials
	}
	if request != confirmed.request {
		return RestoreNotStarted, ErrTargetChanged
	}
	pair, err := restorePair(ctx, bundleRoot, request)
	if err != nil {
		return RestoreNotStarted, err
	}
	fresh, err := inspectRestoreTarget(ctx, pair, request, password)
	if err != nil {
		return RestoreNotStarted, err
	}
	if fresh != confirmed {
		return RestoreNotStarted, ErrTargetChanged
	}

	endpoint := request.Profile.Details.Endpoint
	outcome := RestoreNotStarted
	var nativeErr error
	staged := false
	cleanupErr := credentials.WithMySQLJob(clientOptions(endpoint.Username, password), []byte(endpoint.CAPEM), func(paths postgres.MySQLCredentialPaths) error {
		staged = true
		tool, err := pair.RestorePath(ctx)
		if err != nil {
			nativeErr = err
			return nil
		}
		childCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		command := nativeCommand(childCtx, tool, paths, endpoint, restoreArgs(fresh.state.identity.Database))
		outcome, nativeErr = runRestore(ctx, cancel, command, fresh, payload, int64(request.Manifest.Payload.DecodedBytes))
		return nil
	})
	switch {
	case cleanupErr != nil && staged:
		// The callback returns nil so a staging error after it ran is cleanup.
		cleanupErr = ErrRestoreCredentialCleanup
	case cleanupErr != nil:
		cleanupErr = ErrRestoreCredentials
	}
	return outcome, errors.Join(nativeErr, cleanupErr)
}

func restoreArgs(database string) []string {
	return []string{
		"--batch", "--binary-mode", "--unbuffered", "--quick", "--skip-raw", "--skip-reconnect", "--system-command=OFF",
		"--local-infile=0", "--load-data-local-dir=", "--skip-column-names", "--connect-timeout=8", "--database=" + database,
	}
}

func runRestore(ctx context.Context, cancel context.CancelFunc, command *exec.Cmd, target RestoreTarget, payload io.Reader, size int64) (RestoreOutcome, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return RestoreNotStarted, ErrRestoreNative
	}
	want := hex.EncodeToString(nonce[:])
	query := quoteGrantIdentifiers + ";\n" + showRestoreGrants + ";\nSELECT IF(" + target.state.gate(true) + "," + sqlHex(want) + ",'refused');\n"
	frame := newControlFrame(target.grants, want)
	command.Stdout = frame
	child, err := nativechild.Prepare(command)
	if err != nil {
		return RestoreNotStarted, safeError(ctx, err, ErrRestoreNative)
	}
	defer child.Close()
	stdin, err := command.StdinPipe()
	if err != nil {
		return RestoreNotStarted, ErrRestoreNative
	}
	if err := child.Start(ctx); err != nil {
		_ = stdin.Close() // No archive bytes were delivered after a failed start.
		return RestoreNotStarted, safeError(ctx, err, ErrRestoreNative)
	}

	var group errgroup.Group
	exited := make(chan struct{})
	group.Go(func() error {
		defer close(exited)
		return child.Wait()
	})
	timer := time.AfterFunc(checkTimeout, cancel)
	_, checkErr := io.WriteString(stdin, query)
	approved := false
	if checkErr == nil {
		select {
		case approved = <-frame.result:
		case <-exited:
		case <-ctx.Done():
		}
	}
	if !timer.Stop() {
		approved = false
	}
	if !approved || ctx.Err() != nil {
		cancel()
		_ = stdin.Close() // Reap the process even if the pipe was already closed.
		_ = group.Wait()  // Native diagnostics are deliberately discarded.
		return RestoreNotStarted, safeError(ctx, checkErr, ErrTargetChanged)
	}

	inputErr := copyVerified(stdin, payload, size)
	closeErr := stdin.Close()
	if inputErr != nil || closeErr != nil {
		cancel()
	}
	waitErr := group.Wait()
	if ctx.Err() != nil {
		return RestorePossiblePartial, ctx.Err()
	}
	if inputErr != nil || closeErr != nil {
		return RestorePossiblePartial, errors.Join(ErrRestoreReplay, ErrRestoreNative)
	}
	if waitErr != nil {
		return RestorePossiblePartial, ErrRestoreNative
	}
	return RestoreApplied, nil
}

func copyVerified(dst io.Writer, payload io.Reader, size int64) error {
	n, err := io.Copy(dst, io.LimitReader(payload, size))
	if err != nil || n != size {
		return ErrRestoreReplay
	}
	// Force the verified replay reader's terminal integrity check.
	var extra [1]byte
	if _, err := io.ReadFull(payload, extra[:]); err != io.EOF {
		return ErrRestoreReplay
	}
	return nil
}
