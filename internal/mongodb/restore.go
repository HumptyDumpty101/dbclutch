package mongodb

import (
	"context"
	"errors"
	"io"
	"math"
	"os/exec"
	"strings"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/nativechild"
	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
	"github.com/google/uuid"
)

type RestoreOutcome int

const (
	RestoreNotStarted RestoreOutcome = iota
	RestoreApplied
	RestorePossiblePartial
)

var (
	ErrRestoreInput             = errors.New("invalid MongoDB restore input")
	ErrTargetSource             = errors.New("the MongoDB target is the backup source")
	ErrTargetNotEmpty           = errors.New("the MongoDB target namespace must have no collections")
	ErrTargetChanged            = errors.New("the confirmed MongoDB target changed or could not be verified")
	ErrRestoreCredentials       = errors.New("could not manage private MongoDB restore credentials")
	ErrRestoreCredentialCleanup = errors.New("could not clear private MongoDB restore credentials")
	ErrRestoreNative            = errors.New("MongoDB restore failed")
	ErrRestoreReplay            = errors.New("could not stream the verified MongoDB archive")
)

type RestoreRequest struct {
	Profile        profiles.Profile
	Manifest       archive.Manifest
	SourceIdentity Identity
}

type RestoreTarget struct {
	request RestoreRequest
	state   serverState
}

func (target RestoreTarget) ServerVersion() string { return target.state.server.Version() }

// InspectRestoreTarget checks a candidate for an app-owned archive.
func InspectRestoreTarget(ctx context.Context, bundleRoot string, request RestoreRequest, password string) (RestoreTarget, error) {
	check, checked := context.WithTimeout(ctx, checkTimeout)
	defer checked()
	pair, err := restorePair(check, bundleRoot, request)
	if err != nil {
		return RestoreTarget{}, err
	}
	if _, err := pair.RestorePath(check); err != nil {
		return RestoreTarget{}, err
	}
	conn, err := connect(check, request.Profile.Details.Endpoint, password, "")
	if err != nil {
		return RestoreTarget{}, err
	}
	defer conn.close()
	return inspectTarget(check, pair, request, conn)
}

func restorePair(ctx context.Context, bundleRoot string, request RestoreRequest) (tooling.Pair, error) {
	if err := ctx.Err(); err != nil {
		return tooling.Pair{}, err
	}
	profile, manifest := request.Profile, request.Manifest
	if !validID(profile.ID) || profile.Revision <= 0 || profile.Revision > math.MaxInt32 ||
		!validID(manifest.SourceProfileID) || !validID(manifest.ArchiveID) ||
		manifest.Payload.DecodedBytes == 0 || manifest.Payload.DecodedBytes > math.MaxInt64 ||
		!request.SourceIdentity.valid() || request.SourceIdentity.Database != manifest.Source.Database {
		return tooling.Pair{}, ErrRestoreInput
	}
	if profile.ID == manifest.SourceProfileID {
		return tooling.Pair{}, ErrTargetSource
	}
	if profile.Engine != profiles.EngineMongoDB || profile.Vendor != profiles.VendorMongoDB {
		return tooling.Pair{}, tooling.ErrUnsupported
	}
	source, producer := manifest.Source, manifest.Producer
	return tooling.ResolveMongoDBRestore(ctx, bundleRoot, tooling.Engine(source.Engine), tooling.Vendor(source.Vendor),
		source.ServerVersion, source.FCV, tooling.Producer{
			BundleID: producer.BundleID, DumpTool: producer.DumpTool, DumpVersion: producer.DumpVersion,
			RestoreVersion: producer.RestoreVersion, Format: tooling.Format(producer.FormatID),
		})
}

func validID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id.String() == value && id.Version() == 4 && id.Variant() == uuid.RFC4122
}

func inspectTarget(ctx context.Context, pair tooling.Pair, request RestoreRequest, conn *session) (RestoreTarget, error) {
	state, err := conn.inspectState(ctx)
	if err != nil {
		return RestoreTarget{}, err
	}
	if !pair.SupportsServer(state.server) {
		return RestoreTarget{}, tooling.ErrUnsupported
	}
	source, target := request.SourceIdentity, state.identity
	if target.ServerFingerprint == source.ServerFingerprint && strings.EqualFold(target.Database, source.Database) {
		return RestoreTarget{}, ErrTargetSource
	}
	if err := conn.verifyGrants(ctx, true); err != nil {
		return RestoreTarget{}, err
	}
	if err := conn.confirmEmpty(ctx); err != nil {
		return RestoreTarget{}, err
	}
	return RestoreTarget{request, state}, nil
}

// Restore rechecks the full destination catalog over the leaf used by the
// native client. The caller must verify the private snapshot and hold app
// operation ownership. The operator keeps other writers and administrators
// out of the destination throughout this check and the native write.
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
	check, checked := context.WithTimeout(ctx, checkTimeout)
	defer checked()
	pair, err := restorePair(check, bundleRoot, request)
	if err != nil {
		return RestoreNotStarted, err
	}
	tool, err := pair.RestorePath(check)
	if err != nil {
		return RestoreNotStarted, err
	}
	conn, err := connect(check, request.Profile.Details.Endpoint, password, confirmed.state.leafDER)
	if err != nil {
		return RestoreNotStarted, err
	}
	defer conn.close()
	config, err := nativeConfig(conn.endpoint, password)
	if err != nil {
		return RestoreNotStarted, ErrRestoreCredentials
	}

	outcome := RestoreNotStarted
	var operationErr error
	staged := false
	cleanupErr := credentials.WithMongoDBJob(config, conn.leafPEM(), func(paths postgres.MongoDBCredentialPaths) error {
		staged = true
		fresh, err := inspectTarget(check, pair, request, conn)
		switch {
		case err != nil:
			operationErr = err
		case fresh != confirmed:
			operationErr = ErrTargetChanged
		case check.Err() != nil:
			operationErr = check.Err()
		default:
			flags := restoreArgs(request.SourceIdentity.Database, fresh.state.identity.Database)
			cmd := nativeCommand(ctx, tool, paths, flags)
			outcome, operationErr = runRestore(ctx, cmd, payload, int64(request.Manifest.Payload.DecodedBytes))
		}
		return nil
	})
	switch {
	case cleanupErr != nil && staged:
		cleanupErr = ErrRestoreCredentialCleanup
	case cleanupErr != nil:
		cleanupErr = ErrRestoreCredentials
	}
	return outcome, errors.Join(operationErr, cleanupErr)
}

func runRestore(ctx context.Context, command *exec.Cmd, payload io.Reader, size int64) (RestoreOutcome, error) {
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
		_ = stdin.Close()
		return RestoreNotStarted, safeError(ctx, err, ErrRestoreNative)
	}

	copyErr := copyVerified(stdin, payload, size)
	closeErr := stdin.Close()
	if copyErr != nil || closeErr != nil {
		// Stop native work promptly on a truncated or failed replay. This
		// stop request is best effort because the replay failure already
		// determines the result unless the context was canceled. The wait
		// below still reaps the exact root.
		_ = child.Cancel()
	}
	waitErr := child.Wait()
	switch {
	case ctx.Err() != nil:
		return RestorePossiblePartial, ctx.Err()
	case copyErr != nil || closeErr != nil:
		return RestorePossiblePartial, errors.Join(ErrRestoreReplay, ErrRestoreNative)
	case waitErr != nil:
		return RestorePossiblePartial, ErrRestoreNative
	default:
		return RestoreApplied, nil
	}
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
