package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"math"
	"strconv"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	ErrRestoreInput         = errors.New("invalid PostgreSQL restore input")
	ErrTargetConnection     = errors.New("could not connect to the PostgreSQL target")
	ErrTargetAuthentication = errors.New("PostgreSQL target authentication failed")
	ErrTargetTLS            = errors.New("could not verify the PostgreSQL target TLS connection")
	ErrTargetIdentity       = errors.New("could not verify the PostgreSQL target identity")
	ErrTargetVisibility     = errors.New("could not inspect the PostgreSQL target catalogs")
	ErrTargetSource         = errors.New("the PostgreSQL target is the backup source")
	ErrTargetOwner          = errors.New("the PostgreSQL target requires its ordinary database owner")
	ErrTargetReadOnly       = errors.New("the PostgreSQL target is read-only")
	ErrTargetLocale         = errors.New("the PostgreSQL target encoding or collation is incompatible")
	ErrTargetNotEmpty       = errors.New("the PostgreSQL target contains objects beyond the stock database")
	ErrTargetBusy           = errors.New("the PostgreSQL target has another session or a prepared transaction")
	ErrTargetChanged        = errors.New("the confirmed PostgreSQL restore target changed")
)

type RestoreRequest struct {
	Profile        profiles.Profile
	Manifest       archive.Manifest
	SourceIdentity Identity
}

// RestoreTarget keeps the inputs and live attributes that must match at launch.
type RestoreTarget struct {
	profileID      string
	revision       int
	profileAddress profiles.Endpoint
	manifest       archive.Manifest
	sourceIdentity Identity
	endpoint       profiles.Endpoint
	identity       Identity
	owner          uint32
	address        string
	version        string
	peer           [sha256.Size]byte
}

// ServerVersion returns the confirmed target's exact PostgreSQL version.
func (target RestoreTarget) ServerVersion() string { return target.version }

// InspectRestoreTarget checks eligibility for a verified archive and its private backup-time identity.
func InspectRestoreTarget(ctx context.Context, bundleRoot string, request RestoreRequest, password string) (RestoreTarget, error) {
	pair, err := restorePair(ctx, bundleRoot, request)
	if err != nil {
		return RestoreTarget{}, err
	}
	if _, err := pair.RestorePath(ctx); err != nil {
		return RestoreTarget{}, err
	}
	target, _, err := inspectRestoreTarget(ctx, pair, request, password)
	return target, err
}

func restorePair(ctx context.Context, bundleRoot string, request RestoreRequest) (tooling.Pair, error) {
	if err := ctx.Err(); err != nil {
		return tooling.Pair{}, err
	}
	profile, manifest := request.Profile, request.Manifest
	if !restoreUUID(profile.ID) || profile.Revision <= 0 || profile.Revision > math.MaxInt32 || !restoreUUID(manifest.SourceProfileID) ||
		!restoreUUID(manifest.ArchiveID) || manifest.Payload.DecodedBytes == 0 ||
		manifest.Payload.DecodedBytes > math.MaxInt64 {
		return tooling.Pair{}, ErrRestoreInput
	}
	if profile.ID == manifest.SourceProfileID {
		return tooling.Pair{}, ErrTargetSource
	}
	if !validRestoreIdentity(request.SourceIdentity) {
		return tooling.Pair{}, ErrTargetIdentity
	}
	if profile.Engine != profiles.EnginePostgreSQL || profile.Vendor != profiles.VendorPostgreSQL {
		return tooling.Pair{}, tooling.ErrUnsupported
	}
	source, producer := manifest.Source, manifest.Producer
	if !charset.MatchString(source.Charset) || !collation.MatchString(source.Collation) {
		return tooling.Pair{}, ErrTargetLocale
	}
	return tooling.ResolvePostgreSQLRestore(ctx, bundleRoot, tooling.Engine(source.Engine), tooling.Vendor(source.Vendor),
		source.ServerVersion, source.FCV, tooling.Producer{
			BundleID: producer.BundleID, DumpTool: producer.DumpTool,
			DumpVersion: producer.DumpVersion, RestoreVersion: producer.RestoreVersion, Format: tooling.Format(producer.FormatID),
		})
}

func restoreUUID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id.String() == value && id.Version() == 4 && id.Variant() == uuid.RFC4122
}

func validRestoreIdentity(identity Identity) bool {
	digest, err := hex.DecodeString(identity.ClusterFingerprint)
	return identity.DatabaseOID != 0 && err == nil && len(digest) == sha256.Size &&
		hex.EncodeToString(digest) == identity.ClusterFingerprint && [sha256.Size]byte(digest) != [sha256.Size]byte{}
}

func inspectRestoreTarget(ctx context.Context, pair tooling.Pair, request RestoreRequest, password string) (RestoreTarget, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, preflightTimeout)
	defer cancel()
	endpoint := request.Profile.Details.Endpoint
	if !passfilePassword(password) || systemDatabase(endpoint.Database) {
		return RestoreTarget{}, nil, ErrRestoreInput
	}
	endpoint, config, err := profiles.PostgresConfig(endpoint, password)
	if err != nil {
		if errors.Is(err, profiles.ErrInvalidPostgresInput) {
			return RestoreTarget{}, nil, ErrRestoreInput
		}
		return RestoreTarget{}, nil, ErrTargetConnection
	}
	config.RuntimeParams["search_path"] = "pg_catalog"
	conn, err := pgconn.ConnectConfig(ctx, config)
	config.Password = ""
	if err != nil {
		switch cause := classifyConnect(ctx, err); cause {
		case ErrAuthentication:
			return RestoreTarget{}, nil, ErrTargetAuthentication
		case ErrTLS:
			return RestoreTarget{}, nil, ErrTargetTLS
		case ErrConnection:
			return RestoreTarget{}, nil, ErrTargetConnection
		default:
			return RestoreTarget{}, nil, cause
		}
	}
	defer closeConnection(conn)

	address, roots, err := vettedNetwork(conn.Conn(), endpoint)
	if err != nil {
		if errors.Is(err, ErrTLS) {
			return RestoreTarget{}, nil, ErrTargetTLS
		}
		return RestoreTarget{}, nil, ErrTargetIdentity
	}
	var peer [sha256.Size]byte
	if verified, ok := conn.Conn().(*tls.Conn); ok {
		state := verified.ConnectionState()
		if len(state.PeerCertificates) == 0 {
			return RestoreTarget{}, nil, ErrTargetTLS
		}
		peer = sha256.Sum256(state.PeerCertificates[0].Raw)
	}
	target, err := preflightRestore(ctx, conn, pair, request, endpoint)
	if err != nil {
		return RestoreTarget{}, nil, err
	}
	target.address, target.peer = address, peer
	return target, roots, nil
}

func preflightRestore(ctx context.Context, conn *pgconn.PgConn, pair tooling.Pair, request RestoreRequest, endpoint profiles.Endpoint) (RestoreTarget, error) {
	row, err := queryRow(ctx, conn, restoreVersionSQL, 3)
	if err != nil {
		return RestoreTarget{}, restoreCatalogError(ctx, err, ErrTargetIdentity)
	}
	server, err := tooling.PostgreSQLServer(string(row[0]), string(row[1]))
	if err != nil || !pair.SupportsServer(server) {
		return RestoreTarget{}, tooling.ErrUnsupported
	}
	switch string(row[2]) {
	case "on":
		return RestoreTarget{}, ErrTargetReadOnly
	case "off":
	default:
		return RestoreTarget{}, ErrTargetIdentity
	}
	// A failed child may still have a backend finishing a transaction. Check
	// for other sessions before opening the catalog snapshot used to prove emptiness.
	if err := inspectTargetQuiet(ctx, conn); err != nil {
		return RestoreTarget{}, err
	}
	if err := beginSnapshot(ctx, conn); err != nil {
		return RestoreTarget{}, restoreCatalogError(ctx, err, ErrTargetVisibility)
	}
	row, err = queryRow(ctx, conn, restoreIdentitySQL, 10, []byte(endpoint.Username))
	if err != nil {
		return RestoreTarget{}, restoreCatalogError(ctx, err, ErrTargetIdentity)
	}
	identity, owner, err := restoreIdentity(row, endpoint, server, request)
	if err != nil {
		return RestoreTarget{}, err
	}
	row, err = queryRow(ctx, conn, restoreStockSQL, 1)
	if err != nil {
		return RestoreTarget{}, restoreCatalogError(ctx, err, ErrTargetVisibility)
	}
	switch string(row[0]) {
	case "false":
		return RestoreTarget{}, ErrTargetNotEmpty
	case "true":
		return RestoreTarget{
			profileID: request.Profile.ID, revision: request.Profile.Revision, manifest: request.Manifest,
			profileAddress: request.Profile.Details.Endpoint,
			sourceIdentity: request.SourceIdentity, endpoint: endpoint, identity: identity, owner: owner, version: server.Version(),
		}, nil
	default:
		return RestoreTarget{}, ErrTargetVisibility
	}
}

func inspectTargetQuiet(ctx context.Context, conn *pgconn.PgConn) error {
	row, err := queryRow(ctx, conn, restoreQuietSQL, 1)
	if err != nil {
		return restoreCatalogError(ctx, err, ErrTargetVisibility)
	}
	switch string(row[0]) {
	case "true":
		return nil
	case "false":
		return ErrTargetBusy
	default:
		return ErrTargetVisibility
	}
}

func restoreIdentity(row [][]byte, endpoint profiles.Endpoint, server tooling.Server, request RestoreRequest) (Identity, uint32, error) {
	source, identity, err := sourceIdentity(row[:6], endpoint.Database, server)
	if err != nil {
		return Identity{}, 0, ErrTargetIdentity
	}
	if identity == request.SourceIdentity {
		return Identity{}, 0, ErrTargetSource
	}
	if string(row[8]) != "false" {
		return Identity{}, 0, ErrTargetReadOnly
	}
	owner, err := strconv.ParseUint(string(row[6]), 10, 32)
	if err != nil || owner == 0 || string(row[7]) != "true" {
		return Identity{}, 0, ErrTargetOwner
	}
	if source.Charset != request.Manifest.Source.Charset || source.Collation != request.Manifest.Source.Collation ||
		string(row[9]) != "true" {
		return Identity{}, 0, ErrTargetLocale
	}
	return identity, uint32(owner), nil
}

func restoreCatalogError(ctx context.Context, err, fallback error) error {
	cause := safeCatalogError(ctx, err, fallback)
	if errors.Is(cause, ErrVisibility) {
		return ErrTargetVisibility
	}
	return cause
}
