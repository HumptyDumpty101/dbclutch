package postgres

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	preflightTimeout = 15 * time.Second
	closeTimeout     = time.Second
)

var (
	ErrInput          = errors.New("invalid PostgreSQL backup input")
	ErrConnection     = errors.New("could not connect to the PostgreSQL source")
	ErrAuthentication = errors.New("PostgreSQL source authentication failed")
	ErrTLS            = errors.New("could not verify the PostgreSQL source TLS connection")
	ErrIdentity       = errors.New("could not verify the PostgreSQL source identity")
	ErrScope          = errors.New("PostgreSQL source contains objects outside the supported backup scope")
	ErrVisibility     = errors.New("PostgreSQL account cannot inspect or read the source")
	ErrSnapshot       = errors.New("could not export the PostgreSQL source snapshot")
	ErrCredentials    = errors.New("could not manage private PostgreSQL backup credentials")
	ErrDump           = errors.New("PostgreSQL dump failed")
	ErrUsed           = errors.New("PostgreSQL backup is closed or already used")
)

// Identity belongs only in the private operation catalog. Physical clones
// deliberately have the same fingerprint and may also have the same OID.
type Identity struct {
	ClusterFingerprint string
	DatabaseOID        uint32
}

type Backup struct {
	source   archive.Source
	producer archive.Producer
	identity Identity
	pair     tooling.Pair
	endpoint profiles.Endpoint
	address  string
	snapshot string
	roots    []byte
	creds    *CredentialStore

	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	conn     *pgconn.PgConn
	password string
}

// PrepareBackup verifies and holds one source snapshot for a single Produce call. The caller must defer Close.
func PrepareBackup(ctx context.Context, bundleRoot string, credentials *CredentialStore, endpoint profiles.Endpoint, password string) (*Backup, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !passfilePassword(password) || systemDatabase(endpoint.Database) {
		return nil, ErrInput
	}
	endpoint, config, err := profiles.PostgresConfig(endpoint, password)
	if err != nil {
		if errors.Is(err, profiles.ErrInvalidPostgresInput) {
			return nil, ErrInput
		}
		return nil, ErrConnection
	}
	if credentials == nil {
		return nil, ErrCredentials
	}

	checkCtx, stop := context.WithTimeout(ctx, preflightTimeout)
	defer stop()
	conn, err := pgconn.ConnectConfig(checkCtx, config)
	config.Password = ""
	if err != nil {
		return nil, classifyConnect(checkCtx, err)
	}
	success := false
	defer func() {
		if !success {
			closeConnection(conn)
		}
	}()

	address, roots, err := vettedNetwork(conn.Conn(), endpoint)
	if err != nil {
		return nil, err
	}
	server, source, identity, err := preflight(checkCtx, conn, endpoint)
	if err != nil {
		return nil, err
	}
	pair, err := tooling.Resolve(checkCtx, bundleRoot, server)
	if err != nil {
		return nil, err
	}
	row, err := queryRow(checkCtx, conn, "SELECT pg_catalog.pg_export_snapshot()", 1)
	if err != nil {
		return nil, safeCatalogError(checkCtx, err, ErrSnapshot)
	}
	snapshot := string(row[0])
	if !snapshotID.MatchString(snapshot) {
		return nil, ErrSnapshot
	}

	ctx, cancel := context.WithCancel(ctx)
	success = true
	return &Backup{
		source: source, identity: identity, pair: pair,
		producer: archive.Producer{
			BundleID: pair.BundleID(), DumpTool: pair.DumpTool(),
			DumpVersion: pair.DumpVersion(), RestoreVersion: pair.RestoreVersion(),
			FormatID: string(pair.Format()),
		},
		endpoint: endpoint, address: address, snapshot: snapshot, roots: roots, creds: credentials,
		ctx: ctx, cancel: cancel, conn: conn, password: password,
	}, nil
}

func (backup *Backup) Source() archive.Source     { return backup.source }
func (backup *Backup) Producer() archive.Producer { return backup.producer }
func (backup *Backup) Identity() Identity         { return backup.identity }

// Produce supplies one complete, successful pg_dump stream or returns a classified error.
func (backup *Backup) Produce(ctx context.Context, dst io.Writer) error {
	if dst == nil {
		return ErrInput
	}
	backup.mu.Lock()
	defer backup.mu.Unlock()
	if backup.conn == nil {
		return ErrUsed
	}
	defer backup.closeLocked()
	if err := backup.ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(backup.ctx, cancel)
	defer stop()

	return backup.dump(ctx, dst)
}

// Close cancels a running dump and releases the exporting transaction.
func (backup *Backup) Close() {
	if backup.cancel == nil {
		return
	}
	backup.cancel()
	backup.mu.Lock()
	defer backup.mu.Unlock()
	backup.closeLocked()
}

func (backup *Backup) closeLocked() {
	if backup.conn != nil {
		closeConnection(backup.conn)
		backup.conn = nil
	}
	backup.password = ""
}

func closeConnection(conn *pgconn.PgConn) {
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	// Closing the session aborts the read-only transaction, even if the peer
	// has stopped responding. Cleanup cannot change the native exit result.
	_ = conn.Close(ctx)
}

func systemDatabase(database string) bool {
	switch strings.ToLower(database) {
	case "postgres", "template0", "template1":
		return true
	default:
		return false
	}
}

func classifyConnect(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "28000" || pgErr.Code == "28P01") {
		return ErrAuthentication
	}
	var certErr *tls.CertificateVerificationError
	var tlsErr tls.RecordHeaderError
	if errors.As(err, &certErr) || errors.As(err, &tlsErr) {
		return ErrTLS
	}
	return ErrConnection
}
