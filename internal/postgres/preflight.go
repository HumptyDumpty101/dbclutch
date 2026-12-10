package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	errCatalogRow = errors.New("unexpected PostgreSQL catalog response")
	snapshotID    = regexp.MustCompile("^[0-9A-F]{8}-[0-9A-F]{8}-[0-9]+$")
	charset       = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
	collation     = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$")
)

const sourceSQL = `
SELECT db.oid::text, control.system_identifier::text, db.datname::text,
       pg_catalog.pg_encoding_to_char(db.encoding),
       CASE WHEN db.datlocprovider IN ('b', 'i') THEN db.datlocale ELSE db.datcollate END,
       (db.datistemplate OR pg_catalog.pg_is_in_recovery()
        OR current_user <> session_user OR session_user <> $1::text)::text
FROM pg_catalog.pg_database AS db
CROSS JOIN pg_catalog.pg_control_system() AS control
WHERE db.datname = pg_catalog.current_database()
`

func preflight(ctx context.Context, conn *pgconn.PgConn, endpoint profiles.Endpoint) (tooling.Server, archive.Source, Identity, error) {
	row, err := queryRow(ctx, conn, "SELECT pg_catalog.current_setting('server_version_num'), pg_catalog.version()", 2)
	if err != nil {
		return tooling.Server{}, archive.Source{}, Identity{}, safeCatalogError(ctx, err, ErrIdentity)
	}
	server, err := tooling.PostgreSQLServer(string(row[0]), string(row[1]))
	if err != nil {
		return tooling.Server{}, archive.Source{}, Identity{}, err
	}

	if err := beginSnapshot(ctx, conn); err != nil {
		return tooling.Server{}, archive.Source{}, Identity{}, err
	}
	row, err = queryRow(ctx, conn, sourceSQL, 6, []byte(endpoint.Username))
	if err != nil {
		return tooling.Server{}, archive.Source{}, Identity{}, safeCatalogError(ctx, err, ErrIdentity)
	}
	source, identity, err := sourceIdentity(row, endpoint.Database, server)
	if err != nil {
		return tooling.Server{}, archive.Source{}, Identity{}, err
	}
	row, err = queryRow(ctx, conn, scopeSQL, 2)
	if err != nil {
		return tooling.Server{}, archive.Source{}, Identity{}, safeCatalogError(ctx, err, ErrVisibility)
	}
	if err := checkScope(row); err != nil {
		return tooling.Server{}, archive.Source{}, Identity{}, err
	}
	return server, source, identity, nil
}

func beginSnapshot(ctx context.Context, conn *pgconn.PgConn) error {
	// Use a fixed search path for every catalog operator and type cast.
	for _, sql := range []string{
		"BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
		"SET LOCAL search_path = pg_catalog",
	} {
		result := conn.ExecParams(ctx, sql, nil, nil, nil, nil)
		if _, err := result.Close(); err != nil {
			return safeCatalogError(ctx, err, ErrSnapshot)
		}
	}
	return nil
}

func sourceIdentity(row [][]byte, database string, server tooling.Server) (archive.Source, Identity, error) {
	oid, oidErr := strconv.ParseUint(string(row[0]), 10, 32)
	// pg_control_system exposes its uint64 as an int8. Hash the bit
	// pattern's canonical unsigned spelling for comparisons across clients.
	systemID, systemErr := strconv.ParseInt(string(row[1]), 10, 64)
	if oidErr != nil || oid == 0 || systemErr != nil || systemID == 0 ||
		string(row[2]) != database || systemDatabase(database) || string(row[5]) != "false" ||
		!charset.Match(row[3]) || !collation.Match(row[4]) {
		return archive.Source{}, Identity{}, ErrIdentity
	}
	fingerprint := sha256.Sum256([]byte("dbclutch/postgresql/system-identifier/v1:" + strconv.FormatUint(uint64(systemID), 10)))
	return archive.Source{
		Engine: string(server.Engine()), Vendor: string(server.Vendor()),
		Database: database, ServerVersion: server.Version(),
		Charset: string(row[3]), Collation: string(row[4]),
	}, Identity{
		ClusterFingerprint: hex.EncodeToString(fingerprint[:]),
		DatabaseOID:        uint32(oid),
	}, nil
}

func checkScope(row [][]byte) error {
	switch {
	case string(row[0]) == "true":
		return ErrScope
	case string(row[0]) != "false" || string(row[1]) != "true":
		return ErrVisibility
	default:
		return nil
	}
}

func queryRow(ctx context.Context, conn *pgconn.PgConn, sql string, columnCount int, args ...[]byte) ([][]byte, error) {
	result := conn.ExecParams(ctx, sql, args, nil, nil, nil)
	if !result.NextRow() {
		if _, err := result.Close(); err != nil {
			return nil, err
		}
		return nil, errCatalogRow
	}
	values := result.Values()
	row := make([][]byte, len(values))
	for index, value := range values {
		row[index] = append([]byte(nil), value...)
	}
	extra := result.NextRow()
	if _, err := result.Close(); err != nil {
		return nil, err
	}
	if extra || len(row) != columnCount {
		return nil, errCatalogRow
	}
	return row, nil
}

func safeCatalogError(ctx context.Context, err, fallback error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "42501" {
		return ErrVisibility
	}
	return fallback
}
