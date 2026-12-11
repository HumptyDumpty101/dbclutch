package profiles

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"sync/atomic"

	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
)

const (
	MariaDBIdentityTable     = "dbclutch_identity.instance"
	MariaDBFingerprintDomain = "dbclutch/mariadb/instance/v1:"
	mariaDBIdentitySchema    = "dbclutch_identity"
)

var (
	ErrInvalidMariaDBInput = errors.New("invalid MariaDB connection input")
	ErrMariaDBDatabase     = errors.New("selected MariaDB database is unavailable")
	ErrMariaDBIdentity     = errors.New("MariaDB instance identity is unavailable or invalid")
)

type MariaDBIdentity struct {
	Server              tooling.Server
	ServerFingerprint   string
	Database            string
	LowerCaseTableNames int
}

// MariaDBSession owns one verified SQL connection and its negotiated leaf fingerprint.
type MariaDBSession struct {
	Conn            *sql.Conn
	LeafFingerprint string
	db              *sql.DB
}

func (session *MariaDBSession) Close() error {
	return errors.Join(session.Conn.Close(), session.db.Close())
}

// ValidMariaDBSchema excludes catalog schemas and the administrator's identity database.
func ValidMariaDBSchema(schema string) bool {
	return validMySQLSchema(schema) && !strings.EqualFold(schema, mariaDBIdentitySchema)
}

func validateMariaDBEndpoint(endpoint *Endpoint) ([]FieldError, *x509.CertPool) {
	return validateSQLEndpoint(endpoint, ValidMariaDBSchema, "MariaDB")
}

// OpenMariaDB pins the exact leaf accepted by Go's normal CA and hostname checks.
// The SQL connection stays reserved for identity and catalog checks on that session.
func OpenMariaDB(ctx context.Context, endpoint Endpoint, password string) (*MariaDBSession, error) {
	issues, roots := validateMariaDBEndpoint(&endpoint)
	if len(issues) != 0 || !validMySQLPassword(password) {
		return nil, ErrInvalidMariaDBInput
	}
	var leaf atomic.Pointer[[sha256.Size]byte]
	db, err := openVerifiedSQL(endpoint, password, &tls.Config{
		MinVersion: tls.VersionTLS12, ServerName: endpoint.Host, RootCAs: roots,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
				return mysql.ErrNoTLS
			}
			digest := sha256.Sum256(state.PeerCertificates[0].Raw)
			leaf.Store(&digest)
			return nil
		},
	})
	if err != nil {
		return nil, ErrInvalidMariaDBInput
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close() // Preserve the connection failure for classification.
		return nil, err
	}
	digest := leaf.Load()
	if digest == nil {
		_ = conn.Close()
		_ = db.Close()
		return nil, mysql.ErrNoTLS
	}
	return &MariaDBSession{Conn: conn, LeafFingerprint: hex.EncodeToString(digest[:]), db: db}, nil
}

// ReadMariaDBIdentity identifies the server and canonical selected schema on the
// reserved session. The account needs SELECT on only the instance_id column.
func ReadMariaDBIdentity(ctx context.Context, conn *sql.Conn, database string) (MariaDBIdentity, error) {
	var version string
	var caseMode int
	var selected, canonical sql.NullString
	err := conn.QueryRowContext(ctx, `SELECT @@GLOBAL.version, @@GLOBAL.lower_case_table_names, DATABASE(),
		(SELECT SCHEMA_NAME FROM information_schema.SCHEMATA
		 WHERE CASE @@GLOBAL.lower_case_table_names
		 WHEN 0 THEN BINARY SCHEMA_NAME = BINARY DATABASE()
		 ELSE BINARY LOWER(SCHEMA_NAME) = BINARY LOWER(DATABASE()) END)`).
		Scan(&version, &caseMode, &selected, &canonical)
	if err != nil {
		return MariaDBIdentity{}, err
	}
	server, err := tooling.MariaDBServer(version)
	if err != nil || caseMode < 0 || caseMode > 2 {
		return MariaDBIdentity{}, tooling.ErrUnsupported
	}
	if !validMariaDBSelection(database, selected.String, canonical.String, caseMode) {
		return MariaDBIdentity{}, ErrMariaDBDatabase
	}

	var instances int
	var value sql.NullString
	err = conn.QueryRowContext(ctx, `SELECT COUNT(instance_id), MAX(instance_id) FROM `+MariaDBIdentityTable).Scan(&instances, &value)
	if err != nil {
		var serverError *mysql.MySQLError
		if errors.As(err, &serverError) {
			return MariaDBIdentity{}, ErrMariaDBIdentity
		}
		return MariaDBIdentity{}, err
	}
	fingerprint, err := mariaDBFingerprint(instances, value.String)
	if err != nil {
		return MariaDBIdentity{}, err
	}
	return MariaDBIdentity{Server: server, ServerFingerprint: fingerprint, Database: canonical.String, LowerCaseTableNames: caseMode}, nil
}

func validMariaDBSelection(requested, selected, canonical string, caseMode int) bool {
	return ValidMariaDBSchema(requested) && ValidMariaDBSchema(selected) && ValidMariaDBSchema(canonical) &&
		sameMySQLSchema(requested, canonical, caseMode) && sameMySQLSchema(selected, canonical, caseMode) &&
		(caseMode != 1 || canonical == strings.ToLower(canonical))
}

func mariaDBFingerprint(instances int, value string) (string, error) {
	id, err := uuid.Parse(value)
	if instances != 1 || err != nil || id.Version() != 4 || id.Variant() != uuid.RFC4122 || id.String() != value {
		return "", ErrMariaDBIdentity
	}
	digest := sha256.Sum256([]byte(MariaDBFingerprintDomain + value))
	return hex.EncodeToString(digest[:]), nil
}

func probeMariaDB(ctx context.Context, endpoint Endpoint, password string) ConnectionResult {
	session, err := OpenMariaDB(ctx, endpoint, password)
	if err != nil {
		return ConnectionResult{Status: mysqlConnectionError(err)}
	}
	defer func() { _ = session.Close() }() // Preserve the classified operation result.
	identity, err := ReadMariaDBIdentity(ctx, session.Conn, endpoint.Database)
	switch {
	case errors.Is(err, ErrMariaDBDatabase):
		return ConnectionResult{Status: ConnectionDatabase}
	case errors.Is(err, ErrMariaDBIdentity):
		return ConnectionResult{Status: ConnectionIdentity}
	case err != nil:
		return ConnectionResult{Status: mysqlConnectionError(err)}
	default:
		return ConnectionResult{Status: ConnectionOK, ServerVersion: identity.Server.Version()}
	}
}
