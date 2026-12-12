package profiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
)

const (
	maxMySQLCAPEMBytes = 64 * 1024
	maxMySQLCACerts    = 8
	maxMySQLUserBytes  = 32

	// MySQLFingerprintDomain is shared with the native SQL identity check.
	MySQLFingerprintDomain = "dbclutch/mysql/server-uuid/v1:"
)

var (
	ErrInvalidMySQLInput = errors.New("invalid Oracle MySQL connection input")
	ErrMySQLDatabase     = errors.New("selected Oracle MySQL database is unavailable")
	errMySQLCA           = errors.New("invalid MySQL certificate authority PEM")
	mysqlSchemaName      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`)
)

type MySQLIdentity struct {
	Server              tooling.Server
	ServerFingerprint   string
	Database            string
	LowerCaseTableNames int
}

func validateMySQLEndpoint(endpoint *Endpoint) ([]FieldError, *x509.CertPool) {
	return validateSQLEndpoint(endpoint, validMySQLSchema, "Oracle MySQL")
}

func validateSQLEndpoint(endpoint *Endpoint, validSchema func(string) bool, vendor string) ([]FieldError, *x509.CertPool) {
	issues := validateAddress(endpoint)
	if endpoint.AuthDatabase != "" {
		issues = append(issues, FieldError{"authDatabase", "Clear the MongoDB authentication database for a " + vendor + " connection."})
	}
	if !validSchema(endpoint.Database) {
		issues = append(issues, FieldError{"database", "Enter a non-system database name with 1 to 64 letters, digits, underscores or hyphens. Start with a letter, digit or underscore."})
	}
	if len(endpoint.Username) > maxMySQLUserBytes || !username.MatchString(endpoint.Username) {
		issues = append(issues, FieldError{"username", "Use 1 to 32 letters, digits, underscores, periods, hyphens or @. Start with a letter, digit or underscore."})
	}
	return validateVerifiedTLS(endpoint, vendor, issues)
}

func validateVerifiedTLS(endpoint *Endpoint, vendor string, issues []FieldError) ([]FieldError, *x509.CertPool) {
	if endpoint.TLSMode != TLSVerifyFull {
		issues = append(issues, FieldError{"tlsMode", vendor + " requires TLS with server identity verification."})
	}
	pool, canonical, err := mysqlCAPool(endpoint.CAPEM)
	if err != nil {
		issues = append(issues, FieldError{"caPem", "Enter up to eight PEM-encoded CA certificates, at most 64 KiB total."})
	} else {
		endpoint.CAPEM = canonical
	}
	return issues, pool
}

func validMySQLPassword(password string) bool {
	// The same input must be representable as a single native option-file value.
	return validPassword(password) && !strings.ContainsAny(password, "\r\n")
}

func validMySQLSchema(schema string) bool {
	switch strings.ToLower(schema) {
	case "mysql", "performance_schema", "information_schema", "sys":
		return false
	}
	return mysqlSchemaName.MatchString(schema)
}

func mysqlCAPool(input string) (*x509.CertPool, string, error) {
	if len(input) == 0 || len(input) > maxMySQLCAPEMBytes {
		return nil, "", errMySQLCA
	}
	const start = "-----BEGIN CERTIFICATE-----"
	const end = "-----END CERTIFICATE-----"
	pool := x509.NewCertPool()
	var canonical bytes.Buffer
	rest := bytes.TrimSpace([]byte(input))
	for count := 0; len(rest) != 0; count++ {
		if count >= maxMySQLCACerts || !bytes.HasPrefix(rest, []byte(start)) {
			return nil, "", errMySQLCA
		}
		endStart := bytes.Index(rest, []byte(end))
		if endStart < len(start) || bytes.Contains(rest[len(start):endStart], []byte("-----BEGIN")) {
			return nil, "", errMySQLCA
		}
		afterEnd := endStart + len(end)
		if len(rest) > afterEnd && rest[afterEnd] != '\n' && rest[afterEnd] != '\r' {
			return nil, "", errMySQLCA
		}
		block, remainder := pem.Decode(rest[:afterEnd])
		if block == nil || block.Type != "CERTIFICATE" || len(remainder) != 0 || len(block.Headers) != 0 {
			return nil, "", errMySQLCA
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA || (cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
			return nil, "", errMySQLCA
		}
		pool.AddCert(cert)
		if err := pem.Encode(&canonical, block); err != nil {
			return nil, "", errMySQLCA
		}
		rest = bytes.TrimSpace(rest[afterEnd:])
	}
	if canonical.Len() == 0 || canonical.Len() > maxMySQLCAPEMBytes {
		return nil, "", errMySQLCA
	}
	return pool, canonical.String(), nil
}

// OpenMySQL configures a single-connection pool. Call Conn with the operation's context
// and keep that session through identity and catalog checks.
func OpenMySQL(endpoint Endpoint, password string) (*sql.DB, error) {
	issues, roots := validateMySQLEndpoint(&endpoint)
	if len(issues) != 0 || !validMySQLPassword(password) {
		return nil, ErrInvalidMySQLInput
	}
	db, err := openVerifiedSQL(endpoint, password, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: endpoint.Host, RootCAs: roots})
	if err != nil {
		return nil, ErrInvalidMySQLInput
	}
	return db, nil
}

func openVerifiedSQL(endpoint Endpoint, password string, tlsConfig *tls.Config) (*sql.DB, error) {
	config := mysql.NewConfig()
	config.Net = "tcp"
	config.Addr = net.JoinHostPort(endpoint.Host, strconv.Itoa(endpoint.Port))
	config.User = endpoint.Username
	config.Passwd = password
	config.DBName = endpoint.Database
	config.Timeout = connectionTimeout
	config.ReadTimeout = connectionTimeout
	config.WriteTimeout = connectionTimeout
	config.TLS = tlsConfig
	// Driver diagnostics can include server-controlled text. Keep only classified errors.
	config.Logger = &mysql.NopLogger{}
	connector, err := mysql.NewConnector(config)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	return db, nil
}

// ReadMySQLIdentity binds the requested database to the live Oracle identity on this session.
func ReadMySQLIdentity(ctx context.Context, conn *sql.Conn, database string) (MySQLIdentity, error) {
	var version, comment, serverUUID string
	var caseMode int
	var selected, canonical sql.NullString
	// The server chooses the canonical spelling. Binary comparisons avoid the
	// information_schema default collation conflating differently cased schemas.
	err := conn.QueryRowContext(ctx, `SELECT @@GLOBAL.version, @@GLOBAL.version_comment, @@GLOBAL.server_uuid,
		@@GLOBAL.lower_case_table_names, DATABASE(),
		(SELECT SCHEMA_NAME FROM information_schema.SCHEMATA
		 WHERE CASE @@GLOBAL.lower_case_table_names
		 WHEN 0 THEN BINARY SCHEMA_NAME = BINARY DATABASE()
		 ELSE BINARY LOWER(SCHEMA_NAME) = BINARY LOWER(DATABASE()) END)`).
		Scan(&version, &comment, &serverUUID, &caseMode, &selected, &canonical)
	if err != nil {
		var serverError *mysql.MySQLError
		if errors.As(err, &serverError) && serverError.Number == 1193 {
			return MySQLIdentity{}, tooling.ErrUnsupported // The server does not provide a required identity variable.
		}
		return MySQLIdentity{}, err
	}
	return parseMySQLIdentity(version, comment, serverUUID, caseMode, database, selected.String, canonical.String)
}

func parseMySQLIdentity(version, comment, serverUUID string, caseMode int, requested, selected, canonical string) (MySQLIdentity, error) {
	server, err := tooling.OracleMySQLServer(version, comment)
	id, uuidErr := uuid.Parse(serverUUID)
	if err != nil || uuidErr != nil || id == uuid.Nil || id.Variant() != uuid.RFC4122 || id.String() != serverUUID || caseMode < 0 || caseMode > 2 {
		return MySQLIdentity{}, tooling.ErrUnsupported
	}
	if !validMySQLSchema(requested) || !validMySQLSchema(selected) || !validMySQLSchema(canonical) ||
		!sameMySQLSchema(requested, canonical, caseMode) || !sameMySQLSchema(selected, canonical, caseMode) ||
		(caseMode == 1 && canonical != strings.ToLower(canonical)) {
		return MySQLIdentity{}, ErrMySQLDatabase
	}
	digest := sha256.Sum256([]byte(MySQLFingerprintDomain + serverUUID))
	return MySQLIdentity{Server: server, ServerFingerprint: hex.EncodeToString(digest[:]), Database: canonical, LowerCaseTableNames: caseMode}, nil
}

func sameMySQLSchema(left, right string, caseMode int) bool {
	if caseMode == 0 {
		return left == right
	}
	return strings.EqualFold(left, right)
}

func probeMySQL(ctx context.Context, endpoint Endpoint, password string) ConnectionResult {
	db, err := OpenMySQL(endpoint, password)
	if err != nil {
		return ConnectionResult{Status: ConnectionUnavailable}
	}
	defer func() { _ = db.Close() }() // Preserve the classified operation result.
	conn, err := db.Conn(ctx)
	if err != nil {
		return ConnectionResult{Status: mysqlConnectionError(err)}
	}
	defer func() { _ = conn.Close() }() // Preserve the classified operation result.
	identity, err := ReadMySQLIdentity(ctx, conn, endpoint.Database)
	if err != nil {
		return ConnectionResult{Status: mysqlConnectionError(err)}
	}
	return ConnectionResult{Status: ConnectionOK, ServerVersion: identity.Server.Version()}
}

func mysqlConnectionError(err error) ConnectionStatus {
	var netError net.Error
	var certificateError *tls.CertificateVerificationError
	var recordError tls.RecordHeaderError
	var tlsAlert tls.AlertError
	var serverError *mysql.MySQLError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netError) && netError.Timeout():
		return ConnectionTimeout
	case errors.Is(err, tooling.ErrUnsupported):
		return ConnectionVersion
	case errors.Is(err, ErrMySQLDatabase):
		return ConnectionDatabase
	case errors.Is(err, mysql.ErrNoTLS), errors.As(err, &certificateError), errors.As(err, &recordError), errors.As(err, &tlsAlert):
		return ConnectionTLS
	case errors.As(err, &serverError):
		switch serverError.Number {
		case 1045:
			return ConnectionAuth
		case 1044, 1049:
			return ConnectionDatabase
		}
	}
	return ConnectionUnavailable
}
