package profiles

import (
	"context"
	"crypto/tls"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	postgresMajor      = 17
	versionMajorFactor = 10000
	maxProtocolBody    = 64 * 1024
	closeTimeout       = time.Second
)

var postgresSeed, postgresSeedErr = newPostgresSeed()

var ErrInvalidPostgresInput = errors.New("invalid PostgreSQL connection input")

func newPostgresSeed() (*pgconn.Config, error) {
	// pgconn reads a service file whenever PGSERVICE supplies a service name,
	// even when servicefile is empty. Hide the name only while parsing the
	// seed during package initialization, before profile requests can run.
	service := os.Getenv("PGSERVICE")
	if service != "" {
		if err := os.Unsetenv("PGSERVICE"); err != nil {
			return nil, err
		}
	}

	// A placeholder password skips passfile lookup. Disabling TLS in the
	// seed prevents client certificate and root file loading and fallbacks.
	config, err := pgconn.ParseConfig("host=127.0.0.1 port=5432 user=dbclutch dbname=postgres password=unused " +
		"sslmode=disable sslcertmode=disable sslrootcert='' sslnegotiation=postgres target_session_attrs=any connect_timeout=0 " +
		"min_protocol_version=3.0 max_protocol_version=3.0 channel_binding=prefer require_auth=scram-sha-256,md5,password servicefile=''")
	if service != "" {
		if restoreErr := os.Setenv("PGSERVICE", service); restoreErr != nil {
			return nil, restoreErr
		}
	}
	if err != nil {
		return nil, err
	}
	config.Password = ""
	config.RuntimeParams = map[string]string{"application_name": "dbclutch"}
	config.MaxProtocolMessageBodyLen = maxProtocolBody
	return config, nil
}

func postgresConfig(endpoint Endpoint, password string) (*pgconn.Config, error) {
	if postgresSeedErr != nil {
		return nil, postgresSeedErr
	}
	config := postgresSeed.Copy()
	config.Host = endpoint.Host
	config.Port = uint16(endpoint.Port)
	config.User = endpoint.Username
	config.Database = endpoint.Database
	config.Password = password
	if endpoint.TLSMode == TLSVerifyFull {
		config.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: endpoint.Host}
	}
	return config, nil
}

// PostgresConfig validates PostgreSQL connection inputs and provides the shared TLS policy.
func PostgresConfig(endpoint Endpoint, password string) (Endpoint, *pgconn.Config, error) {
	if len(validateEndpoint(&endpoint)) != 0 || password == "" || len(password) > maxPasswordBytes ||
		!utf8.ValidString(password) || strings.ContainsRune(password, 0) {
		return Endpoint{}, nil, ErrInvalidPostgresInput
	}
	config, err := postgresConfig(endpoint, password)
	if err != nil {
		return Endpoint{}, nil, errors.New("PostgreSQL connection settings unavailable")
	}
	return endpoint, config, nil
}

func probePostgres(ctx context.Context, config *pgconn.Config) ConnectionResult {
	defer func() { config.Password = "" }()
	conn, err := pgconn.ConnectConfig(ctx, config)
	if err != nil {
		return ConnectionResult{Status: connectionError(err)}
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
		defer cancel()
		_ = conn.Close(closeCtx) // The classified operation result takes precedence over cleanup failure.
	}()

	// Use a catalog-qualified, read-only query so search_path and localized
	// server error text cannot determine the supported-version result.
	rows := conn.ExecParams(ctx, "SELECT pg_catalog.current_setting('server_version_num'), pg_catalog.version()", nil, nil, nil, nil)
	if !rows.NextRow() {
		return ConnectionResult{Status: connectionError(closeResult(rows))}
	}
	values := rows.Values()
	if len(values) != 2 {
		_ = closeResult(rows) // Drain only; the row shape already makes the version unsupported.
		return ConnectionResult{Status: ConnectionVersion}
	}
	version, parseErr := strconv.Atoi(string(values[0]))
	isPostgreSQL := strings.HasPrefix(string(values[1]), "PostgreSQL ")
	if err := closeResult(rows); err != nil {
		return ConnectionResult{Status: connectionError(err)}
	}
	if parseErr != nil || !isPostgreSQL || version/versionMajorFactor != postgresMajor {
		return ConnectionResult{Status: ConnectionVersion}
	}
	return ConnectionResult{Status: ConnectionOK, ServerVersion: strconv.Itoa(postgresMajor) + "." + strconv.Itoa(version%versionMajorFactor)}
}

func closeResult(rows *pgconn.ResultReader) error {
	_, err := rows.Close()
	return err
}

func connectionError(err error) ConnectionStatus {
	if pgconn.Timeout(err) || errors.Is(err, context.DeadlineExceeded) {
		return ConnectionTimeout
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) {
		switch postgresError.Code {
		case "28000", "28P01":
			return ConnectionAuth
		case "3D000":
			return ConnectionDatabase
		default:
			return ConnectionUnavailable
		}
	}
	var verificationError *tls.CertificateVerificationError
	var recordError tls.RecordHeaderError
	if errors.As(err, &verificationError) || errors.As(err, &recordError) {
		return ConnectionTLS
	}
	return ConnectionUnavailable
}
