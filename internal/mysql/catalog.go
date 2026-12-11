package mysql

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
	driver "github.com/go-sql-driver/mysql"
)

const checkTimeout = 10 * time.Second

var (
	ErrInput          = errors.New("invalid Oracle MySQL operation input")
	ErrConnection     = errors.New("could not connect to Oracle MySQL")
	ErrAuthentication = errors.New("Oracle MySQL authentication failed")
	ErrTLS            = errors.New("could not verify the Oracle MySQL TLS connection")
	ErrIdentity       = errors.New("could not verify the Oracle MySQL session identity")
	ErrVisibility     = errors.New("Oracle MySQL requires direct privileges that establish complete schema visibility")
	ErrScope          = errors.New("Oracle MySQL source contains objects outside the supported InnoDB backup scope")
	ErrCredentials    = errors.New("could not manage private Oracle MySQL credentials")
	ErrDump           = errors.New("Oracle MySQL backup failed")

	namePattern   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`)
	hostPattern   = regexp.MustCompile(`^[A-Za-z0-9.%_:/-]{1,255}$`)
	localePattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
)

type Identity struct {
	ServerFingerprint   string
	LowerCaseTableNames int
}

type catalog struct {
	identity       profiles.MySQLIdentity
	actor          string
	login          string
	comment        string
	charset        string
	collation      string
	partialRevokes bool
}

const sessionSQL = `SELECT CURRENT_USER(), USER(), CURRENT_ROLE(),
	@@proxy_user IS NULL AND @@external_user IS NULL AND @@GLOBAL.init_connect = '', @@GLOBAL.version_comment, @@GLOBAL.partial_revokes,
	DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME, DEFAULT_ENCRYPTION
	FROM information_schema.SCHEMATA WHERE BINARY SCHEMA_NAME = BINARY ?`

func connect(ctx context.Context, endpoint profiles.Endpoint, password string) (*sql.DB, *sql.Conn, error) {
	db, err := profiles.OpenMySQL(endpoint, password)
	if err != nil {
		return nil, nil, safeError(ctx, err, ErrConnection)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close() // The classified connection failure stands.
		return nil, nil, safeError(ctx, err, ErrConnection)
	}
	return db, conn, nil
}

func closeSession(db *sql.DB, conn *sql.Conn) {
	// This read-only preflight has no state that must be committed on close.
	_ = conn.Close()
	_ = db.Close()
}

func safeError(ctx context.Context, err, fallback error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var certificateError *tls.CertificateVerificationError
	var recordError tls.RecordHeaderError
	var tlsAlert tls.AlertError
	var serverError *driver.MySQLError
	switch {
	case errors.Is(err, tooling.ErrUnsupported):
		return tooling.ErrUnsupported
	case errors.Is(err, profiles.ErrInvalidMySQLInput):
		return ErrInput
	case errors.Is(err, driver.ErrNoTLS), errors.As(err, &certificateError), errors.As(err, &recordError), errors.As(err, &tlsAlert):
		return ErrTLS
	case errors.As(err, &serverError) && serverError.Number == 1045:
		return ErrAuthentication
	default:
		return fallback
	}
}

func inspectCatalog(ctx context.Context, conn *sql.Conn, endpoint profiles.Endpoint, restore bool) (catalog, error) {
	identity, err := profiles.ReadMySQLIdentity(ctx, conn, endpoint.Database)
	if err != nil {
		return catalog{}, safeError(ctx, err, ErrIdentity)
	}
	state := catalog{identity: identity}
	var role, encryption string
	var direct bool
	if err := conn.QueryRowContext(ctx, sessionSQL, identity.Database).Scan(
		&state.actor, &state.login, &role, &direct, &state.comment, &state.partialRevokes, &state.charset, &state.collation, &encryption,
	); err != nil {
		return catalog{}, safeError(ctx, err, ErrIdentity)
	}
	if !direct || role != "NONE" || !directAccount(state.actor, state.login, endpoint.Username) {
		return catalog{}, ErrVisibility
	}
	if encryption != "NO" || !localePattern.MatchString(state.charset) || !localePattern.MatchString(state.collation) {
		if restore {
			return catalog{}, ErrTargetLocale
		}
		return catalog{}, ErrScope
	}
	return state, nil
}

func directAccount(actor, login, username string) bool {
	host, ok := strings.CutPrefix(actor, username+"@")
	peer, loginMatches := strings.CutPrefix(login, username+"@")
	return ok && hostPattern.MatchString(host) && loginMatches && peer != "" && len(peer) <= 255
}

func verifyGrants(ctx context.Context, conn *sql.Conn, state catalog, restore bool) error {
	var granted bool
	if err := conn.QueryRowContext(ctx, "SELECT "+state.grants(restore)).Scan(&granted); err != nil {
		return safeError(ctx, err, ErrVisibility)
	}
	if !granted {
		return ErrVisibility
	}
	return nil
}

func sqlHex(value string) string {
	return "0x" + hex.EncodeToString([]byte(value))
}

func (state catalog) grants(restore bool) string {
	db, key := state.grantSchema()
	user, host := state.account()
	grantee := "BINARY GRANTEE = " + sqlHex("'"+user+"'@'"+host+"'")
	set := "'SELECT','SHOW VIEW','TRIGGER','EVENT'"
	count := 4
	if restore {
		set += ",'CREATE','INSERT','REFERENCES'"
		count += 3
	}
	literal := "BINARY TABLE_SCHEMA = " + sqlHex(key)
	direct := "(SELECT COUNT(DISTINCT PRIVILEGE_TYPE) FROM information_schema.SCHEMA_PRIVILEGES WHERE " +
		grantee + " AND " + literal + " AND PRIVILEGE_TYPE IN (" + set + ")) = " + strconv.Itoa(count)
	direct += " AND EXISTS(SELECT 1 FROM information_schema.USER_PRIVILEGES WHERE " + grantee + " AND PRIVILEGE_TYPE = 'SHOW_ROUTINE')"
	sameUser := "BINARY User = " + sqlHex(user)
	exactKey := sameUser + " AND BINARY LOWER(Host) = " + sqlHex(strings.ToLower(host)) + " AND BINARY Db = " + sqlHex(key)
	candidate := "(" + sameUser + " OR User = '')"
	if restore {
		// SHOW GRANTS sees the exact account. Stock account management requires
		// a mysql.user entry for other host keys, even on table or routine grants.
		direct += " AND (SELECT COUNT(User) FROM mysql.user WHERE " + sameUser + ") = 1"
	} else {
		candidate += " AND (Db = '' OR " + state.schemaGrantMatch(db) + ")"
	}
	// Schema ACL lookup can match a different host or an anonymous mysql.db
	// row. A restore must rule those out for every schema, including new ones.
	return direct + " AND EXISTS(SELECT 1 FROM mysql.db WHERE " + exactKey + ")" +
		" AND NOT EXISTS(SELECT 1 FROM mysql.db WHERE " + candidate + " AND NOT (" + exactKey + "))"
}

func (state catalog) account() (user, host string) {
	// Usernames can contain @. The validated account host grammar excludes it.
	at := strings.LastIndexByte(state.actor, '@')
	return state.actor[:at], state.actor[at+1:]
}

func (state catalog) grantSchema() (database, key string) {
	database = state.identity.Database
	if state.identity.LowerCaseTableNames != 0 {
		database = strings.ToLower(database)
	}
	key = database
	if !state.partialRevokes {
		key = strings.ReplaceAll(key, "_", `\_`)
	}
	return database, key
}

func (state catalog) schemaGrantMatch(db string) string {
	stored := "Db"
	if state.identity.LowerCaseTableNames != 0 {
		stored = "LOWER(Db)"
	}
	if !state.partialRevokes {
		return sqlHex(db) + " LIKE BINARY " + stored + " ESCAPE _utf8mb4 0x5c"
	}
	return "BINARY " + stored + " = " + sqlHex(db)
}

func (state catalog) schemaMatch(column string) string {
	database := state.identity.Database
	if state.identity.LowerCaseTableNames != 0 {
		database = strings.ToLower(database)
		column = "LOWER(" + column + ")"
	}
	return "BINARY " + column + " = " + sqlHex(database)
}

func (state catalog) scope(restore bool) string {
	tables := "NOT EXISTS(SELECT 1 FROM information_schema.TABLES WHERE " + state.schemaMatch("TABLE_SCHEMA")
	if !restore {
		tables += " AND (TABLE_TYPE <> 'BASE TABLE' OR ENGINE IS NULL OR ENGINE <> 'InnoDB')"
	}
	return tables + ")" +
		" AND NOT EXISTS(SELECT 1 FROM information_schema.TRIGGERS WHERE " + state.schemaMatch("TRIGGER_SCHEMA") + ")" +
		" AND NOT EXISTS(SELECT 1 FROM information_schema.ROUTINES WHERE " + state.schemaMatch("ROUTINE_SCHEMA") + ")" +
		" AND NOT EXISTS(SELECT 1 FROM information_schema.EVENTS WHERE " + state.schemaMatch("EVENT_SCHEMA") + ")"
}

func (state catalog) portableSource() string {
	return "NOT EXISTS(SELECT 1 FROM information_schema.KEY_COLUMN_USAGE WHERE " + state.schemaMatch("TABLE_SCHEMA") +
		" AND REFERENCED_TABLE_SCHEMA IS NOT NULL AND NOT (" + state.schemaMatch("REFERENCED_TABLE_SCHEMA") + "))" +
		" AND FIND_IN_SET('NO_DIR_IN_CREATE',@@SESSION.sql_mode) = 0 AND FIND_IN_SET('NO_BACKSLASH_ESCAPES',@@SESSION.sql_mode) = 0"
}

func (state catalog) gate(restore bool) string {
	identity := state.identity
	predicate := "UNHEX(SHA2(CONCAT(" + sqlHex(profiles.MySQLFingerprintDomain) + ",@@GLOBAL.server_uuid),256)) = 0x" + identity.ServerFingerprint +
		" AND BINARY @@GLOBAL.version = " + sqlHex(identity.Server.Version()) +
		" AND BINARY @@GLOBAL.version_comment = " + sqlHex(state.comment) +
		" AND @@GLOBAL.lower_case_table_names = " + strconv.Itoa(identity.LowerCaseTableNames) +
		" AND @@GLOBAL.partial_revokes = " + strconv.FormatBool(state.partialRevokes) +
		" AND BINARY CURRENT_USER() = " + sqlHex(state.actor) +
		" AND BINARY USER() = " + sqlHex(state.login) +
		" AND BINARY CURRENT_ROLE() = 0x4e4f4e45 AND @@proxy_user IS NULL AND @@external_user IS NULL AND @@GLOBAL.init_connect = ''" +
		" AND EXISTS(SELECT 1 FROM information_schema.SCHEMATA WHERE BINARY SCHEMA_NAME = " + sqlHex(identity.Database) +
		" AND BINARY DEFAULT_CHARACTER_SET_NAME = " + sqlHex(state.charset) + " AND BINARY DEFAULT_COLLATION_NAME = " + sqlHex(state.collation) +
		" AND DEFAULT_ENCRYPTION = 'NO')" +
		" AND " + state.grants(restore) + " AND " + state.scope(restore)
	if restore {
		predicate += " AND " + state.schemaMatch("DATABASE()") + " AND " + writable
	} else {
		predicate += " AND " + state.portableSource()
	}
	return predicate
}

const writable = `@@GLOBAL.read_only = 0 AND @@GLOBAL.super_read_only = 0 AND @@SESSION.transaction_read_only = 0`
