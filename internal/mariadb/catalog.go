package mariadb

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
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
	ErrInput          = errors.New("invalid MariaDB operation input")
	ErrConnection     = errors.New("could not connect to MariaDB")
	ErrAuthentication = errors.New("MariaDB authentication failed")
	ErrTLS            = errors.New("could not verify the MariaDB TLS connection")
	ErrIdentity       = errors.New("could not verify the MariaDB session identity")
	ErrVisibility     = errors.New("MariaDB requires direct privileges that establish complete schema visibility")
	ErrScope          = errors.New("MariaDB source contains objects outside the supported InnoDB backup scope")
	ErrCredentials    = errors.New("could not manage private MariaDB credentials")
	ErrDump           = errors.New("MariaDB backup failed")

	hostPattern   = regexp.MustCompile(`^[A-Za-z0-9.%_:/-]{1,255}$`)
	localePattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
)

type Identity struct {
	ServerFingerprint   string
	LowerCaseTableNames int
}

type catalog struct {
	identity        profiles.MariaDBIdentity
	leafFingerprint string
	actorDigest     string
	loginDigest     string
	comment         string
	charset         string
	collation       string
}

const directSession = `CURRENT_ROLE() IS NULL AND @@proxy_user IS NULL AND @@external_user IS NULL AND @@GLOBAL.init_connect = ''`

const sessionSQL = `SELECT CURRENT_USER(), USER(), (` + directSession + `), @@GLOBAL.version_comment,
	DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME
	FROM information_schema.SCHEMATA WHERE BINARY SCHEMA_NAME = BINARY ?`

func connect(ctx context.Context, endpoint profiles.Endpoint, password string) (*profiles.MariaDBSession, error) {
	session, err := profiles.OpenMariaDB(ctx, endpoint, password)
	if err != nil {
		return nil, safeError(ctx, err, ErrConnection)
	}
	return session, nil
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
	case errors.Is(err, profiles.ErrInvalidMariaDBInput):
		return ErrInput
	case errors.Is(err, profiles.ErrMariaDBIdentity), errors.Is(err, profiles.ErrMariaDBDatabase):
		return ErrIdentity
	case errors.Is(err, driver.ErrNoTLS), errors.As(err, &certificateError), errors.As(err, &recordError), errors.As(err, &tlsAlert):
		return ErrTLS
	case errors.As(err, &serverError) && serverError.Number == 1045:
		return ErrAuthentication
	default:
		return fallback
	}
}

func inspectCatalog(ctx context.Context, session *profiles.MariaDBSession, endpoint profiles.Endpoint, restore bool) (catalog, error) {
	identity, err := profiles.ReadMariaDBIdentity(ctx, session.Conn, endpoint.Database)
	if err != nil {
		return catalog{}, safeError(ctx, err, ErrIdentity)
	}
	state := catalog{identity: identity, leafFingerprint: session.LeafFingerprint}
	var actor, login string
	var direct bool
	if err := session.Conn.QueryRowContext(ctx, sessionSQL, identity.Database).Scan(
		&actor, &login, &direct, &state.comment, &state.charset, &state.collation,
	); err != nil {
		return catalog{}, safeError(ctx, err, ErrIdentity)
	}
	if !direct || !directAccount(actor, login, endpoint.Username) {
		return catalog{}, ErrVisibility
	}
	if !localePattern.MatchString(state.charset) || !localePattern.MatchString(state.collation) {
		if restore {
			return catalog{}, ErrTargetLocale
		}
		return catalog{}, ErrScope
	}
	state.actorDigest = fingerprint(actor)
	state.loginDigest = fingerprint(login)
	return state, nil
}

func fingerprint(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func directAccount(actor, login, username string) bool {
	host, ok := strings.CutPrefix(actor, username+"@")
	peer, loginMatches := strings.CutPrefix(login, username+"@")
	return ok && hostPattern.MatchString(host) && loginMatches && peer != "" && len(peer) <= 255
}

const (
	accountHost = `SUBSTRING_INDEX(CURRENT_USER(),'@',-1)`
	accountUser = `LEFT(CURRENT_USER(),LENGTH(CURRENT_USER())-LENGTH(` + accountHost + `)-1)`
	grantee     = `BINARY GRANTEE = BINARY CONCAT(0x27,` + accountUser + `,0x274027,` + accountHost + `,0x27)`
	showPublic  = "SHOW GRANTS FOR PUBLIC"
)

func verifyGrants(ctx context.Context, conn *sql.Conn, state catalog, restore bool) error {
	var granted bool
	if err := conn.QueryRowContext(ctx, "SELECT "+state.grants(restore)).Scan(&granted); err != nil || !granted {
		return safeError(ctx, err, ErrVisibility)
	}
	if restore {
		// The PUBLIC-only statement returns no rows for an ungranted PUBLIC
		// role. Account SHOW GRANTS can return stored authentication hashes.
		rows, err := conn.QueryContext(ctx, showPublic)
		if err != nil {
			return safeError(ctx, err, ErrVisibility)
		}
		hasPublic := rows.Next()
		if err := errors.Join(rows.Err(), rows.Close()); err != nil || hasPublic {
			return safeError(ctx, err, ErrVisibility)
		}
	}
	return nil
}

func (state catalog) grants(restore bool) string {
	db := state.lookupSchema()
	key := sqlHex(strings.ReplaceAll(db, "_", `\_`))
	sameUser := "BINARY User=BINARY " + accountUser
	exactKey := sameUser + " AND LOWER(Host)=LOWER(" + accountHost + ") AND BINARY Db=" + key
	candidates := "(" + sameUser + " OR User='')"
	privileges := "'SELECT','SHOW VIEW','TRIGGER','EVENT','SHOW CREATE ROUTINE'"
	count := 5
	if restore {
		privileges += ",'CREATE','INSERT','REFERENCES'"
		count += 3
	} else {
		// MariaDB picks the best matching schema ACL for this login. Do not
		// infer visibility by pooling grants on overlapping host or DB patterns.
		pattern := "Db"
		if state.identity.LowerCaseTableNames != 0 {
			pattern = "LOWER(Db)"
		}
		candidates += " AND (Db='' OR BINARY '" + db + "' LIKE BINARY " + pattern + " ESCAPE 0x5c)"
	}
	predicate := fmt.Sprintf(`(SELECT COUNT(DISTINCT PRIVILEGE_TYPE) FROM information_schema.SCHEMA_PRIVILEGES
		WHERE %s AND BINARY TABLE_SCHEMA=%s AND PRIVILEGE_TYPE IN (%s))=%d
		AND EXISTS(SELECT 1 FROM mysql.db WHERE %s)
		AND NOT EXISTS(SELECT 1 FROM mysql.db WHERE %s AND NOT (%s))`,
		grantee, key, privileges, count, exactKey, candidates, exactKey)
	if restore {
		predicate += fmt.Sprintf(` AND NOT EXISTS(SELECT 1 FROM information_schema.SCHEMA_PRIVILEGES WHERE %s
			AND (BINARY TABLE_SCHEMA<>%s OR PRIVILEGE_TYPE NOT IN (%s) OR IS_GRANTABLE<>'NO'))`, grantee, key, privileges)
		predicate += confinedAccount(sameUser)
	}
	return predicate
}

func confinedAccount(sameUser string) string {
	// Query only grant metadata and the User column of global_priv. Its JSON
	// Priv column and the mysql.user compatibility view can carry auth data.
	return ` AND (SELECT COUNT(User) FROM mysql.global_priv WHERE ` + sameUser + `)=1
		AND NOT EXISTS(SELECT 1 FROM information_schema.APPLICABLE_ROLES WHERE ROLE_NAME IS NOT NULL)
		AND NOT EXISTS(SELECT 1 FROM information_schema.USER_PRIVILEGES WHERE ` + grantee + `
			AND (PRIVILEGE_TYPE<>'USAGE' OR IS_GRANTABLE<>'NO'))
		AND NOT EXISTS(SELECT 1 FROM information_schema.TABLE_PRIVILEGES WHERE ` + grantee + `)
		AND NOT EXISTS(SELECT 1 FROM mysql.procs_priv WHERE ` + sameUser + `)
		AND NOT EXISTS(SELECT 1 FROM mysql.proxies_priv WHERE ` + sameUser + `)
		AND (SELECT COUNT(*) FROM information_schema.COLUMN_PRIVILEGES WHERE ` + grantee + `)=7
		AND (SELECT COUNT(*) FROM information_schema.COLUMN_PRIVILEGES WHERE ` + grantee + `
			AND PRIVILEGE_TYPE='SELECT' AND IS_GRANTABLE='NO' AND (
				(BINARY TABLE_SCHEMA='dbclutch_identity' AND BINARY TABLE_NAME='instance' AND BINARY COLUMN_NAME='instance_id')
				OR (BINARY TABLE_SCHEMA='mysql' AND (
					(BINARY TABLE_NAME='db' AND BINARY COLUMN_NAME IN ('Host','Db','User'))
					OR (BINARY TABLE_NAME IN ('global_priv','procs_priv','proxies_priv') AND BINARY COLUMN_NAME='User')))))=7`
}

func sqlHex(value string) string {
	return "0x" + hex.EncodeToString([]byte(value))
}

func (state catalog) lookupSchema() string {
	db := state.identity.Database
	if state.identity.LowerCaseTableNames != 0 {
		db = strings.ToLower(db)
	}
	return db
}

func (state catalog) schemaMatch(column string) string {
	if state.identity.LowerCaseTableNames != 0 {
		column = "LOWER(" + column + ")"
	}
	// All schema names have been validated against the ASCII profile grammar.
	return "BINARY " + column + "='" + state.lookupSchema() + "'"
}

func (state catalog) scope(restore bool) string {
	tables := "NOT EXISTS(SELECT 1 FROM information_schema.TABLES WHERE " + state.schemaMatch("TABLE_SCHEMA")
	if !restore {
		tables += " AND (TABLE_TYPE<>'BASE TABLE' OR ENGINE IS NULL OR ENGINE<>'InnoDB')"
	}
	return tables + ")" +
		" AND NOT EXISTS(SELECT 1 FROM information_schema.TRIGGERS WHERE " + state.schemaMatch("TRIGGER_SCHEMA") + ")" +
		" AND NOT EXISTS(SELECT 1 FROM information_schema.ROUTINES WHERE " + state.schemaMatch("ROUTINE_SCHEMA") + ")" +
		" AND NOT EXISTS(SELECT 1 FROM information_schema.EVENTS WHERE " + state.schemaMatch("EVENT_SCHEMA") + ")"
}

func (state catalog) portableSource() string {
	return "NOT EXISTS(SELECT 1 FROM information_schema.KEY_COLUMN_USAGE WHERE " + state.schemaMatch("TABLE_SCHEMA") +
		" AND REFERENCED_TABLE_SCHEMA IS NOT NULL AND NOT (" + state.schemaMatch("REFERENCED_TABLE_SCHEMA") + "))" +
		" AND @@SESSION.sql_mode NOT REGEXP '(^|,)(NO_(DIR_IN_CREATE|TABLE_OPTIONS|FIELD_OPTIONS|KEY_OPTIONS|BACKSLASH_ESCAPES)|MYSQL323|MYSQL40)(,|$)'"
}

func (state catalog) gate(restore bool) string {
	identity := state.identity
	predicate := "(SELECT COUNT(instance_id)=1 AND MAX(SHA2(CONCAT('" + profiles.MariaDBFingerprintDomain + "',instance_id),256))='" + identity.ServerFingerprint + "' FROM " + profiles.MariaDBIdentityTable + ")" +
		" AND BINARY @@GLOBAL.version=" + sqlHex(identity.Server.Version()) +
		" AND BINARY @@GLOBAL.version_comment=" + sqlHex(state.comment) +
		" AND @@GLOBAL.lower_case_table_names=" + strconv.Itoa(identity.LowerCaseTableNames) +
		" AND SHA2(CURRENT_USER(),256)='" + state.actorDigest + "'" +
		" AND SHA2(USER(),256)='" + state.loginDigest + "'" +
		" AND " + directSession +
		" AND EXISTS(SELECT 1 FROM information_schema.SCHEMATA WHERE BINARY SCHEMA_NAME='" + identity.Database +
		"' AND BINARY DEFAULT_CHARACTER_SET_NAME='" + state.charset + "' AND BINARY DEFAULT_COLLATION_NAME='" + state.collation + "')" +
		" AND " + state.grants(restore) + " AND " + state.scope(restore)
	if restore {
		return predicate + " AND BINARY DATABASE()='" + identity.Database + "' AND " + writable
	}
	return predicate + " AND " + state.portableSource()
}

const writable = `@@GLOBAL.read_only=0 AND @@SESSION.transaction_read_only=0`
