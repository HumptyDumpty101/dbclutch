package mariadb

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/postgres"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
	"github.com/HumptyDumpty101/dbclutch/internal/tooling"
)

var ErrUsed = errors.New("MariaDB backup has already been used or closed")

type Backup struct {
	source   archive.Source
	producer archive.Producer
	state    catalog
	pair     tooling.Pair
	endpoint profiles.Endpoint
	creds    *postgres.CredentialStore
	ctx      context.Context
	cancel   context.CancelFunc

	mu       sync.Mutex
	password string
	used     bool
}

// PrepareBackup checks source identity, schema scope, and the pinned native pair.
func PrepareBackup(ctx context.Context, bundleRoot string, credentials *postgres.CredentialStore, endpoint profiles.Endpoint, password string) (*Backup, error) {
	if credentials == nil {
		return nil, ErrCredentials
	}
	checkCtx, done := context.WithTimeout(ctx, checkTimeout)
	defer done()
	session, err := connect(checkCtx, endpoint, password)
	if err != nil {
		return nil, err
	}
	defer session.Close()
	state, err := inspectCatalog(checkCtx, session, endpoint, false)
	if err != nil {
		return nil, err
	}
	if err := verifyGrants(checkCtx, session.Conn, state, false); err != nil {
		return nil, err
	}
	if err := inspectSourceScope(checkCtx, session.Conn, state); err != nil {
		return nil, err
	}
	pair, err := tooling.Resolve(checkCtx, bundleRoot, state.identity.Server)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	return &Backup{
		source: archive.Source{
			Engine: string(state.identity.Server.Engine()), Vendor: string(state.identity.Server.Vendor()),
			Database: state.identity.Database, ServerVersion: state.identity.Server.Version(),
			Charset: state.charset, Collation: state.collation,
		},
		producer: archive.Producer{
			BundleID: pair.BundleID(), DumpTool: pair.DumpTool(), DumpVersion: pair.DumpVersion(),
			RestoreVersion: pair.RestoreVersion(), FormatID: string(pair.Format()),
		},
		state: state, pair: pair, endpoint: endpoint, creds: credentials, ctx: ctx, cancel: cancel, password: password,
	}, nil
}

func (backup *Backup) Source() archive.Source     { return backup.source }
func (backup *Backup) Producer() archive.Producer { return backup.producer }
func (backup *Backup) Identity() Identity {
	return Identity{backup.state.identity.ServerFingerprint, backup.state.identity.LowerCaseTableNames}
}

// Close cancels an active dump and releases the retained password.
func (backup *Backup) Close() {
	if backup.cancel == nil {
		return
	}
	backup.cancel()
	backup.mu.Lock()
	defer backup.mu.Unlock()
	backup.password = ""
	backup.used = true
}

// Produce uses one native InnoDB transaction, with source DDL paused by the operator.
func (backup *Backup) Produce(ctx context.Context, dst io.Writer) error {
	if dst == nil {
		return ErrInput
	}
	backup.mu.Lock()
	defer backup.mu.Unlock()
	if backup.used || backup.cancel == nil {
		return ErrUsed
	}
	backup.used = true
	password := backup.password
	backup.password = ""
	defer backup.cancel()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(backup.ctx, cancel)
	defer stop()
	if err := backup.ctx.Err(); err != nil {
		return err
	}

	// A changed schema can invalidate tablespace and actor proof between
	// preview and production. The caller must keep source DDL paused.
	checkCtx, checked := context.WithTimeout(ctx, checkTimeout)
	session, err := connect(checkCtx, backup.endpoint, password)
	if err != nil {
		checked()
		return err
	}
	fresh, err := inspectCatalog(checkCtx, session, backup.endpoint, false)
	if err == nil && fresh != backup.state {
		err = ErrIdentity
	}
	if err == nil {
		err = verifyGrants(checkCtx, session.Conn, fresh, false)
	}
	if err == nil {
		err = inspectSourceScope(checkCtx, session.Conn, fresh)
	}
	_ = session.Close()
	checked()
	if err != nil {
		return err
	}

	flags, err := dumpArgs(fresh)
	if err != nil {
		return err
	}

	var nativeErr error
	cleanupErr := backup.creds.WithMySQLJob(clientOptions(backup.endpoint.Username, password), []byte(backup.endpoint.CAPEM), func(paths postgres.MySQLCredentialPaths) error {
		tool, err := backup.pair.DumpPath(ctx)
		if err != nil {
			nativeErr = err
			return nil
		}
		command := nativeCommand(ctx, tool, paths, backup.endpoint, fresh.leafFingerprint, flags)
		command.Stdout = dst
		// Native diagnostics can include object names, SQL or connection details.
		if err := command.Run(); err != nil {
			nativeErr = safeError(ctx, err, ErrDump)
		} else {
			nativeErr = ctx.Err()
		}
		return nil
	})
	if cleanupErr != nil {
		cleanupErr = ErrCredentials
	}
	return errors.Join(nativeErr, cleanupErr)
}

const maxInitBytes = 4096

func dumpArgs(state catalog) ([]string, error) {
	// The pinned dump evaluates one SET after authenticating and disabling
	// reconnect, before choosing a database or emitting any SQL. The scalar
	// subquery raises an error on refusal, which a MariaDB DO would clear.
	guard := "SET @dbc_source_verified=IF(" + state.gate(false) + ",1,(SELECT 1 UNION ALL SELECT 2))"
	if len(guard) > maxInitBytes {
		return nil, ErrIdentity
	}
	return []string{
		"--init-command=" + guard, "--single-transaction", "--quick", "--skip-lock-tables", "--skip-add-locks",
		"--skip-add-drop-table", "--skip-disable-keys", "--no-tablespaces",
		"--skip-triggers", "--skip-routines", "--skip-events", "--hex-blob", "--skip-force",
		"--skip-comments", "--skip-dump-date", state.identity.Database,
	}, nil
}

const tableBatch = 64

var layoutClauses = regexp.MustCompile(`(?i)(?:\bTABLESPACE\b|\b(?:DATA|INDEX)\s+DIRECTORY\b|\b(?:ENCRYPTED|ENCRYPTION_KEY_ID|PAGE_COMPRESSED|PAGE_COMPRESSION_LEVEL|CONNECTION)\s*=|\bSTORAGE\s+(?:DISK|MEMORY)\b|\bENCRYPTION\s*=)`)
var quotedDDLValue = regexp.MustCompile("`(?:[^`]|``)*`|\"(?:[^\"\\\\]|\\\\.|\"\")*\"|'(?:[^'\\\\]|\\\\.|'')*'")

func inspectSourceScope(ctx context.Context, conn *sql.Conn, state catalog) error {
	var supported bool
	if err := conn.QueryRowContext(ctx, "SELECT ("+state.scope(false)+") AND "+state.portableSource()).Scan(&supported); err != nil {
		return safeError(ctx, err, ErrVisibility)
	}
	if !supported {
		return ErrScope
	}
	if _, err := conn.ExecContext(ctx, "SET SESSION sql_quote_show_create = 1"); err != nil {
		return safeError(ctx, err, ErrVisibility)
	}

	// SHOW CREATE preserves explicit placement—including partition-level
	// clauses—in executable comments even when native dump omits tablespaces.
	query := "SELECT TABLE_NAME FROM information_schema.TABLES WHERE " + state.schemaMatch("TABLE_SCHEMA") +
		" AND BINARY TABLE_NAME > BINARY ? ORDER BY BINARY TABLE_NAME LIMIT " + strconv.Itoa(tableBatch)
	for after := ""; ; {
		rows, err := conn.QueryContext(ctx, query, after)
		if err != nil {
			return safeError(ctx, err, ErrVisibility)
		}
		names := make([]string, 0, tableBatch)
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				_ = rows.Close() // Classification deliberately omits server-controlled text.
				return safeError(ctx, err, ErrVisibility)
			}
			names = append(names, name)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return safeError(ctx, err, ErrVisibility)
		}
		for _, name := range names {
			var shown, ddl string
			if err := conn.QueryRowContext(ctx, "SHOW CREATE TABLE "+quoteIdentifier(state.identity.Database)+"."+quoteIdentifier(name)).Scan(&shown, &ddl); err != nil {
				return safeError(ctx, err, ErrVisibility)
			}
			if shown != name || !portableDDL(ddl) {
				return ErrScope
			}
		}
		if len(names) < tableBatch {
			return nil
		}
		after = names[len(names)-1]
	}
}

func portableDDL(ddl string) bool {
	return !layoutClauses.MatchString(quotedDDLValue.ReplaceAllString(ddl, "''"))
}

func quoteIdentifier(value string) string {
	return "`" + strings.ReplaceAll(value, "`", "``") + "`"
}
