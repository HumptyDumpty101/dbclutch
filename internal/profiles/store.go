package profiles

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

const profileSchemaVersion = 6

var errStaleProfile = errors.New("profile revision no longer current")
var errPinnedProfile = errors.New("profile is in use by a restore")

const profileColumns = `id, revision, engine, vendor, name, host, port, database_name,
	username, tls_mode, ca_pem, created_at, updated_at`

const profileTableFields = `
	id TEXT PRIMARY KEY NOT NULL,
	revision INTEGER NOT NULL CHECK (revision >= 1),
	engine TEXT NOT NULL,
	vendor TEXT NOT NULL,
	name TEXT NOT NULL,
	host TEXT NOT NULL,
	port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
	database_name TEXT NOT NULL,
	username TEXT NOT NULL,
	tls_mode TEXT NOT NULL CHECK (tls_mode IN ('verify-full', 'local-only')),
	created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
	updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`

const createProfilesWithCA = `CREATE TABLE profiles (` + profileTableFields + `,
	ca_pem TEXT NOT NULL DEFAULT '' CHECK (length(CAST(ca_pem AS BLOB)) <= 65536 AND (
		(((engine='mysql' AND vendor='oracle') OR (engine='mariadb' AND vendor='mariadb'))
			AND tls_mode='verify-full' AND ca_pem!='') OR
		(engine='postgresql' AND vendor='postgresql' AND ca_pem='')
	))
) STRICT;`

const addProfileCA = `ALTER TABLE profiles ADD COLUMN ca_pem TEXT NOT NULL DEFAULT ''
	CHECK (length(CAST(ca_pem AS BLOB)) <= 65536 AND (
		(engine='mysql' AND vendor='oracle' AND tls_mode='verify-full' AND ca_pem!='') OR
		(engine='postgresql' AND vendor='postgresql' AND ca_pem='')
	));`

// Keep foreign keys enabled throughout the migration. Renaming the old profile
// table redirects the old journal's references before the new tables are copied.
const migrateMariaDBCatalog = `
ALTER TABLE archives RENAME TO legacy_archives;
ALTER TABLE profiles RENAME TO legacy_profiles;
` + createProfilesWithCA + createArchiveJournal + `
INSERT INTO profiles (` + profileColumns + `) SELECT ` + profileColumns + ` FROM legacy_profiles;
INSERT INTO archives (` + archiveColumns + `) SELECT ` + archiveColumns + ` FROM legacy_archives;
DROP TABLE legacy_archives;
DROP TABLE legacy_profiles;
` + archiveIndexes + archiveIdentityTrigger

type Store struct {
	db *sql.DB

	mu     sync.Mutex
	pinned map[string]struct{}
}

// Open initializes the per-user catalog and upgrades its schema before use.
func Open(ctx context.Context, path string) (*Store, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve catalog path: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create catalog directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return nil, errors.New("invalid catalog directory")
	}
	// Existing entries can be shared. Refuse insecure Unix modes without
	// changing permissions. Windows uses per-user AppData ACLs instead.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("insecure catalog directory permissions")
	}
	info, err = os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		file, createErr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if createErr != nil && !errors.Is(createErr, os.ErrExist) {
			return nil, fmt.Errorf("create catalog file: %w", createErr)
		}
		if file != nil {
			if err := file.Close(); err != nil {
				return nil, fmt.Errorf("close new catalog file: %w", err)
			}
		}
		info, err = os.Lstat(path)
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("invalid catalog file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("insecure catalog file permissions")
	}

	// The driver applies these to any connection it opens, including a
	// replacement after cancellation or a driver error.
	db, err := sql.Open("sqlite", catalogDSN(path)+"&_pragma=busy_timeout(2000)&_pragma=foreign_keys(1)&_pragma=synchronous(FULL)")
	if err != nil {
		return nil, fmt.Errorf("open catalog: %w", err)
	}
	// One connection keeps writes and connection-scoped catalog settings consistent.
	db.SetMaxOpenConns(1)
	store := &Store{db: db}
	if err := store.initialize(ctx); err != nil {
		_ = db.Close() // Initialization already failed; preserve its actionable error.
		return nil, err
	}
	return store, nil
}

func catalogDSN(absolutePath string) string {
	// The driver parses literal '?' as a query delimiter. Escape the native
	// path without a URI authority so Windows drive and UNC paths survive
	// decoding unchanged. mode=rw leaves file creation to OpenFile above.
	path := url.URL{Path: absolutePath}
	return "file:" + path.EscapedPath() + "?mode=rw"
}

func (s *Store) initialize(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin catalog migration: %w", err)
	}
	defer tx.Rollback()

	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read catalog version: %w", err)
	}
	switch version {
	case 0:
		if _, err := tx.ExecContext(ctx, createProfilesWithCA+createArchiveJournal+archiveIndexes+archiveIdentityTrigger); err != nil {
			return fmt.Errorf("create profile catalog: %w", err)
		}
	case 1:
		// Drop the legacy operation role without changing identity or revision.
		if _, err := tx.ExecContext(ctx, "ALTER TABLE profiles DROP COLUMN role"); err != nil {
			return fmt.Errorf("remove legacy profile role: %w", err)
		}
	case 2, 3, 4, 5, profileSchemaVersion:
	default:
		return errors.New("unsupported catalog version")
	}
	if version > 0 && version < 3 {
		if _, err := tx.ExecContext(ctx, createArchiveJournal+archiveIndexes+archiveIdentityTrigger); err != nil {
			return fmt.Errorf("create archive journal: %w", err)
		}
	} else if version >= 3 && version < 5 {
		// PostgreSQL was the only vendor previously allowed to reserve archives.
		if _, err := tx.ExecContext(ctx, migrateArchiveJournal); err != nil {
			return fmt.Errorf("migrate archive identity: %w", err)
		}
	}
	if version > 0 && version < 4 {
		if _, err := tx.ExecContext(ctx, addProfileCA); err != nil {
			return fmt.Errorf("add profile CA: %w", err)
		}
	}
	if version > 0 && version < profileSchemaVersion {
		if _, err := tx.ExecContext(ctx, migrateMariaDBCatalog); err != nil {
			return fmt.Errorf("migrate MariaDB catalog: %w", err)
		}
	}
	if version < profileSchemaVersion {
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", profileSchemaVersion)); err != nil {
			return fmt.Errorf("set catalog version: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit catalog migration: %w", err)
	}
	return nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

type profileRow interface {
	Scan(dest ...any) error
}

func scanProfile(row profileRow) (Profile, error) {
	var p Profile
	endpoint := &p.Details.Endpoint
	err := row.Scan(&p.ID, &p.Revision, &p.Engine, &p.Vendor, &p.Details.Name,
		&endpoint.Host, &endpoint.Port, &endpoint.Database, &endpoint.Username, &endpoint.TLSMode, &endpoint.CAPEM, &p.CreatedAt, &p.UpdatedAt)
	return p, err
}

func (s *Store) list(ctx context.Context) ([]Profile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+profileColumns+` FROM profiles ORDER BY name COLLATE NOCASE, id`)
	if err != nil {
		return nil, fmt.Errorf("list catalog profiles: %w", err)
	}
	defer rows.Close()

	items := make([]Profile, 0)
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return nil, fmt.Errorf("read catalog profile: %w", err)
		}
		items = append(items, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read profile list: %w", err)
	}
	return items, nil
}

func (s *Store) save(ctx context.Context, input SaveInput) (Profile, error) {
	d := input.Details
	e := d.Endpoint
	if input.ID == "" {
		id, err := uuid.NewRandom()
		if err != nil {
			return Profile{}, fmt.Errorf("allocate profile ID: %w", err)
		}
		row := s.db.QueryRowContext(ctx, `INSERT INTO profiles
			(id, revision, engine, vendor, name, host, port, database_name, username, tls_mode, ca_pem)
			VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING `+profileColumns,
			id.String(), input.Engine, input.Vendor, d.Name, e.Host, e.Port, e.Database, e.Username, e.TLSMode, e.CAPEM)
		return scanProfile(row)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, pinned := s.pinned[input.ID]; pinned {
		return Profile{}, errPinnedProfile
	}
	row := s.db.QueryRowContext(ctx, `UPDATE profiles
		SET name=?, host=?, port=?, database_name=?, username=?, tls_mode=?, ca_pem=?,
		revision=revision+1, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
		WHERE id=? AND revision=? AND engine=? AND vendor=? RETURNING `+profileColumns,
		d.Name, e.Host, e.Port, e.Database, e.Username, e.TLSMode, e.CAPEM, input.ID, input.Revision, input.Engine, input.Vendor)
	p, err := scanProfile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Profile{}, errStaleProfile
	}
	return p, err
}

// PinProfile loads a current revision and prevents edits until the caller releases it.
func (s *Store) PinProfile(ctx context.Context, id string, revision int) (Profile, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, pinned := s.pinned[id]; pinned {
		return Profile{}, nil, errPinnedProfile
	}
	profile, err := s.BackupProfile(ctx, id, revision)
	if err != nil {
		return Profile{}, nil, err
	}
	// A catalog transaction cannot span the potentially long native restore.
	if s.pinned == nil {
		s.pinned = make(map[string]struct{})
	}
	s.pinned[id] = struct{}{}
	return profile, sync.OnceFunc(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.pinned, id)
	}), nil
}
