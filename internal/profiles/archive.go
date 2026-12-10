package profiles

import (
	"context"
	"database/sql"
	"errors"
)

const createArchives = `
CREATE TABLE archives (
	id TEXT PRIMARY KEY NOT NULL,
	profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE RESTRICT,
	profile_revision INTEGER NOT NULL CHECK (profile_revision >= 1),
	basename TEXT NOT NULL,
	partial_name TEXT NOT NULL,
	partial_key TEXT NOT NULL DEFAULT '',
	created_at_utc TEXT NOT NULL,
	state TEXT NOT NULL DEFAULT 'writing' CHECK (state IN ('writing', 'staged', 'ready', 'failed')),
	size_bytes INTEGER NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
	sha256 TEXT NOT NULL DEFAULT '',
	cluster_fingerprint TEXT NOT NULL CHECK (length(cluster_fingerprint) = 64),
	database_oid INTEGER NOT NULL CHECK (database_oid BETWEEN 1 AND 4294967295),
	failure_code TEXT NOT NULL DEFAULT '',
	UNIQUE (profile_id, basename),
	UNIQUE (profile_id, partial_name),
	CHECK (state NOT IN ('staged', 'ready') OR (size_bytes > 0 AND length(sha256) = 64)),
	CHECK (state != 'staged' OR partial_key != ''),
	CHECK ((state = 'failed') = (failure_code != ''))
) STRICT;
CREATE INDEX archives_profile_ready ON archives(profile_id, created_at_utc DESC, id) WHERE state = 'ready';
CREATE INDEX archives_recovery ON archives(id)
	WHERE state IN ('writing', 'staged') OR partial_key != '';
`

type ArchiveState string

const (
	ArchiveWriting ArchiveState = "writing"
	ArchiveStaged  ArchiveState = "staged"
	ArchiveReady   ArchiveState = "ready"
	ArchiveFailed  ArchiveState = "failed"
)

type ArchiveReservation struct {
	ID                 string
	ProfileID          string
	ProfileRevision    int
	Basename           string
	PartialName        string
	CreatedAtUTC       string
	ClusterFingerprint string
	DatabaseOID        uint32
}

type ArchiveRecovery struct {
	ID           string
	ProfileID    string
	Basename     string
	PartialName  string
	CreatedAtUTC string
	State        ArchiveState
	PartialKey   string
	SizeBytes    int64
	SHA256       string
}

type ArchiveSummary struct {
	ID           string `json:"id"`
	ProfileID    string `json:"profileId"`
	CreatedAtUTC string `json:"createdAtUTC"`
	SizeBytes    int64  `json:"sizeBytes"`
	FileName     string `json:"fileName"`
}

var ErrProfileChanged = errors.New("saved profile revision is no longer current")
var ErrArchiveNotReady = errors.New("backup is absent or unavailable for restore")
var errArchiveTransition = errors.New("archive journal transition is no longer current")

type RestoreArchive struct {
	ID                 string
	ProfileID          string
	Basename           string
	CreatedAtUTC       string
	SizeBytes          int64
	SHA256             string
	ClusterFingerprint string
	DatabaseOID        uint32
}

// ReadyArchive loads a completed backup and its immutable restore identity.
func (s *Store) ReadyArchive(ctx context.Context, id string) (RestoreArchive, error) {
	var entry RestoreArchive
	err := s.db.QueryRowContext(ctx, `SELECT id, profile_id, basename, created_at_utc, size_bytes,
		sha256, cluster_fingerprint, database_oid FROM archives WHERE id=? AND state='ready'`, id).
		Scan(&entry.ID, &entry.ProfileID, &entry.Basename, &entry.CreatedAtUTC, &entry.SizeBytes,
			&entry.SHA256, &entry.ClusterFingerprint, &entry.DatabaseOID)
	if errors.Is(err, sql.ErrNoRows) {
		return RestoreArchive{}, ErrArchiveNotReady
	}
	return entry, err
}

// BackupProfile loads the selected revision of a saved profile.
func (s *Store) BackupProfile(ctx context.Context, id string, revision int) (Profile, error) {
	profile, err := scanProfile(s.db.QueryRowContext(ctx, `SELECT `+profileColumns+
		` FROM profiles WHERE id=? AND revision=?`, id, revision))
	if errors.Is(err, sql.ErrNoRows) {
		return Profile{}, ErrProfileChanged
	}
	return profile, err
}

// ReserveArchive binds a journal entry to the live source identity and selected profile revision.
func (s *Store) ReserveArchive(ctx context.Context, entry ArchiveReservation) error {
	result, err := s.db.ExecContext(ctx, `INSERT INTO archives
		(id, profile_id, profile_revision, basename, partial_name, created_at_utc, cluster_fingerprint, database_oid)
		SELECT ?, id, revision, ?, ?, ?, ?, ? FROM profiles WHERE id=? AND revision=?`,
		entry.ID, entry.Basename, entry.PartialName, entry.CreatedAtUTC, entry.ClusterFingerprint,
		entry.DatabaseOID, entry.ProfileID, entry.ProfileRevision)
	return changedRow(result, err, ErrProfileChanged)
}

// IdentifyArchivePartial records which exclusively created file recovery may remove.
func (s *Store) IdentifyArchivePartial(ctx context.Context, id, key string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE archives SET partial_key=?
		WHERE id=? AND state='writing' AND partial_key=''`, key, id)
	return changedRow(result, err, errArchiveTransition)
}

// StageArchive binds the verified bytes before the final basename can be published.
func (s *Store) StageArchive(ctx context.Context, id string, size int64, digest string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE archives SET state='staged', size_bytes=?, sha256=?
		WHERE id=? AND state='writing' AND partial_key!=''`, size, digest, id)
	return changedRow(result, err, errArchiveTransition)
}

// CompleteArchive makes a published archive visible to the app.
func (s *Store) CompleteArchive(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE archives SET state='ready' WHERE id=? AND state='staged'`, id)
	return changedRow(result, err, errArchiveTransition)
}

// FailArchive records the safe disposition of an unfinished backup.
func (s *Store) FailArchive(ctx context.Context, id string, state ArchiveState, code string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE archives SET state='failed', failure_code=?
		WHERE id=? AND state=? AND state IN ('writing','staged')`, code, id, state)
	return changedRow(result, err, errArchiveTransition)
}

// ClearArchivePartial removes the recovery reference after partial cleanup or refusal.
func (s *Store) ClearArchivePartial(ctx context.Context, id, key string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE archives SET partial_key=''
		WHERE id=? AND partial_key=? AND state IN ('ready','failed')`, id, key)
	return changedRow(result, err, errArchiveTransition)
}

func changedRow(result sql.Result, err, unchanged error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return unchanged
	}
	return err
}

// NextArchiveRecovery loads one pending journal entry after the given ID.
func (s *Store) NextArchiveRecovery(ctx context.Context, after string) (ArchiveRecovery, bool, error) {
	var entry ArchiveRecovery
	err := s.db.QueryRowContext(ctx, `SELECT id, profile_id, basename, partial_name, created_at_utc,
		state, partial_key, size_bytes, sha256 FROM archives
		WHERE id>? AND (state IN ('writing','staged') OR partial_key!='') ORDER BY id LIMIT 1`, after).
		Scan(&entry.ID, &entry.ProfileID, &entry.Basename, &entry.PartialName, &entry.CreatedAtUTC,
			&entry.State, &entry.PartialKey, &entry.SizeBytes, &entry.SHA256)
	if errors.Is(err, sql.ErrNoRows) {
		return ArchiveRecovery{}, false, nil
	}
	return entry, err == nil, err
}

// ListReadyArchives lists a saved profile's completed catalog entries.
func (s *Store) ListReadyArchives(ctx context.Context, profileID string) ([]ArchiveSummary, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, profile_id, created_at_utc, size_bytes, basename FROM archives
		WHERE profile_id=? AND state='ready' ORDER BY created_at_utc DESC, id`, profileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ArchiveSummary, 0)
	for rows.Next() {
		var item ArchiveSummary
		if err := rows.Scan(&item.ID, &item.ProfileID, &item.CreatedAtUTC, &item.SizeBytes, &item.FileName); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
