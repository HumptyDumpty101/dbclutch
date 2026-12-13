package backups

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
)

const (
	catalogTime = "2006-01-02T15:04:05.000000000Z"
	nameTime    = "20060102T150405Z"
	archiveSize = 1 << 40
)

var finalLabel = regexp.MustCompile(`^db-[a-z0-9]+(-[a-z0-9]+)*$`)

type journal struct {
	store    *profiles.Store
	root     *storageDir
	archives *storageDir
	sync     func(*storageDir) error
}

func (j *journal) recover(ctx context.Context) error {
	var after string
	for {
		entry, pending, err := j.store.NextArchiveRecovery(ctx, after)
		if err != nil || !pending {
			return err
		}
		if err := j.recoverEntry(ctx, entry); err != nil {
			return err
		}
		after = entry.ID
	}
}

func (j *journal) recoverEntry(ctx context.Context, entry profiles.ArchiveRecovery) error {
	if !validEntry(entry) {
		return j.abandon(ctx, entry, StatusIntegrity)
	}
	if entry.State == profiles.ArchiveWriting {
		if err := j.store.FailArchive(ctx, entry.ID, entry.State, string(StatusInterrupted)); err != nil {
			return err
		}
		entry.State = profiles.ArchiveFailed
	}
	if entry.PartialKey == "" {
		return nil
	}
	dir, err := openPrivateDir(j.archives, entry.ProfileID, false)
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, errUnsafeFile):
		return j.abandon(ctx, entry, StatusIntegrity)
	case err != nil:
		return err
	}
	if entry.State == profiles.ArchiveStaged {
		return errors.Join(j.reconcile(ctx, dir, entry), dir.Close())
	}
	return errors.Join(j.cleanPartial(ctx, dir, entry), dir.Close())
}

func (j *journal) reconcile(ctx context.Context, dir *storageDir, entry profiles.ArchiveRecovery) error {
	exists, matches, err := inspectFile(ctx, dir, entry.Basename, expectedPublishedKey(entry), entry)
	if err != nil {
		return err
	}
	if exists && !matches {
		legacy, err := removeLegacyPartial(ctx, dir, entry)
		if err != nil {
			return err
		}
		if legacy {
			return j.complete(ctx, dir, entry, false)
		}
		return j.failStaged(ctx, dir, entry, StatusCollision)
	}
	if !exists {
		partial, err := matchingPartial(ctx, dir, entry)
		if errors.Is(err, errUnsafeFile) {
			return j.abandon(ctx, entry, StatusIntegrity)
		}
		if err != nil {
			return err
		}
		if partial == nil {
			return j.abandon(ctx, entry, StatusIntegrity)
		}
		err = publishPartial(ctx, dir, partial, entry)
		if closeErr := partial.Close(); closeErr != nil {
			return errors.Join(err, closeErr)
		}
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return j.failStaged(ctx, dir, entry, StatusCollision)
			}
			if errors.Is(err, errUnsafeFile) {
				return j.abandon(ctx, entry, StatusIntegrity)
			}
			return err
		}
	}
	return j.complete(ctx, dir, entry, !exists)
}

func (j *journal) failStaged(ctx context.Context, dir *storageDir, entry profiles.ArchiveRecovery, code Status) error {
	if err := j.store.FailArchive(ctx, entry.ID, entry.State, string(code)); err != nil {
		return err
	}
	return j.cleanPartial(ctx, dir, entry)
}

func (j *journal) complete(ctx context.Context, dir *storageDir, entry profiles.ArchiveRecovery, partialVerified bool) error {
	if err := j.sync(dir); err != nil {
		return err
	}
	if err := j.store.CompleteArchive(ctx, entry.ID); err != nil {
		return err
	}
	entry.State = profiles.ArchiveReady
	if partialVerified {
		// Matching file identity suffices after this call verified the partial.
		entry.SizeBytes = 0
	}
	// The ready commit is authoritative. Leave failed cleanup for recovery.
	_ = j.cleanPartial(ctx, dir, entry)
	return nil
}

func (j *journal) abandon(ctx context.Context, entry profiles.ArchiveRecovery, code Status) error {
	if entry.State == profiles.ArchiveStaged || entry.State == profiles.ArchiveWriting {
		if err := j.store.FailArchive(ctx, entry.ID, entry.State, string(code)); err != nil {
			return err
		}
	}
	if entry.PartialKey != "" {
		return j.store.ClearArchivePartial(ctx, entry.ID, entry.PartialKey)
	}
	return nil
}

func (j *journal) cleanPartial(ctx context.Context, dir *storageDir, entry profiles.ArchiveRecovery) error {
	if entry.PartialKey == "" {
		return nil
	}
	partial, err := matchingPartial(ctx, dir, entry)
	if errors.Is(err, errUnsafeFile) {
		if entry.State == profiles.ArchiveReady {
			removed, err := removeLegacyPartial(ctx, dir, entry)
			if err != nil {
				return err
			}
			if removed {
				if err := j.sync(dir); err != nil {
					return err
				}
			}
		}
		return j.store.ClearArchivePartial(ctx, entry.ID, entry.PartialKey)
	}
	if err != nil {
		return err
	}
	if partial != nil {
		removeErr := removePartial(partial, dir, entry.PartialName)
		if errors.Is(removeErr, os.ErrNotExist) {
			removeErr = nil
		}
		if err := errors.Join(removeErr, partial.Close()); err != nil {
			return err
		}
		if err := j.sync(dir); err != nil {
			return err
		}
	}
	return j.store.ClearArchivePartial(ctx, entry.ID, entry.PartialKey)
}

func validEntry(entry profiles.ArchiveRecovery) bool {
	return validID(entry.ProfileID) && validArchiveName(entry.ID, entry.CreatedAtUTC, entry.Basename) &&
		entry.PartialName == partialName(entry.ID)
}

func validArchiveName(id, createdAtUTC, basename string) bool {
	if !validID(id) {
		return false
	}
	createdAt, err := time.Parse(catalogTime, createdAtUTC)
	if err != nil {
		return false
	}
	suffix := "-" + createdAt.Format(nameTime) + "-" + id + ".dbclutch"
	label, ok := strings.CutSuffix(basename, suffix)
	return ok && len(label) <= 51 && finalLabel.MatchString(label)
}

func partialName(id string) string { return "." + id + ".partial" }

func matchingPartial(ctx context.Context, dir *storageDir, entry profiles.ArchiveRecovery) (*os.File, error) {
	file, err := openPartial(dir, entry.PartialName)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, err
	}
	matches, err := fileMatches(ctx, file, entry.PartialKey, entry)
	if err != nil || !matches {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

func inspectFile(ctx context.Context, dir *storageDir, name, key string, entry profiles.ArchiveRecovery) (exists, matches bool, err error) {
	file, err := openPrivateFile(dir, name)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, false, nil
	case errors.Is(err, errUnsafeFile):
		return true, false, nil
	case err != nil:
		return false, false, err
	}
	matches, err = fileMatches(ctx, file, key, entry)
	return true, matches, errors.Join(err, file.Close())
}

func fileMatches(ctx context.Context, file *os.File, key string, entry profiles.ArchiveRecovery) (bool, error) {
	if key != "" {
		actualKey, err := fileKey(file)
		if err != nil || actualKey != key {
			return false, err
		}
	}
	info, err := file.Stat()
	if err != nil {
		return false, err
	}
	if entry.SizeBytes == 0 || info.Size() != entry.SizeBytes || info.Size() > archiveSize {
		return entry.SizeBytes == 0, nil
	}
	digest, err := fileDigest(ctx, file, info.Size())
	return digest == entry.SHA256, err
}

func fileDigest(ctx context.Context, file *os.File, size int64) (string, error) {
	digest := sha256.New()
	count, err := io.Copy(digest, contextReader{ctx: ctx, r: io.NewSectionReader(file, 0, size)})
	if err != nil {
		return "", err
	}
	if count != size {
		return "", io.ErrUnexpectedEOF
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(dst []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(dst)
}

func verifyPartial(ctx context.Context, file *os.File, manifest archive.Manifest) (int64, string, error) {
	info, err := file.Stat()
	if err != nil {
		return 0, "", err
	}
	verified, err := archive.Verify(ctx, file, info.Size(), limits())
	if err != nil {
		return 0, "", err
	}
	if verified != manifest || verified.Payload.DecodedBytes == 0 {
		return 0, "", archive.ErrInvalid
	}
	digest, err := fileDigest(ctx, file, info.Size())
	return info.Size(), digest, err
}

func limits() archive.Limits {
	return archive.Limits{MaxArchiveBytes: archiveSize, MaxCompressedBytes: archiveSize, MaxDecodedBytes: archiveSize}
}
