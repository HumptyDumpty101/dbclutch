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
	root     *os.Root
	archives *os.Root
	sync     func(*os.Root) error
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

func (j *journal) reconcile(ctx context.Context, dir *os.Root, entry profiles.ArchiveRecovery) error {
	exists, matches, err := inspectFile(ctx, dir, entry.Basename, "", entry)
	if err != nil {
		return err
	}
	if exists && !matches {
		return j.failStaged(ctx, dir, entry, StatusCollision)
	}
	if !exists {
		_, matches, err = inspectFile(ctx, dir, entry.PartialName, entry.PartialKey, entry)
		if err != nil {
			return err
		}
		if !matches {
			return j.abandon(ctx, entry, StatusIntegrity)
		}
		if err := dir.Link(entry.PartialName, entry.Basename); err != nil {
			if errors.Is(err, os.ErrExist) {
				return j.failStaged(ctx, dir, entry, StatusCollision)
			}
			return err
		}
	}
	return j.complete(ctx, dir, entry, !exists)
}

func (j *journal) failStaged(ctx context.Context, dir *os.Root, entry profiles.ArchiveRecovery, code Status) error {
	if err := j.store.FailArchive(ctx, entry.ID, entry.State, string(code)); err != nil {
		return err
	}
	return j.cleanPartial(ctx, dir, entry)
}

func (j *journal) complete(ctx context.Context, dir *os.Root, entry profiles.ArchiveRecovery, partialVerified bool) error {
	if err := j.sync(dir); err != nil {
		return err
	}
	if err := j.store.CompleteArchive(ctx, entry.ID); err != nil {
		return err
	}
	entry.State = profiles.ArchiveReady
	if partialVerified {
		// Matching file identity suffices when this call supplied the link's source.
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

func (j *journal) cleanPartial(ctx context.Context, dir *os.Root, entry profiles.ArchiveRecovery) error {
	if entry.PartialKey == "" {
		return nil
	}
	_, matches, err := inspectFile(ctx, dir, entry.PartialName, entry.PartialKey, entry)
	if err != nil {
		return err
	}
	if matches {
		if err := dir.Remove(entry.PartialName); err != nil && !errors.Is(err, os.ErrNotExist) {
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

func inspectFile(ctx context.Context, dir *os.Root, name, key string, entry profiles.ArchiveRecovery) (exists, matches bool, err error) {
	file, err := openPrivateFile(dir, name)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, false, nil
	case errors.Is(err, errUnsafeFile):
		return true, false, nil
	case err != nil:
		return false, false, err
	}
	info, err := file.Stat()
	if err != nil {
		return true, false, errors.Join(err, file.Close())
	}
	if key != "" {
		actualKey, err := fileKey(file)
		if err != nil || actualKey != key {
			return true, false, errors.Join(err, file.Close())
		}
	}
	if entry.SizeBytes == 0 || info.Size() != entry.SizeBytes || info.Size() > archiveSize {
		return true, entry.SizeBytes == 0, file.Close()
	}
	digest, err := fileDigest(ctx, file, info.Size())
	return true, digest == entry.SHA256, errors.Join(err, file.Close())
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
