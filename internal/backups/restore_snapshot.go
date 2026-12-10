package backups

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/HumptyDumpty101/dbclutch/internal/archive"
)

const restoreFreeSpaceReserve = 64 << 20

var (
	errRestoreSnapshotUnsupported = errors.New("private restore snapshots are unavailable on this platform")
	errRestoreSnapshotSpace       = errors.New("insufficient space for the private restore snapshot")
)

type restoreSnapshotEntry struct {
	ArchiveID       string
	SourceProfileID string
	SHA256          string
	SizeBytes       int64
}

type restoreSnapshot struct {
	spool   *os.File
	payload *archive.VerifiedPayload
}

// prepareRestoreSnapshot borrows the managed root and opened source. The caller owns the returned snapshot.
func prepareRestoreSnapshot(ctx context.Context, root *os.Root, source *os.File, expected restoreSnapshotEntry) (_ *restoreSnapshot, result error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if expected.SizeBytes > archiveSize {
		return nil, archive.ErrLimit
	}
	if root == nil || source == nil || expected.SizeBytes <= 0 || !validID(expected.ArchiveID) ||
		!validID(expected.SourceProfileID) || len(expected.SHA256) != sha256.Size*2 {
		return nil, archive.ErrInvalid
	}
	var digest [sha256.Size]byte
	if _, err := hex.Decode(digest[:], []byte(expected.SHA256)); err != nil || hex.EncodeToString(digest[:]) != expected.SHA256 {
		return nil, archive.ErrInvalid
	}
	info, err := source.Stat()
	if err != nil {
		return nil, err
	}
	if !private(info, false) || info.Size() != expected.SizeBytes {
		return nil, archive.ErrInvalid
	}
	if err := checkLocal(source); err != nil {
		return nil, err
	}
	// The archive ceiling leaves room for the space reserve without overflow.
	requiredBytes := expected.SizeBytes + restoreFreeSpaceReserve
	spool, err := openRestoreSpool(root, requiredBytes)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			result = errors.Join(result, spool.Close())
		}
	}()
	if err := copyRestoreSnapshot(ctx, spool, source, expected.SizeBytes, digest); err != nil {
		if errors.Is(err, syscall.ENOSPC) {
			return nil, errors.Join(err, restoreSpaceError(requiredBytes))
		}
		return nil, err
	}
	payload, err := archive.VerifyForReplay(ctx, spool, expected.SizeBytes, limits())
	if err != nil {
		return nil, err
	}
	manifest := payload.Manifest()
	if manifest.ArchiveID != expected.ArchiveID || manifest.SourceProfileID != expected.SourceProfileID ||
		manifest.Payload.DecodedBytes == 0 {
		return nil, archive.ErrInvalid
	}
	keep = true
	return &restoreSnapshot{spool: spool, payload: payload}, nil
}

func restoreSpaceError(requiredBytes int64) error {
	return fmt.Errorf("%w (requires %d bytes)", errRestoreSnapshotSpace, requiredBytes)
}

func copyRestoreSnapshot(ctx context.Context, dst io.Writer, source io.ReaderAt, size int64, expectedDigest [sha256.Size]byte) error {
	digest := sha256.New()
	bounded := io.NewSectionReader(source, 0, size)
	count, err := io.Copy(io.MultiWriter(dst, digest), contextReader{ctx: ctx, r: bounded})
	if cancelErr := ctx.Err(); cancelErr != nil {
		return cancelErr
	}
	if err != nil {
		return fmt.Errorf("copy archive snapshot: %w", err)
	}
	if count != size {
		return errors.Join(archive.ErrInvalid, io.ErrUnexpectedEOF)
	}
	// Probe the source boundary without ever writing bytes beyond the catalog size.
	var extra [1]byte
	n, err := source.ReadAt(extra[:], size)
	if n != 0 {
		return archive.ErrInvalid
	}
	if err != io.EOF {
		return fmt.Errorf("read archive boundary: %w", errors.Join(archive.ErrInvalid, err))
	}
	if [sha256.Size]byte(digest.Sum(nil)) != expectedDigest {
		return fmt.Errorf("archive digest: %w", archive.ErrInvalid)
	}
	return ctx.Err()
}

func (snapshot *restoreSnapshot) Manifest() archive.Manifest { return snapshot.payload.Manifest() }

func (snapshot *restoreSnapshot) OpenPayload(ctx context.Context) (io.ReadCloser, error) {
	return snapshot.payload.Open(ctx)
}

func (snapshot *restoreSnapshot) Close() error { return snapshot.spool.Close() }
