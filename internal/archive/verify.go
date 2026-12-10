package archive

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
)

// Verify inspects a complete archive and checks its framing, checksums and decoded length.
//
// The caller must keep src stable for the duration of verification and retains
// ownership of it. The archive is checked for self-consistency, independently of
// any app catalog or engine compatibility policy.
func Verify(ctx context.Context, src io.ReaderAt, size int64, limits Limits) (Manifest, error) {
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	if src == nil || size <= 0 || !limits.valid() {
		return Manifest{}, ErrInvalid
	}
	if size > limits.MaxArchiveBytes {
		return Manifest{}, ErrLimit
	}
	entries, err := zipLayout(src, uint64(size))
	if err != nil {
		return Manifest{}, err
	}
	payloadEntry, manifestEntry := entries[0], entries[1]
	if payloadEntry.length > uint64(limits.MaxCompressedBytes) || manifestEntry.length > maxManifestSize {
		return Manifest{}, ErrLimit
	}
	manifestReader := io.NewSectionReader(src, int64(manifestEntry.dataOffset), int64(manifestEntry.length))
	manifestBytes, err := io.ReadAll(manifestReader)
	if err != nil {
		return Manifest{}, fmt.Errorf("read manifest: %w", err)
	}
	if uint64(len(manifestBytes)) != manifestEntry.length || crc32.ChecksumIEEE(manifestBytes) != manifestEntry.crc {
		return Manifest{}, fmt.Errorf("manifest checksum: %w", ErrInvalid)
	}
	manifest, err := parseManifest(manifestBytes, limits)
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if manifest.Payload.CompressedBytes != payloadEntry.length {
		return Manifest{}, fmt.Errorf("compressed length: %w", ErrInvalid)
	}
	payloadReader := io.NewSectionReader(src, int64(payloadEntry.dataOffset), int64(payloadEntry.length))
	err = verifyPayload(ctx, payloadReader, payloadEntry.crc, manifest.Payload)
	if cancelErr := ctx.Err(); cancelErr != nil {
		return Manifest{}, cancelErr
	}
	if err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func verifyPayload(ctx context.Context, src io.Reader, expectedCRC uint32, payload Payload) error {
	digest, crc := sha256.New(), crc32.NewIEEE()
	compressed := &boundedWriter{
		ctx: ctx, dst: io.MultiWriter(digest, crc), limit: int64(payload.CompressedBytes),
	}
	// The reader needs ReadByte so gzip leaves the next byte unread at member EOF.
	input := bufio.NewReader(io.TeeReader(src, compressed))
	decoder, err := gzip.NewReader(input)
	if err != nil {
		return fmt.Errorf("gzip header: %w", errors.Join(ErrInvalid, err))
	}
	defer decoder.Close()
	if decoder.Name != "" || decoder.Comment != "" || len(decoder.Extra) != 0 {
		return fmt.Errorf("gzip metadata: %w", ErrInvalid)
	}
	decoder.Multistream(false)
	decoded := &boundedWriter{ctx: ctx, dst: io.Discard, limit: int64(payload.DecodedBytes)}
	if _, err := io.Copy(decoded, decoder); err != nil {
		if errors.Is(err, ErrLimit) {
			return fmt.Errorf("decoded length: %w", ErrInvalid)
		}
		return fmt.Errorf("decode payload: %w", errors.Join(ErrInvalid, err))
	}
	if _, err := input.ReadByte(); err != io.EOF {
		return fmt.Errorf("gzip member boundary: %w", errors.Join(ErrInvalid, err))
	}
	if uint64(decoded.count) != payload.DecodedBytes || uint64(compressed.count) != payload.CompressedBytes ||
		crc.Sum32() != expectedCRC || hex.EncodeToString(digest.Sum(nil)) != payload.SHA256 {
		return fmt.Errorf("payload lengths or checksums: %w", ErrInvalid)
	}
	return nil
}
