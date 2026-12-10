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
	payload, err := VerifyForReplay(ctx, src, size, limits)
	if err != nil {
		return Manifest{}, err
	}
	return payload.Manifest(), nil
}

// VerifiedPayload retains the verified payload boundaries for replay from the original handle.
type VerifiedPayload struct {
	src      io.ReaderAt
	entry    zipEntry
	manifest Manifest
}

// VerifyForReplay verifies the entire archive before allowing any decoded reads.
// The caller owns src and must keep its bytes stable through verification and replay.
func VerifyForReplay(ctx context.Context, src io.ReaderAt, size int64, limits Limits) (*VerifiedPayload, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if src == nil || size <= 0 || !limits.valid() {
		return nil, ErrInvalid
	}
	if size > limits.MaxArchiveBytes {
		return nil, ErrLimit
	}
	entries, err := zipLayout(src, uint64(size))
	if err != nil {
		return nil, err
	}
	payloadEntry, manifestEntry := entries[0], entries[1]
	if payloadEntry.length > uint64(limits.MaxCompressedBytes) || manifestEntry.length > maxManifestSize {
		return nil, ErrLimit
	}
	manifestReader := io.NewSectionReader(src, int64(manifestEntry.dataOffset), int64(manifestEntry.length))
	manifestBytes, err := io.ReadAll(manifestReader)
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	if uint64(len(manifestBytes)) != manifestEntry.length || crc32.ChecksumIEEE(manifestBytes) != manifestEntry.crc {
		return nil, fmt.Errorf("manifest checksum: %w", ErrInvalid)
	}
	manifest, err := parseManifest(manifestBytes, limits)
	if err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if manifest.Payload.CompressedBytes != payloadEntry.length {
		return nil, fmt.Errorf("compressed length: %w", ErrInvalid)
	}
	verified := &VerifiedPayload{src: src, entry: payloadEntry, manifest: manifest}
	err = verifyPayload(ctx, verified.section(), payloadEntry.crc, manifest.Payload)
	if cancelErr := ctx.Err(); cancelErr != nil {
		return nil, cancelErr
	}
	if err != nil {
		return nil, err
	}
	return verified, nil
}

// Manifest returns the verified archive metadata.
func (payload *VerifiedPayload) Manifest() Manifest { return payload.manifest }

// Open opens a bounded decoder over the verified payload without taking ownership of the handle.
func (payload *VerifiedPayload) Open(ctx context.Context) (io.ReadCloser, error) {
	if payload == nil || payload.src == nil {
		return nil, ErrInvalid
	}
	reader, err := openPayload(ctx, payload.section(), payload.manifest.Payload.DecodedBytes)
	if err != nil {
		return nil, err
	}
	return reader, nil
}

func (payload *VerifiedPayload) section() *io.SectionReader {
	return io.NewSectionReader(payload.src, int64(payload.entry.dataOffset), int64(payload.entry.length))
}

func verifyPayload(ctx context.Context, src io.Reader, expectedCRC uint32, payload Payload) error {
	digest, crc := sha256.New(), crc32.NewIEEE()
	compressed := &boundedWriter{
		ctx: ctx, dst: io.MultiWriter(digest, crc), limit: int64(payload.CompressedBytes),
	}
	decoder, err := openPayload(ctx, io.TeeReader(src, compressed), payload.DecodedBytes)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(io.Discard, decoder)
	if err := errors.Join(copyErr, decoder.Close()); err != nil {
		return err
	}
	if uint64(compressed.count) != payload.CompressedBytes || crc.Sum32() != expectedCRC ||
		hex.EncodeToString(digest.Sum(nil)) != payload.SHA256 {
		return fmt.Errorf("compressed length or checksums: %w", ErrInvalid)
	}
	return nil
}

type payloadReader struct {
	ctx       context.Context
	input     *bufio.Reader
	decoder   *gzip.Reader
	remaining uint64
	terminal  error
}

func openPayload(ctx context.Context, src io.Reader, decodedBytes uint64) (*payloadReader, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// ReadByte keeps gzip from consuming the next member or other trailing bytes.
	input := bufio.NewReader(payloadInput{ctx: ctx, src: src})
	decoder, err := gzip.NewReader(input)
	if err != nil {
		return nil, fmt.Errorf("gzip header: %w", errors.Join(ErrInvalid, err))
	}
	if decoder.Name != "" || decoder.Comment != "" || len(decoder.Extra) != 0 {
		return nil, errors.Join(fmt.Errorf("gzip metadata: %w", ErrInvalid), decoder.Close())
	}
	decoder.Multistream(false)
	return &payloadReader{ctx: ctx, input: input, decoder: decoder, remaining: decodedBytes}, nil
}

func (reader *payloadReader) Read(dst []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	if reader.terminal != nil || len(dst) == 0 {
		return 0, reader.terminal
	}
	if reader.remaining == 0 {
		// Force gzip through its footer without exposing any excess decoded byte.
		var extra [1]byte
		n, err := reader.decoder.Read(extra[:])
		if n != 0 {
			reader.terminal = fmt.Errorf("decoded length: %w", ErrInvalid)
			return 0, reader.terminal
		}
		return 0, reader.finish(err)
	}
	n, err := reader.decoder.Read(dst[:min(uint64(len(dst)), reader.remaining)])
	reader.remaining -= uint64(n)
	return n, reader.finish(err)
}

func (reader *payloadReader) finish(err error) error {
	switch {
	case err == nil:
		return nil
	case err != io.EOF:
		reader.terminal = fmt.Errorf("decode payload: %w", errors.Join(ErrInvalid, err))
	case reader.remaining != 0:
		reader.terminal = fmt.Errorf("decoded length: %w", ErrInvalid)
	default:
		if _, tailErr := reader.input.ReadByte(); tailErr != io.EOF {
			reader.terminal = fmt.Errorf("gzip member boundary: %w", errors.Join(ErrInvalid, tailErr))
		} else {
			reader.terminal = io.EOF
		}
	}
	return reader.terminal
}

func (reader *payloadReader) Close() error { return reader.decoder.Close() }

type payloadInput struct {
	ctx context.Context
	src io.Reader
}

func (input payloadInput) Read(dst []byte) (int, error) {
	if err := input.ctx.Err(); err != nil {
		return 0, err
	}
	return input.src.Read(dst)
}
