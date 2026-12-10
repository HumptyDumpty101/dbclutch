package archive

import (
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"golang.org/x/sync/errgroup"
)

// Write encodes one native dump and returns only after the ZIP directory is complete.
//
// The producer must use the supplied context to cancel and reap its child and
// return any producer failure, even after it has written all output. The caller
// owns dst and must discard it on error. Write does not close, sync or publish dst.
func Write(ctx context.Context, dst io.Writer, metadata Metadata, limits Limits, produce func(context.Context, io.Writer) error) (Manifest, error) {
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	if dst == nil || produce == nil || !metadata.valid() || !limits.valid() {
		return Manifest{}, ErrInvalid
	}

	container := zip.NewWriter(&boundedWriter{ctx: ctx, dst: dst, limit: limits.MaxArchiveBytes})
	entry, err := container.CreateHeader(&zip.FileHeader{Name: payloadName, Method: zip.Store})
	if err != nil {
		return Manifest{}, fmt.Errorf("start payload: %w", err)
	}
	payload, err := writePayload(ctx, entry, limits, produce)
	if err != nil {
		return Manifest{}, fmt.Errorf("write payload: %w", err)
	}

	manifest := Manifest{Format: formatName, Revision: formatRevision, Metadata: metadata, Payload: payload}
	data, err := json.Marshal(manifest)
	if err != nil {
		return Manifest{}, fmt.Errorf("encode manifest: %w", err)
	}
	if len(data) > maxManifestSize {
		return Manifest{}, ErrLimit
	}
	entry, err = container.CreateHeader(&zip.FileHeader{Name: manifestName, Method: zip.Store})
	if err != nil {
		return Manifest{}, fmt.Errorf("start manifest: %w", err)
	}
	if _, err := entry.Write(data); err != nil {
		return Manifest{}, fmt.Errorf("write manifest: %w", err)
	}
	if err := container.Close(); err != nil {
		return Manifest{}, fmt.Errorf("finish archive: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func writePayload(ctx context.Context, dst io.Writer, limits Limits, produce func(context.Context, io.Writer) error) (Payload, error) {
	group, workCtx := errgroup.WithContext(ctx)
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	// Let errgroup record the originating error before unblocking the peer.
	stop := context.AfterFunc(workCtx, func() {
		cause := context.Cause(workCtx)
		// Pipe close always returns nil. Either close releases a blocked peer.
		_ = reader.CloseWithError(cause)
		_ = writer.CloseWithError(cause)
	})
	defer stop()

	digest := sha256.New()
	compressed := &boundedWriter{ctx: workCtx, dst: io.MultiWriter(dst, digest), limit: limits.MaxCompressedBytes}
	encoder := gzip.NewWriter(compressed)
	decoded := &boundedWriter{ctx: workCtx, dst: encoder, limit: limits.MaxDecodedBytes}

	group.Go(func() error {
		// A failed producer can leave an otherwise decodable native prefix.
		if err := produce(workCtx, writer); err != nil {
			return err
		}
		return writer.Close()
	})
	group.Go(func() error {
		if _, err := io.Copy(decoded, reader); err != nil {
			return err
		}
		return encoder.Close()
	})
	err := group.Wait()
	if cancelErr := ctx.Err(); cancelErr != nil {
		return Payload{}, cancelErr
	}
	if err != nil {
		return Payload{}, err
	}
	return Payload{
		Entry: payloadName, Codec: payloadCodec,
		CompressedBytes: uint64(compressed.count), DecodedBytes: uint64(decoded.count),
		SHA256: hex.EncodeToString(digest.Sum(nil)),
	}, nil
}

type boundedWriter struct {
	ctx   context.Context
	dst   io.Writer
	limit int64
	count int64
}

func (writer *boundedWriter) Write(p []byte) (int, error) {
	if err := writer.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(p)) > writer.limit-writer.count {
		return 0, ErrLimit
	}
	n, err := writer.dst.Write(p)
	writer.count += int64(n)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}
