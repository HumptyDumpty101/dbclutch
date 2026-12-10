package tooling

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
)

func nativePath(root, relative string) string {
	return filepath.Join(root, filepath.FromSlash(relative))
}

func (pair Pair) verify(ctx context.Context, tools ...executable) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if pair.descriptor.id == "" || !filepath.IsAbs(pair.root) || filepath.Clean(pair.root) != pair.root {
		return ErrUnverified
	}
	canonical, err := filepath.EvalSymlinks(pair.root)
	if err != nil || canonical != pair.root {
		return ErrUnverified
	}

	// The app owns the trusted installation path. Use a root handle for
	// inspection and refuse redirects and writable bundle components.
	root, err := os.OpenRoot(pair.root)
	if err != nil {
		return ErrUnverified
	}
	defer func() {
		_ = root.Close() // The result of verification takes priority over closing the read-only handle.
	}()
	if !trustedDirectory(root, ".") {
		return ErrUnverified
	}
	for _, tool := range tools {
		if err := verifyExecutable(ctx, root, tool); err != nil {
			return err
		}
	}
	return nil
}

func trustedDirectory(root *os.Root, path string) bool {
	info, err := root.Lstat(path)
	return err == nil && info.IsDir() && info.Mode().Perm()&0o022 == 0
}

func verifyExecutable(ctx context.Context, root *os.Root, tool executable) error {
	path, err := filepath.Localize(tool.path)
	if err != nil {
		return ErrUnverified
	}
	for dir := filepath.Dir(path); dir != "."; dir = filepath.Dir(dir) {
		if !trustedDirectory(root, dir) {
			return ErrUnverified
		}
	}

	info, err := root.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != tool.size ||
		info.Mode().Perm()&0o111 == 0 || info.Mode().Perm()&0o022 != 0 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return ErrUnverified
	}
	file, err := root.Open(path)
	if err != nil {
		return ErrUnverified
	}
	defer func() {
		_ = file.Close() // Only access and byte validation affect whether this read-only tool is accepted.
	}()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() != tool.size {
		return ErrUnverified
	}

	digest := sha256.New()
	read := &contextReader{ctx: ctx, src: io.LimitReader(file, tool.size+1)}
	count, err := io.Copy(digest, read)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || count != tool.size || hex.EncodeToString(digest.Sum(nil)) != tool.digest {
		return ErrUnverified
	}
	return nil
}

type contextReader struct {
	ctx context.Context
	src io.Reader
}

func (reader *contextReader) Read(dst []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.src.Read(dst)
}
