// Package artifact provides a private, content-addressed store for imported
// workload artifacts. Stored content is always checked against its digest
// when opened; it is not a signature or publisher-identity verifier.
package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const MaxArtifactBytes int64 = 1 << 30

type Store struct {
	root string
}

func Open(root string) (*Store, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("artifact store path is required")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve artifact store path: %w", err)
	}
	created := false
	if _, err := os.Lstat(abs); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return nil, fmt.Errorf("create artifact store: %w", err)
		}
		created = true
	} else if err != nil {
		return nil, fmt.Errorf("inspect artifact store: %w", err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, fmt.Errorf("inspect artifact store: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, errors.New("artifact store must be a real directory")
	}
	if runtime.GOOS != "windows" {
		if created {
			if err := os.Chmod(abs, 0o700); err != nil {
				return nil, fmt.Errorf("secure artifact store permissions: %w", err)
			}
		} else if info.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("existing artifact store permissions are too broad; require mode 0700 or stricter")
		}
	}
	return &Store{root: abs}, nil
}

// Import copies a regular file into the store and returns its SHA-256 digest.
// Imports are bounded to MaxArtifactBytes and published without overwriting an
// existing content-addressed object.
func (s *Store) Import(source string) (string, error) {
	if s == nil || s.root == "" || strings.TrimSpace(source) == "" {
		return "", errors.New("artifact store and source are required")
	}
	before, err := os.Lstat(source)
	if err != nil {
		return "", fmt.Errorf("inspect artifact source: %w", err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return "", errors.New("artifact source must be a regular file, not a symlink")
	}
	in, err := os.Open(source)
	if err != nil {
		return "", fmt.Errorf("open artifact source: %w", err)
	}
	defer in.Close()
	after, err := in.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() {
		return "", errors.New("artifact source changed while opening")
	}
	if after.Size() <= 0 || after.Size() > MaxArtifactBytes {
		return "", fmt.Errorf("artifact size must be between 1 byte and %d bytes", MaxArtifactBytes)
	}
	tmp, err := os.CreateTemp(s.root, ".import-*")
	if err != nil {
		return "", fmt.Errorf("create artifact import file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o500); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("secure artifact import file: %w", err)
	}
	digest, copied, err := copyAndHash(tmp, in)
	if err != nil {
		_ = tmp.Close()
		return "", err
	}
	if copied <= 0 || copied > MaxArtifactBytes {
		_ = tmp.Close()
		return "", fmt.Errorf("artifact size must be between 1 byte and %d bytes", MaxArtifactBytes)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("sync imported artifact: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close imported artifact: %w", err)
	}
	digestText := "sha256:" + hex.EncodeToString(digest)
	destination := filepath.Join(s.root, hex.EncodeToString(digest))
	if err := os.Link(tmpName, destination); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("publish imported artifact: %w", err)
		}
		if existing, openErr := s.OpenDigest(digestText); openErr != nil {
			return "", fmt.Errorf("existing artifact object is invalid: %w", openErr)
		} else {
			_ = existing.Close()
		}
	}
	if err := os.Chmod(destination, 0o500); err != nil {
		return "", fmt.Errorf("set imported artifact permissions: %w", err)
	}
	return digestText, nil
}

// OpenDigest returns a verified, seekable handle to an imported object.
func (s *Store) OpenDigest(digest string) (*os.File, error) {
	if s == nil || s.root == "" {
		return nil, errors.New("artifact store is not configured")
	}
	name, err := digestName(digest)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(s.root, name)
	before, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("open artifact object: %w", err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > MaxArtifactBytes {
		return nil, errors.New("artifact object is not a bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open artifact object: %w", err)
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("artifact object changed while opening")
	}
	actual, _, err := copyHash(io.Discard, file)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("verify artifact object: %w", err)
	}
	if "sha256:"+hex.EncodeToString(actual) != digest {
		_ = file.Close()
		return nil, errors.New("artifact object digest mismatch")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("rewind artifact object: %w", err)
	}
	return file, nil
}

func digestName(digest string) (string, error) {
	const prefix = "sha256:"
	if !strings.HasPrefix(digest, prefix) || len(digest) != len(prefix)+sha256.Size*2 {
		return "", errors.New("artifact digest must use sha256:<64 lowercase hex characters>")
	}
	name := strings.TrimPrefix(digest, prefix)
	decoded, err := hex.DecodeString(name)
	if err != nil || len(decoded) != sha256.Size || strings.ToLower(name) != name {
		return "", errors.New("artifact digest must use sha256:<64 lowercase hex characters>")
	}
	return name, nil
}

func copyAndHash(dst io.Writer, src io.Reader) ([]byte, int64, error) {
	h := sha256.New()
	limited := io.LimitReader(src, MaxArtifactBytes+1)
	n, err := io.Copy(io.MultiWriter(dst, h), limited)
	if err != nil {
		return nil, n, fmt.Errorf("copy artifact: %w", err)
	}
	return h.Sum(nil), n, nil
}

func copyHash(dst io.Writer, src io.Reader) ([]byte, int64, error) {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, MaxArtifactBytes+1))
	if err != nil {
		return nil, n, fmt.Errorf("hash artifact: %w", err)
	}
	if n > MaxArtifactBytes {
		return nil, n, fmt.Errorf("artifact exceeds %d bytes", MaxArtifactBytes)
	}
	return sum(h), n, nil
}

func sum(h hash.Hash) []byte { return h.Sum(nil) }
