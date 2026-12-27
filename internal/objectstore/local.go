package objectstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/zzqDeco/knote/internal/protocol"
)

// LocalConfig configures a symlink-safe local filesystem CAS object store.
type LocalConfig struct {
	RootDir      string
	MaxBlobBytes int64
}

// LocalStore stores immutable SHA-256-addressed blobs under RootDir using
// atomic temp-file write + fsync + replace semantics.
type LocalStore struct {
	rootDir      string
	maxBlobBytes int64
	stripes      [64]sync.RWMutex
}

func (s *LocalStore) stripeForHex(hexDigest string) *sync.RWMutex {
	var idx uint8
	if len(hexDigest) >= 2 {
		idx = (hexNibble(hexDigest[0])<<4 | hexNibble(hexDigest[1])) & 63
	}
	return &s.stripes[idx]
}

func hexNibble(c byte) uint8 {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return 0
	}
}

var _ Store = (*LocalStore)(nil)

// NewLocalStore validates cfg and initializes RootDir if it does not exist.
func NewLocalStore(cfg LocalConfig) (*LocalStore, error) {
	if strings.TrimSpace(cfg.RootDir) == "" {
		return nil, fmt.Errorf("%w: root_dir is required", ErrInvalidConfig)
	}
	if cfg.MaxBlobBytes < 0 {
		return nil, fmt.Errorf("%w: max_blob_bytes must be non-negative", ErrInvalidConfig)
	}
	maxBytes := cfg.MaxBlobBytes
	if maxBytes == 0 {
		maxBytes = DefaultMaxBlobBytes
	}

	cleanRoot := filepath.Clean(cfg.RootDir)
	if info, err := os.Lstat(cleanRoot); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: root_dir %q must not be a symlink", ErrInvalidConfig, cleanRoot)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("%w: root_dir %q must be a directory", ErrInvalidConfig, cleanRoot)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(cleanRoot, 0o750); err != nil {
			return nil, fmt.Errorf("objectstore: create root_dir %q: %w", cleanRoot, err)
		}
	} else {
		return nil, fmt.Errorf("objectstore: stat root_dir %q: %w", cleanRoot, err)
	}

	return &LocalStore{
		rootDir:      cleanRoot,
		maxBlobBytes: maxBytes,
	}, nil
}

// RootDir returns the cleaned root directory managed by this LocalStore.
func (s *LocalStore) RootDir() string {
	return s.rootDir
}

func (s *LocalStore) blobComponents(ns Namespace, digest protocol.ContentDigest) ([]string, string, string, error) {
	if err := ns.Validate(); err != nil {
		return nil, "", "", err
	}
	hexPart, err := ParseDigestHex(digest)
	if err != nil {
		return nil, "", "", err
	}
	nsParts := strings.Split(string(ns), "/")
	dirParts := make([]string, 0, len(nsParts)+2)
	dirParts = append(dirParts, nsParts...)
	dirParts = append(dirParts, "sha256", hexPart[:2])

	shardDir := filepath.Join(append([]string{s.rootDir}, dirParts...)...)
	fullPath := filepath.Join(shardDir, hexPart)
	return dirParts, shardDir, fullPath, nil
}

// verifyNoSymlinkDirs checks that RootDir and every existing directory
// component along dirParts is a real directory, never a symlink.
func (s *LocalStore) verifyNoSymlinkDirs(dirParts []string) error {
	cur := s.rootDir
	if err := ensureRealDirIfExists(cur); err != nil {
		return err
	}
	for _, part := range dirParts {
		cur = filepath.Join(cur, part)
		if err := ensureRealDirIfExists(cur); err != nil {
			return err
		}
	}
	return nil
}

func ensureRealDirIfExists(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("objectstore: lstat directory %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("objectstore: path %q must not be a symlink", path)
	}
	if !info.IsDir() {
		return fmt.Errorf("objectstore: path %q is not a directory", path)
	}
	return nil
}

func (s *LocalStore) ensureShardDirs(dirParts []string) (string, error) {
	if err := s.verifyNoSymlinkDirs(dirParts); err != nil {
		return "", err
	}
	cur := s.rootDir
	for _, part := range dirParts {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(cur, 0o750); err != nil && !errors.Is(err, os.ErrExist) {
				return "", fmt.Errorf("objectstore: create directory %q: %w", cur, err)
			}
			// Re-verify after potential concurrent creation.
			if err := ensureRealDirIfExists(cur); err != nil {
				return "", err
			}
			continue
		}
		if err != nil {
			return "", fmt.Errorf("objectstore: lstat directory %q: %w", cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", fmt.Errorf("objectstore: path %q must be a real directory", cur)
		}
	}
	return cur, nil
}

// PutBlob streams r into a temporary file inside the target shard directory,
// verifying exact byte size and SHA-256 digest before atomically installing it.
func (s *LocalStore) PutBlob(ctx context.Context, ns Namespace, digest protocol.ContentDigest, r io.Reader, size int64) (BlobInfo, error) {
	if ctx == nil {
		return BlobInfo{}, fmt.Errorf("%w: context is nil", ErrInvalidConfig)
	}
	if err := ctx.Err(); err != nil {
		return BlobInfo{}, err
	}
	if r == nil {
		return BlobInfo{}, fmt.Errorf("%w: reader is nil", ErrInvalidConfig)
	}
	if size < 0 {
		return BlobInfo{}, fmt.Errorf("%w: negative size %d", ErrSizeMismatch, size)
	}
	if size > s.maxBlobBytes {
		return BlobInfo{}, fmt.Errorf("%w: size %d exceeds max %d", ErrBlobTooLarge, size, s.maxBlobBytes)
	}

	dirParts, shardDir, fullPath, err := s.blobComponents(ns, digest)
	if err != nil {
		return BlobInfo{}, err
	}
	expectedHex, _ := ParseDigestHex(digest)

	if _, err := s.ensureShardDirs(dirParts); err != nil {
		return BlobInfo{}, err
	}
	if info, err := os.Lstat(fullPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return BlobInfo{}, fmt.Errorf("objectstore: target %q must be a regular file", fullPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return BlobInfo{}, fmt.Errorf("objectstore: lstat target %q: %w", fullPath, err)
	}

	tmp, err := os.CreateTemp(shardDir, ".cas-*.tmp")
	if err != nil {
		return BlobInfo{}, fmt.Errorf("objectstore: create temp blob: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o640); err != nil {
		return BlobInfo{}, fmt.Errorf("objectstore: chmod temp blob: %w", err)
	}

	hasher := sha256.New()
	written, err := copyVerifiedWithContext(ctx, tmp, hasher, r, size)
	if err != nil {
		return BlobInfo{}, err
	}
	if written != size {
		return BlobInfo{}, fmt.Errorf("%w: expected %d bytes, got %d", ErrSizeMismatch, size, written)
	}
	if gotHex := hex.EncodeToString(hasher.Sum(nil)); gotHex != expectedHex {
		return BlobInfo{}, fmt.Errorf("%w: expected sha256:%s, got sha256:%s", ErrDigestMismatch, expectedHex, gotHex)
	}
	if err := ctx.Err(); err != nil {
		return BlobInfo{}, err
	}

	if err := tmp.Sync(); err != nil {
		return BlobInfo{}, fmt.Errorf("objectstore: sync temp blob: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return BlobInfo{}, fmt.Errorf("objectstore: close temp blob: %w", err)
	}

	mu := s.stripeForHex(expectedHex)
	mu.Lock()
	defer mu.Unlock()

	if info, err := os.Lstat(fullPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return BlobInfo{}, fmt.Errorf("objectstore: target %q must be a regular file", fullPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return BlobInfo{}, fmt.Errorf("objectstore: lstat target %q: %w", fullPath, err)
	}

	// If an identical immutable CAS blob is already validly installed on disk,
	// avoid overwriting an active file.
	if s.verifiedBlobExistsOnDisk(fullPath, digest, size) {
		_ = os.Remove(tmpPath)
		cleanupTmp = false
		return BlobInfo{Digest: digest, Size: size}, nil
	}
	installed, err := installBlobFileIfAbsent(tmpPath, fullPath)
	if err == nil && installed {
		cleanupTmp = false
		if err := syncDir(shardDir); err != nil {
			return BlobInfo{}, fmt.Errorf("objectstore: sync shard directory: %w", err)
		}
		return BlobInfo{Digest: digest, Size: size}, nil
	}
	if err == nil && !installed && s.verifiedBlobExistsOnDisk(fullPath, digest, size) {
		_ = os.Remove(tmpPath)
		cleanupTmp = false
		return BlobInfo{Digest: digest, Size: size}, nil
	}
	// Self-healing fallback: overwrite a corrupted on-disk file at fullPath.
	if err := replaceBlobFile(tmpPath, fullPath); err != nil {
		return BlobInfo{}, fmt.Errorf("objectstore: install blob %q: %w", fullPath, err)
	}
	cleanupTmp = false
	if err := syncDir(shardDir); err != nil {
		return BlobInfo{}, fmt.Errorf("objectstore: sync shard directory: %w", err)
	}
	return BlobInfo{Digest: digest, Size: size}, nil
}

func (s *LocalStore) verifiedBlobExistsOnDisk(fullPath string, digest protocol.ContentDigest, size int64) bool {
	info, err := os.Lstat(fullPath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() != size {
		return false
	}
	expectedHex, err := ParseDigestHex(digest)
	if err != nil {
		return false
	}
	f, err := openBlobFile(fullPath)
	if err != nil {
		return false
	}
	defer f.Close()
	hasher := sha256.New()
	n, err := io.Copy(hasher, io.LimitReader(f, size+1))
	if err != nil || n != size {
		return false
	}
	return hex.EncodeToString(hasher.Sum(nil)) == expectedHex
}

// copyVerifiedWithContext copies up to expectedSize bytes from r into dst and
// hasher, and probes 1 extra byte to detect trailing excess data (> expectedSize).
func copyVerifiedWithContext(ctx context.Context, dst io.Writer, hasher io.Writer, r io.Reader, expectedSize int64) (int64, error) {
	const bufSize = 32 * 1024
	buf := make([]byte, bufSize)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		remaining := expectedSize - total
		readLimit := len(buf)
		if remaining == 0 {
			// Probe 1 byte to verify reader has reached EOF.
			readLimit = 1
		} else if remaining < int64(readLimit) {
			readLimit = int(remaining)
		}
		n, readErr := r.Read(buf[:readLimit])
		if n > 0 {
			if remaining == 0 {
				return total + int64(n), fmt.Errorf("%w: stream exceeds declared size %d", ErrSizeMismatch, expectedSize)
			}
			chunk := buf[:n]
			if _, err := dst.Write(chunk); err != nil {
				return total, fmt.Errorf("objectstore: write temp blob: %w", err)
			}
			_, _ = hasher.Write(chunk)
			total += int64(n)
		}
		if errors.Is(readErr, io.EOF) {
			return total, nil
		}
		if readErr != nil {
			return total, fmt.Errorf("objectstore: read blob input: %w", readErr)
		}
	}
}

// GetBlob reads a blob from disk, verifies it is a regular non-symlink file
// within MaxBlobBytes, and verifies its SHA-256 digest before returning bytes.
func (s *LocalStore) GetBlob(ctx context.Context, ns Namespace, digest protocol.ContentDigest) ([]byte, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: context is nil", ErrInvalidConfig)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dirParts, _, fullPath, err := s.blobComponents(ns, digest)
	if err != nil {
		return nil, err
	}
	expectedHex, _ := ParseDigestHex(digest)
	mu := s.stripeForHex(expectedHex)
	mu.RLock()
	defer mu.RUnlock()

	if err := s.verifyNoSymlinkDirs(dirParts); err != nil {
		return nil, err
	}
	info, err := os.Lstat(fullPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("objectstore: lstat blob %q: %w", fullPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("objectstore: blob %q must be a regular file", fullPath)
	}
	if info.Size() > s.maxBlobBytes {
		return nil, fmt.Errorf("%w: size %d exceeds max %d", ErrBlobTooLarge, info.Size(), s.maxBlobBytes)
	}

	f, err := openBlobFile(fullPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("objectstore: open blob %q: %w", fullPath, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, s.maxBlobBytes+1))
	if err != nil {
		return nil, fmt.Errorf("objectstore: read blob %q: %w", fullPath, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if int64(len(data)) > s.maxBlobBytes {
		return nil, fmt.Errorf("%w: blob exceeds max %d bytes", ErrBlobTooLarge, s.maxBlobBytes)
	}
	if got := DigestBytes(data); got != digest {
		return nil, fmt.Errorf("%w: expected %s, got %s", ErrDigestMismatch, digest, got)
	}
	return data, nil
}

// HeadBlob checks blob existence and size without reading payload bytes.
func (s *LocalStore) HeadBlob(ctx context.Context, ns Namespace, digest protocol.ContentDigest) (BlobInfo, error) {
	if ctx == nil {
		return BlobInfo{}, fmt.Errorf("%w: context is nil", ErrInvalidConfig)
	}
	if err := ctx.Err(); err != nil {
		return BlobInfo{}, err
	}
	dirParts, _, fullPath, err := s.blobComponents(ns, digest)
	if err != nil {
		return BlobInfo{}, err
	}
	expectedHex, _ := ParseDigestHex(digest)
	mu := s.stripeForHex(expectedHex)
	mu.RLock()
	defer mu.RUnlock()

	if err := s.verifyNoSymlinkDirs(dirParts); err != nil {
		return BlobInfo{}, err
	}
	info, err := os.Lstat(fullPath)
	if errors.Is(err, os.ErrNotExist) {
		return BlobInfo{}, ErrNotFound
	}
	if err != nil {
		return BlobInfo{}, fmt.Errorf("objectstore: lstat blob %q: %w", fullPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return BlobInfo{}, fmt.Errorf("objectstore: blob %q must be a regular file", fullPath)
	}
	if info.Size() > s.maxBlobBytes {
		return BlobInfo{}, fmt.Errorf("%w: size %d exceeds max %d", ErrBlobTooLarge, info.Size(), s.maxBlobBytes)
	}
	return BlobInfo{Digest: digest, Size: info.Size(), LastModified: info.ModTime().UTC()}, nil
}

// DeleteBlob idempotently removes a regular blob file if present.
func (s *LocalStore) DeleteBlob(ctx context.Context, ns Namespace, digest protocol.ContentDigest) error {
	if ctx == nil {
		return fmt.Errorf("%w: context is nil", ErrInvalidConfig)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	dirParts, _, fullPath, err := s.blobComponents(ns, digest)
	if err != nil {
		return err
	}
	expectedHex, _ := ParseDigestHex(digest)
	mu := s.stripeForHex(expectedHex)
	mu.Lock()
	defer mu.Unlock()

	if err := s.verifyNoSymlinkDirs(dirParts); err != nil {
		return err
	}
	info, err := os.Lstat(fullPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("objectstore: lstat blob %q: %w", fullPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("objectstore: blob %q must be a regular file", fullPath)
	}
	if err := os.Remove(fullPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("objectstore: remove blob %q: %w", fullPath, err)
	}
	return nil
}

// WalkBlobs traverses every content-addressed blob under ns in deterministic
// sorted shard/digest order while skipping symlink paths and in-flight
// .cas-*.tmp temp files.
func (s *LocalStore) WalkBlobs(ctx context.Context, ns Namespace, fn func(BlobInfo) error) error {
	if ctx == nil {
		return fmt.Errorf("%w: context is nil", ErrInvalidConfig)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if fn == nil {
		return fmt.Errorf("%w: walk callback is nil", ErrInvalidConfig)
	}
	if err := ns.Validate(); err != nil {
		return err
	}
	nsParts := strings.Split(string(ns), "/")
	dirParts := append(nsParts, "sha256")
	if err := s.verifyNoSymlinkDirs(dirParts); err != nil {
		return err
	}
	shaRoot := filepath.Join(append([]string{s.rootDir}, dirParts...)...)
	shards, err := os.ReadDir(shaRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("objectstore: read sha256 root %q: %w", shaRoot, err)
	}
	shardNames := make([]string, 0, len(shards))
	for _, entry := range shards {
		name := entry.Name()
		if len(name) != 2 || !isLowerHexString(name) {
			continue
		}
		shardNames = append(shardNames, name)
	}
	sort.Strings(shardNames)

	for _, shard := range shardNames {
		if err := ctx.Err(); err != nil {
			return err
		}
		shardPath := filepath.Join(shaRoot, shard)
		if err := ensureRealDirIfExists(shardPath); err != nil {
			return err
		}
		entries, err := os.ReadDir(shardPath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("objectstore: read shard %q: %w", shardPath, err)
		}
		fileNames := make([]string, 0, len(entries))
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, ".cas-") && strings.HasSuffix(name, ".tmp") {
				continue
			}
			if len(name) != digestHexLen || !strings.HasPrefix(name, shard) || !isLowerHexString(name) {
				continue
			}
			fileNames = append(fileNames, name)
		}
		sort.Strings(fileNames)
		for _, name := range fileNames {
			if err := ctx.Err(); err != nil {
				return err
			}
			fullPath := filepath.Join(shardPath, name)
			info, err := os.Lstat(fullPath)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return fmt.Errorf("objectstore: lstat blob %q: %w", fullPath, err)
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				continue
			}
			if err := fn(BlobInfo{
				Digest:       protocol.ContentDigest(digestPrefix + name),
				Size:         info.Size(),
				LastModified: info.ModTime().UTC(),
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func isLowerHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func openBlobFile(path string) (*os.File, error) {
	return os.Open(path)
}

func installBlobFileIfAbsent(source, destination string) (bool, error) {
	if _, err := os.Lstat(destination); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := os.Rename(source, destination); err != nil {
		return false, err
	}
	return true, nil
}

func replaceBlobFile(source, destination string) error {
	return os.Rename(source, destination)
}

func syncDir(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
