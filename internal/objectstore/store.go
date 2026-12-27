package objectstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"

	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	// DefaultMaxBlobBytes bounds single-blob memory usage during cryptographic
	// SHA-256 verification across local and S3 backends.
	DefaultMaxBlobBytes int64 = 64 << 20

	digestPrefix = "sha256:"
	digestHexLen = sha256.Size * 2
)

// Namespace scopes content-addressed objects by logical artifact class
// (for example "blobs" or "vectors/text-embedding-3-small").
type Namespace string

const (
	NamespaceBlobs   Namespace = "blobs"
	NamespaceVectors Namespace = "vectors"
)

var (
	ErrNotFound         = errors.New("objectstore: blob not found")
	ErrInvalidNamespace = errors.New("objectstore: invalid namespace")
	ErrInvalidDigest    = errors.New("objectstore: invalid sha256 digest")
	ErrDigestMismatch   = errors.New("objectstore: content sha256 digest mismatch")
	ErrSizeMismatch     = errors.New("objectstore: content byte size mismatch")
	ErrBlobTooLarge     = errors.New("objectstore: blob exceeds max allowed size")
	ErrInvalidRange     = errors.New("objectstore: invalid byte range")
	ErrInvalidConfig    = errors.New("objectstore: invalid store configuration")
)

// BlobInfo describes a verified content-addressed blob.
type BlobInfo struct {
	Digest       protocol.ContentDigest
	Size         int64
	LastModified time.Time
}

// Store is the content-addressed immutable blob data plane shared across
// local filesystem and S3-compatible object stores.
type Store interface {
	PutBlob(ctx context.Context, ns Namespace, digest protocol.ContentDigest, r io.Reader, size int64) (BlobInfo, error)
	GetBlob(ctx context.Context, ns Namespace, digest protocol.ContentDigest) ([]byte, error)
	HeadBlob(ctx context.Context, ns Namespace, digest protocol.ContentDigest) (BlobInfo, error)
	DeleteBlob(ctx context.Context, ns Namespace, digest protocol.ContentDigest) error
	WalkBlobs(ctx context.Context, ns Namespace, fn func(BlobInfo) error) error
}

// Validate checks that a Namespace is canonical lowercase ASCII with no path
// traversal, empty segments, or leading/trailing separators.
func (n Namespace) Validate() error {
	s := string(n)
	if len(s) == 0 || len(s) > 64 {
		return fmt.Errorf("%w: namespace length must be between 1 and 64", ErrInvalidNamespace)
	}
	if !isLowerAlphaNum(s[0]) || !isLowerAlphaNum(s[len(s)-1]) {
		return fmt.Errorf("%w: namespace %q must start and end with [a-z0-9]", ErrInvalidNamespace, s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isLowerAlphaNum(c) && c != '/' && c != '_' && c != '-' {
			return fmt.Errorf("%w: namespace %q contains invalid character %q", ErrInvalidNamespace, s, c)
		}
	}
	if strings.Contains(s, "//") {
		return fmt.Errorf("%w: namespace %q must not contain empty segments", ErrInvalidNamespace, s)
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: namespace %q contains invalid segment %q", ErrInvalidNamespace, s, seg)
		}
	}
	return nil
}

func isLowerAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// DigestBytes computes the canonical lowercase sha256 ContentDigest of data.
func DigestBytes(data []byte) protocol.ContentDigest {
	sum := sha256.Sum256(data)
	return protocol.ContentDigest(digestPrefix + hex.EncodeToString(sum[:]))
}

// ParseDigestHex strictly validates a canonical lowercase sha256:<64-hex>
// digest so case-insensitive filesystems and case-sensitive object stores never
// diverge on object keys.
func ParseDigestHex(d protocol.ContentDigest) (string, error) {
	raw := string(d)
	if !strings.HasPrefix(raw, digestPrefix) {
		return "", fmt.Errorf("%w: missing %q prefix", ErrInvalidDigest, digestPrefix)
	}
	hexPart := strings.TrimPrefix(raw, digestPrefix)
	if len(hexPart) != digestHexLen {
		return "", fmt.Errorf("%w: expected %d lowercase hex characters", ErrInvalidDigest, digestHexLen)
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", fmt.Errorf("%w: digest must contain only lowercase hexadecimal characters", ErrInvalidDigest)
		}
	}
	return hexPart, nil
}

// ObjectKey returns the canonical CAS key "[<prefix>/]<ns>/sha256/<aa>/<hex64>".
func ObjectKey(prefix string, ns Namespace, d protocol.ContentDigest) (string, error) {
	cleanPrefix, err := normalizePrefix(prefix)
	if err != nil {
		return "", err
	}
	if err := ns.Validate(); err != nil {
		return "", err
	}
	hexPart, err := ParseDigestHex(d)
	if err != nil {
		return "", err
	}
	key := string(ns) + "/sha256/" + hexPart[:2] + "/" + hexPart
	if cleanPrefix != "" {
		return cleanPrefix + "/" + key, nil
	}
	return key, nil
}

func normalizePrefix(prefix string) (string, error) {
	if prefix == "" {
		return "", nil
	}
	if strings.Contains(prefix, `\`) {
		return "", fmt.Errorf("%w: prefix must not contain backslashes", ErrInvalidConfig)
	}
	for _, r := range prefix {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", fmt.Errorf("%w: prefix must not contain whitespace or control characters", ErrInvalidConfig)
		}
	}
	trimmed := strings.Trim(prefix, "/")
	if trimmed == "" {
		return "", nil
	}
	if strings.Contains(trimmed, "//") {
		return "", fmt.Errorf("%w: prefix must not contain empty path segments", ErrInvalidConfig)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: prefix contains invalid path segment %q", ErrInvalidConfig, seg)
		}
	}
	return trimmed, nil
}

// PutBytes computes the SHA-256 digest of data and persists it into store.
func PutBytes(ctx context.Context, store Store, ns Namespace, data []byte) (BlobInfo, error) {
	if store == nil {
		return BlobInfo{}, fmt.Errorf("%w: store is nil", ErrInvalidConfig)
	}
	digest := DigestBytes(data)
	return store.PutBlob(ctx, ns, digest, bytes.NewReader(data), int64(len(data)))
}

// SliceVerifiedBlob loads and SHA-256-verifies the complete blob before
// returning a detached copy of [offset, offset+length).
func SliceVerifiedBlob(ctx context.Context, store Store, ns Namespace, digest protocol.ContentDigest, offset, length int64) ([]byte, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: store is nil", ErrInvalidConfig)
	}
	if offset < 0 || length < 0 {
		return nil, fmt.Errorf("%w: offset=%d length=%d must be non-negative", ErrInvalidRange, offset, length)
	}
	data, err := store.GetBlob(ctx, ns, digest)
	if err != nil {
		return nil, err
	}
	total := int64(len(data))
	if offset > total || length > total-offset {
		return nil, fmt.Errorf("%w: range [%d, %d) exceeds blob size %d", ErrInvalidRange, offset, offset+length, total)
	}
	out := make([]byte, length)
	copy(out, data[offset:offset+length])
	return out, nil
}
