package objectstore

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	defaultS3Region      = "us-east-1"
	defaultS3HTTPTimeout = 30 * time.Second
	maxS3ErrorBodyBytes  = 1024
)

// S3Config configures a zero-SDK pure-Go AWS SigV4 object store compatible with
// AWS S3, Aliyun OSS (S3 endpoint), MinIO, and Cloudflare R2.
type S3Config struct {
	Endpoint        string
	Region          string
	Bucket          string
	Prefix          string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	UsePathStyle    bool
	MaxBlobBytes    int64
	HTTPClient      *http.Client
	Now             func() time.Time
}

// S3Store implements Store over S3-compatible HTTP APIs with AWS Signature V4.
type S3Store struct {
	endpoint     *url.URL
	region       string
	bucket       string
	prefix       string
	creds        s3Credentials
	usePathStyle bool
	maxBlobBytes int64
	httpClient   *http.Client
	now          func() time.Time
}

var _ Store = (*S3Store)(nil)

// NewS3Store validates cfg and constructs an S3Store.
func NewS3Store(cfg S3Config) (*S3Store, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, fmt.Errorf("%w: S3 endpoint is required", ErrInvalidConfig)
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid S3 endpoint %q: %v", ErrInvalidConfig, cfg.Endpoint, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%w: S3 endpoint scheme must be http or https", ErrInvalidConfig)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: S3 endpoint %q must contain only scheme, host, and optional base path", ErrInvalidConfig, cfg.Endpoint)
	}
	if err := validateBucketName(cfg.Bucket); err != nil {
		return nil, err
	}
	cleanPrefix, err := normalizePrefix(cfg.Prefix)
	if err != nil {
		return nil, err
	}
	if cfg.AccessKeyID == "" || cfg.SecretAccessKey == "" {
		return nil, fmt.Errorf("%w: S3 access_key_id and secret_access_key are required", ErrInvalidConfig)
	}
	if !cfg.UsePathStyle && net.ParseIP(u.Hostname()) != nil {
		return nil, fmt.Errorf("%w: virtual-hosted style cannot be used with IP endpoint %q; set UsePathStyle=true", ErrInvalidConfig, u.Hostname())
	}
	if cfg.MaxBlobBytes < 0 {
		return nil, fmt.Errorf("%w: max_blob_bytes must be non-negative", ErrInvalidConfig)
	}

	region := cfg.Region
	if region == "" {
		region = defaultS3Region
	}
	maxBytes := cfg.MaxBlobBytes
	if maxBytes == 0 {
		maxBytes = DefaultMaxBlobBytes
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultS3HTTPTimeout}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &S3Store{
		endpoint:     u,
		region:       region,
		bucket:       cfg.Bucket,
		prefix:       cleanPrefix,
		creds:        s3Credentials{AccessKeyID: cfg.AccessKeyID, SecretAccessKey: cfg.SecretAccessKey, SessionToken: cfg.SessionToken},
		usePathStyle: cfg.UsePathStyle,
		maxBlobBytes: maxBytes,
		httpClient:   client,
		now:          nowFn,
	}, nil
}

func validateBucketName(bucket string) error {
	if len(bucket) < 3 || len(bucket) > 63 {
		return fmt.Errorf("%w: S3 bucket name length must be between 3 and 63", ErrInvalidConfig)
	}
	if !isLowerAlphaNum(bucket[0]) || !isLowerAlphaNum(bucket[len(bucket)-1]) {
		return fmt.Errorf("%w: S3 bucket %q must start and end with [a-z0-9]", ErrInvalidConfig, bucket)
	}
	if strings.Contains(bucket, "..") {
		return fmt.Errorf("%w: S3 bucket %q must not contain consecutive dots", ErrInvalidConfig, bucket)
	}
	for i := 0; i < len(bucket); i++ {
		c := bucket[i]
		if !isLowerAlphaNum(c) && c != '.' && c != '-' {
			return fmt.Errorf("%w: S3 bucket %q contains invalid character %q", ErrInvalidConfig, bucket, c)
		}
	}
	return nil
}

func (s *S3Store) objectURL(ns Namespace, digest protocol.ContentDigest) (*url.URL, string, error) {
	key, err := ObjectKey(s.prefix, ns, digest)
	if err != nil {
		return nil, "", err
	}
	hexPart, _ := ParseDigestHex(digest)

	u := *s.endpoint
	u.RawQuery = ""
	u.Fragment = ""
	if s.usePathStyle {
		u.Path = joinURLPath(s.endpoint.Path, s.bucket, key)
	} else {
		u.Host = s.bucket + "." + s.endpoint.Host
		u.Path = joinURLPath(s.endpoint.Path, key)
	}
	return &u, hexPart, nil
}

func joinURLPath(parts ...string) string {
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.Trim(p, "/")
		if trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	if len(cleaned) == 0 {
		return "/"
	}
	return "/" + strings.Join(cleaned, "/")
}

// PutBlob verifies exact byte size and SHA-256 digest before uploading the
// immutable blob to S3 with X-Amz-Content-Sha256 set to the verified digest.
func (s *S3Store) PutBlob(ctx context.Context, ns Namespace, digest protocol.ContentDigest, r io.Reader, size int64) (BlobInfo, error) {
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

	targetURL, expectedHex, err := s.objectURL(ns, digest)
	if err != nil {
		return BlobInfo{}, err
	}

	buf, err := readVerifiedExact(ctx, r, size)
	if err != nil {
		return BlobInfo{}, err
	}
	if got := DigestBytes(buf); got != digest {
		return BlobInfo{}, fmt.Errorf("%w: expected %s, got %s", ErrDigestMismatch, digest, got)
	}

	var body io.Reader
	if size == 0 {
		body = http.NoBody
	} else {
		body = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL.String(), body)
	if err != nil {
		return BlobInfo{}, fmt.Errorf("objectstore: build S3 PUT request: %w", err)
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	if err := signS3Request(req, s.creds, s.region, s.now(), expectedHex); err != nil {
		return BlobInfo{}, err
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return BlobInfo{}, fmt.Errorf("objectstore: S3 PUT failed: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return BlobInfo{}, s3StatusError("PUT", resp)
	}
	return BlobInfo{Digest: digest, Size: size}, nil
}

func readVerifiedExact(ctx context.Context, r io.Reader, expectedSize int64) ([]byte, error) {
	out := bytes.NewBuffer(make([]byte, 0, minInt64(expectedSize, 64*1024)))
	buf := make([]byte, 32*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		remaining := expectedSize - total
		limit := len(buf)
		if remaining == 0 {
			limit = 1
		} else if remaining < int64(limit) {
			limit = int(remaining)
		}
		n, readErr := r.Read(buf[:limit])
		if n > 0 {
			if remaining == 0 {
				return nil, fmt.Errorf("%w: stream exceeds declared size %d", ErrSizeMismatch, expectedSize)
			}
			out.Write(buf[:n])
			total += int64(n)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("objectstore: read blob input: %w", readErr)
		}
	}
	if total != expectedSize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrSizeMismatch, expectedSize, total)
	}
	return out.Bytes(), nil
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// GetBlob retrieves an object from S3, enforces MaxBlobBytes, and verifies its
// SHA-256 digest before returning bytes.
func (s *S3Store) GetBlob(ctx context.Context, ns Namespace, digest protocol.ContentDigest) ([]byte, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: context is nil", ErrInvalidConfig)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	targetURL, _, err := s.objectURL(ns, digest)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("objectstore: build S3 GET request: %w", err)
	}
	if err := signS3Request(req, s.creds, s.region, s.now(), emptyPayloadSHA256); err != nil {
		return nil, err
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("objectstore: S3 GET failed: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, s3StatusError("GET", resp)
	}
	if resp.ContentLength > s.maxBlobBytes {
		return nil, fmt.Errorf("%w: content length %d exceeds max %d", ErrBlobTooLarge, resp.ContentLength, s.maxBlobBytes)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, s.maxBlobBytes+1))
	if err != nil {
		return nil, fmt.Errorf("objectstore: read S3 GET body: %w", err)
	}
	if int64(len(data)) > s.maxBlobBytes {
		return nil, fmt.Errorf("%w: blob exceeds max %d bytes", ErrBlobTooLarge, s.maxBlobBytes)
	}
	if got := DigestBytes(data); got != digest {
		return nil, fmt.Errorf("%w: expected %s, got %s", ErrDigestMismatch, digest, got)
	}
	return data, nil
}

// HeadBlob queries object presence and byte size via S3 HEAD.
func (s *S3Store) HeadBlob(ctx context.Context, ns Namespace, digest protocol.ContentDigest) (BlobInfo, error) {
	if ctx == nil {
		return BlobInfo{}, fmt.Errorf("%w: context is nil", ErrInvalidConfig)
	}
	if err := ctx.Err(); err != nil {
		return BlobInfo{}, err
	}
	targetURL, _, err := s.objectURL(ns, digest)
	if err != nil {
		return BlobInfo{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, targetURL.String(), nil)
	if err != nil {
		return BlobInfo{}, fmt.Errorf("objectstore: build S3 HEAD request: %w", err)
	}
	if err := signS3Request(req, s.creds, s.region, s.now(), emptyPayloadSHA256); err != nil {
		return BlobInfo{}, err
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return BlobInfo{}, fmt.Errorf("objectstore: S3 HEAD failed: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode == http.StatusNotFound {
		return BlobInfo{}, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return BlobInfo{}, s3StatusError("HEAD", resp)
	}

	rawLen := strings.TrimSpace(resp.Header.Get("Content-Length"))
	size, err := strconv.ParseInt(rawLen, 10, 64)
	if err != nil || size < 0 {
		return BlobInfo{}, fmt.Errorf("objectstore: invalid S3 HEAD Content-Length %q", rawLen)
	}
	if size > s.maxBlobBytes {
		return BlobInfo{}, fmt.Errorf("%w: size %d exceeds max %d", ErrBlobTooLarge, size, s.maxBlobBytes)
	}
	var lastMod time.Time
	if lm := strings.TrimSpace(resp.Header.Get("Last-Modified")); lm != "" {
		if parsed, err := http.ParseTime(lm); err == nil {
			lastMod = parsed.UTC()
		}
	}
	return BlobInfo{Digest: digest, Size: size, LastModified: lastMod}, nil
}

// DeleteBlob idempotently removes an object via S3 DELETE (404 succeeds).
func (s *S3Store) DeleteBlob(ctx context.Context, ns Namespace, digest protocol.ContentDigest) error {
	if ctx == nil {
		return fmt.Errorf("%w: context is nil", ErrInvalidConfig)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	targetURL, _, err := s.objectURL(ns, digest)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, targetURL.String(), nil)
	if err != nil {
		return fmt.Errorf("objectstore: build S3 DELETE request: %w", err)
	}
	if err := signS3Request(req, s.creds, s.region, s.now(), emptyPayloadSHA256); err != nil {
		return err
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("objectstore: S3 DELETE failed: %w", err)
	}
	defer drainAndClose(resp.Body)

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return s3StatusError("DELETE", resp)
}

type s3ListBucketResult struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		Size         int64  `xml:"Size"`
	} `xml:"Contents"`
}

// WalkBlobs paginates S3 ListObjectsV2 under [<prefix>/]<ns>/sha256/ using AWS
// SigV4 and invokes fn for every valid content-addressed blob.
func (s *S3Store) WalkBlobs(ctx context.Context, ns Namespace, fn func(BlobInfo) error) error {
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

	keyPrefix := string(ns) + "/sha256/"
	if s.prefix != "" {
		keyPrefix = s.prefix + "/" + keyPrefix
	}

	continuation := ""
	for page := 0; page < 100_000; page++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		u := *s.endpoint
		u.RawQuery = ""
		u.Fragment = ""
		if s.usePathStyle {
			u.Path = joinURLPath(s.endpoint.Path, s.bucket)
		} else {
			u.Host = s.bucket + "." + s.endpoint.Host
			u.Path = joinURLPath(s.endpoint.Path)
		}
		q := url.Values{}
		q.Set("list-type", "2")
		q.Set("prefix", keyPrefix)
		if continuation != "" {
			q.Set("continuation-token", continuation)
		}
		u.RawQuery = q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return fmt.Errorf("objectstore: build S3 ListObjectsV2 request: %w", err)
		}
		if err := signS3Request(req, s.creds, s.region, s.now(), emptyPayloadSHA256); err != nil {
			return err
		}
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("objectstore: S3 ListObjectsV2 failed: %w", err)
		}
		rawBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return fmt.Errorf("objectstore: read S3 ListObjectsV2 body: %w", readErr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			snippet := strings.TrimSpace(string(rawBody))
			if len(snippet) > maxS3ErrorBodyBytes {
				snippet = snippet[:maxS3ErrorBodyBytes]
			}
			if snippet == "" {
				return fmt.Errorf("objectstore: S3 LIST returned HTTP %d", resp.StatusCode)
			}
			return fmt.Errorf("objectstore: S3 LIST returned HTTP %d: %s", resp.StatusCode, snippet)
		}

		var parsed s3ListBucketResult
		if err := xml.Unmarshal(rawBody, &parsed); err != nil {
			return fmt.Errorf("objectstore: decode S3 ListObjectsV2 XML: %w", err)
		}
		for _, item := range parsed.Contents {
			rel := strings.TrimPrefix(item.Key, keyPrefix)
			if rel == item.Key {
				continue
			}
			parts := strings.Split(rel, "/")
			if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != digestHexLen || !strings.HasPrefix(parts[1], parts[0]) || !isLowerHexString(parts[1]) {
				continue
			}
			var lastMod time.Time
			if lm := strings.TrimSpace(item.LastModified); lm != "" {
				if t, err := time.Parse(time.RFC3339Nano, lm); err == nil {
					lastMod = t.UTC()
				} else if t, err := time.Parse(time.RFC3339, lm); err == nil {
					lastMod = t.UTC()
				}
			}
			if err := fn(BlobInfo{
				Digest:       protocol.ContentDigest(digestPrefix + parts[1]),
				Size:         item.Size,
				LastModified: lastMod,
			}); err != nil {
				return err
			}
		}
		if !parsed.IsTruncated || parsed.NextContinuationToken == "" || parsed.NextContinuationToken == continuation {
			break
		}
		continuation = parsed.NextContinuationToken
	}
	return nil
}

func s3StatusError(op string, resp *http.Response) error {
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxS3ErrorBodyBytes))
	msg := strings.TrimSpace(string(snippet))
	if msg == "" {
		return fmt.Errorf("objectstore: S3 %s returned HTTP %d", op, resp.StatusCode)
	}
	return fmt.Errorf("objectstore: S3 %s returned HTTP %d: %s", op, resp.StatusCode, msg)
}

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 64*1024))
	_ = body.Close()
}
