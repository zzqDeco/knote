package objectstore

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// OpenOption customizes Open behavior for CLI wiring and tests.
type OpenOption func(*openOptions)

type openOptions struct {
	maxBlobBytes    int64
	httpClient      *http.Client
	now             func() time.Time
	accessKeyID     string
	secretAccessKey string
	sessionToken    string
	lookupEnv       func(string) (string, bool)
}

// WithMaxBlobBytes overrides DefaultMaxBlobBytes on the opened Store.
func WithMaxBlobBytes(n int64) OpenOption {
	return func(o *openOptions) { o.maxBlobBytes = n }
}

// WithHTTPClient overrides the HTTP client used by S3Store.
func WithHTTPClient(client *http.Client) OpenOption {
	return func(o *openOptions) { o.httpClient = client }
}

// WithNow overrides the signing clock used by S3Store.
func WithNow(now func() time.Time) OpenOption {
	return func(o *openOptions) { o.now = now }
}

// WithS3Credentials provides explicit static or STS credentials for S3Store.
func WithS3Credentials(accessKeyID, secretAccessKey, sessionToken string) OpenOption {
	return func(o *openOptions) {
		o.accessKeyID = accessKeyID
		o.secretAccessKey = secretAccessKey
		o.sessionToken = sessionToken
	}
}

// WithEnvLookup overrides environment variable resolution during Open.
func WithEnvLookup(fn func(string) (string, bool)) OpenOption {
	return func(o *openOptions) { o.lookupEnv = fn }
}

// Open constructs a LocalStore or S3Store from a filesystem path or URL DSN:
//   - "/var/lib/knote/objects" or "./data/objects" -> LocalStore
//   - "file:///var/lib/knote/objects" -> LocalStore
//   - "s3://<bucket>[/<prefix>]?endpoint=https://...&region=...&path_style=true|false" -> S3Store
func Open(raw string, opts ...OpenOption) (Store, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: objectstore DSN is empty", ErrInvalidConfig)
	}
	cfg := openOptions{
		lookupEnv: os.LookupEnv,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.lookupEnv == nil {
		cfg.lookupEnv = os.LookupEnv
	}

	if !strings.Contains(trimmed, "://") {
		return NewLocalStore(LocalConfig{
			RootDir:      trimmed,
			MaxBlobBytes: cfg.maxBlobBytes,
		})
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: parse objectstore DSN: %v", ErrInvalidConfig, err)
	}
	switch u.Scheme {
	case "file":
		if u.Host != "" && u.Host != "localhost" {
			return nil, fmt.Errorf("%w: file:// DSN host %q is not supported", ErrInvalidConfig, u.Host)
		}
		if u.Path == "" {
			return nil, fmt.Errorf("%w: file:// DSN path is empty", ErrInvalidConfig)
		}
		return NewLocalStore(LocalConfig{
			RootDir:      u.Path,
			MaxBlobBytes: cfg.maxBlobBytes,
		})
	case "s3":
		return openS3FromURL(u, cfg)
	default:
		return nil, fmt.Errorf("%w: unsupported objectstore scheme %q", ErrInvalidConfig, u.Scheme)
	}
}

func openS3FromURL(u *url.URL, opts openOptions) (Store, error) {
	bucket := u.Host
	if bucket == "" {
		return nil, fmt.Errorf("%w: s3:// DSN must specify a bucket", ErrInvalidConfig)
	}
	q := u.Query()

	region := firstNonEmpty(
		q.Get("region"),
		envValue(opts.lookupEnv, "KNOTE_S3_REGION"),
		envValue(opts.lookupEnv, "AWS_REGION"),
		defaultS3Region,
	)
	endpoint := firstNonEmpty(
		q.Get("endpoint"),
		envValue(opts.lookupEnv, "KNOTE_S3_ENDPOINT"),
		"https://s3."+region+".amazonaws.com",
	)

	accessKey := firstNonEmpty(
		opts.accessKeyID,
		envValue(opts.lookupEnv, "KNOTE_S3_ACCESS_KEY_ID"),
		envValue(opts.lookupEnv, "AWS_ACCESS_KEY_ID"),
	)
	secretKey := firstNonEmpty(
		opts.secretAccessKey,
		envValue(opts.lookupEnv, "KNOTE_S3_SECRET_ACCESS_KEY"),
		envValue(opts.lookupEnv, "AWS_SECRET_ACCESS_KEY"),
	)
	sessionToken := firstNonEmpty(
		opts.sessionToken,
		envValue(opts.lookupEnv, "KNOTE_S3_SESSION_TOKEN"),
		envValue(opts.lookupEnv, "AWS_SESSION_TOKEN"),
	)

	usePathStyle := false
	if rawPS := strings.TrimSpace(q.Get("path_style")); rawPS != "" {
		parsed, err := strconv.ParseBool(rawPS)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid path_style %q", ErrInvalidConfig, rawPS)
		}
		usePathStyle = parsed
	} else if epURL, err := url.Parse(endpoint); err == nil {
		host := strings.ToLower(epURL.Hostname())
		if host == "localhost" || net.ParseIP(host) != nil {
			usePathStyle = true
		}
	}

	return NewS3Store(S3Config{
		Endpoint:        endpoint,
		Region:          region,
		Bucket:          bucket,
		Prefix:          strings.Trim(u.Path, "/"),
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
		SessionToken:    sessionToken,
		UsePathStyle:    usePathStyle,
		MaxBlobBytes:    opts.maxBlobBytes,
		HTTPClient:      opts.httpClient,
		Now:             opts.now,
	})
}

func envValue(lookup func(string) (string, bool), key string) string {
	val, ok := lookup(key)
	if !ok {
		return ""
	}
	return strings.TrimSpace(val)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
