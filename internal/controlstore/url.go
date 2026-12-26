package controlstore

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// Open constructs a controlstore.Store from a DSN or filesystem path:
//   - "memory://" -> NewMemoryStore()
//   - "postgres://..." / "postgresql://..." -> NewPostgresStore(ctx, dsn)
//   - "file:///path/to/control.json" or plain filesystem path -> NewEmbeddedStore(path)
func Open(ctx context.Context, dsn string) (Store, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: controlstore DSN is empty", ErrInvalidInput)
	}
	if !strings.Contains(trimmed, "://") {
		return NewEmbeddedStore(trimmed)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: parse controlstore DSN: %v", ErrInvalidInput, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "memory":
		return NewMemoryStore(), nil
	case "file":
		if u.Host != "" && u.Host != "localhost" {
			return nil, fmt.Errorf("%w: file:// DSN host %q is not supported", ErrInvalidInput, u.Host)
		}
		if u.Path == "" {
			return nil, fmt.Errorf("%w: file:// DSN path is empty", ErrInvalidInput)
		}
		return NewEmbeddedStore(u.Path)
	case "postgres", "postgresql":
		return NewPostgresStore(ctx, trimmed)
	default:
		return nil, fmt.Errorf("%w: unsupported controlstore scheme %q", ErrInvalidInput, u.Scheme)
	}
}
