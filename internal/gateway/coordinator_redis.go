package gateway

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zzqDeco/knote/internal/knowledge/authorized"
	"github.com/zzqDeco/knote/internal/protocol"
)

const (
	defaultRedisTimeout    = 2 * time.Second
	defaultRedisMaxIdle    = 8
	redisCASMaxRetries     = 16
	redisRateLimitTTLMs    = 65_000
	maxRESPBulkStringBytes = 4 << 20 // 4 MiB safety bound
)

// RedisCoordinatorConfig configures the zero-dependency stdlib RESP2 Redis
// StateCoordinator and DistributedRateLimiter.
type RedisCoordinatorConfig struct {
	URL                  string
	StoreID              string
	AuthorizationModelID string
	KeyPrefix            string
	SyncInterval         time.Duration
	UseExplicitInterval  bool
	Timeout              time.Duration
	TLSConfig            *tls.Config
}

type parsedRedisEndpoint struct {
	addr     string
	host     string
	useTLS   bool
	username string
	password string
	db       int
}

// RedisStateCoordinator implements StateCoordinator over Redis using a minimal,
// zero-dependency Go stdlib RESP2 client with optimistic WATCH/MULTI/EXEC CAS.
type RedisStateCoordinator struct {
	endpoint     parsedRedisEndpoint
	storeID      string
	modelID      string
	keyPrefix    string
	stateKey     string
	syncInterval time.Duration
	timeout      time.Duration
	tlsConfig    *tls.Config

	poolMu sync.Mutex
	idle   []*redisConn
	closed bool

	cacheMu  sync.Mutex
	cached   ClusterState
	hasCache bool
	lastSync time.Time
}

var _ StateCoordinator = (*RedisStateCoordinator)(nil)

// NewRedisStateCoordinator parses cfg and returns a stdlib RESP2 coordinator.
func NewRedisStateCoordinator(cfg RedisCoordinatorConfig) (*RedisStateCoordinator, error) {
	ep, err := parseRedisURL(cfg.URL)
	if err != nil {
		return nil, err
	}
	if cfg.SyncInterval < 0 {
		return nil, fmt.Errorf("cluster sync interval must be >= 0")
	}
	syncInterval := cfg.SyncInterval
	if !cfg.UseExplicitInterval && syncInterval == 0 {
		syncInterval = DefaultClusterSyncInterval
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultRedisTimeout
	}
	prefix := strings.TrimSpace(cfg.KeyPrefix)
	if prefix == "" {
		prefix = DefaultClusterKeyPrefix
	}
	if strings.ContainsAny(prefix, " \r\n\t") {
		return nil, fmt.Errorf("cluster key prefix must not contain whitespace")
	}
	return &RedisStateCoordinator{
		endpoint:     ep,
		storeID:      cfg.StoreID,
		modelID:      cfg.AuthorizationModelID,
		keyPrefix:    prefix,
		stateKey:     prefix + ":cluster_state",
		syncInterval: syncInterval,
		timeout:      timeout,
		tlsConfig:    cfg.TLSConfig,
	}, nil
}

func parseRedisURL(raw string) (parsedRedisEndpoint, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return parsedRedisEndpoint{}, fmt.Errorf("redis cluster URL is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return parsedRedisEndpoint{}, fmt.Errorf("invalid redis URL: %w", err)
	}
	var useTLS bool
	switch strings.ToLower(parsed.Scheme) {
	case "redis":
		useTLS = false
	case "rediss":
		useTLS = true
	default:
		return parsedRedisEndpoint{}, fmt.Errorf("redis URL scheme must be redis:// or rediss://")
	}
	host := parsed.Hostname()
	if host == "" {
		return parsedRedisEndpoint{}, fmt.Errorf("redis URL host is required")
	}
	port := parsed.Port()
	if port == "" {
		port = "6379"
	}
	db := 0
	if path := strings.TrimPrefix(parsed.Path, "/"); path != "" {
		n, err := strconv.Atoi(path)
		if err != nil || n < 0 {
			return parsedRedisEndpoint{}, fmt.Errorf("invalid redis database index %q", path)
		}
		db = n
	}
	var username, password string
	if parsed.User != nil {
		username = parsed.User.Username()
		password, _ = parsed.User.Password()
	}
	return parsedRedisEndpoint{
		addr:     net.JoinHostPort(host, port),
		host:     host,
		useTLS:   useTLS,
		username: username,
		password: password,
		db:       db,
	}, nil
}

func (c *RedisStateCoordinator) Bootstrap(ctx context.Context, initial ClusterState) (ClusterState, error) {
	if ctx == nil {
		return ClusterState{}, fmt.Errorf("cluster coordinator requires a context")
	}
	if err := initial.Validate(); err != nil {
		return ClusterState{}, err
	}
	if err := ensureClusterScopeMatch(initial, c.storeID, c.modelID); err != nil {
		return ClusterState{}, err
	}

	encoded, err := json.Marshal(initial)
	if err != nil {
		return ClusterState{}, err
	}

	for attempt := 0; attempt < redisCASMaxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return ClusterState{}, err
		}
		conn, _, err := c.acquireConn(ctx)
		if err != nil {
			return ClusterState{}, err
		}
		state, done, connErr := c.bootstrapAttempt(ctx, conn, initial, string(encoded))
		if connErr != nil {
			_ = conn.close()
			return ClusterState{}, connErr
		}
		c.releaseConn(conn)
		if done {
			c.setCache(state)
			return state.Clone(), nil
		}
		if err := sleepWithContext(ctx, casBackoff(attempt)); err != nil {
			return ClusterState{}, err
		}
	}
	return ClusterState{}, ErrClusterCoordinatorConflict
}

func (c *RedisStateCoordinator) bootstrapAttempt(
	ctx context.Context,
	conn *redisConn,
	initial ClusterState,
	encodedInitial string,
) (ClusterState, bool, error) {
	if _, err := conn.do(ctx, c.timeout, "WATCH", c.stateKey); err != nil {
		return ClusterState{}, false, err
	}
	getVal, err := conn.do(ctx, c.timeout, "GET", c.stateKey)
	if err != nil {
		return ClusterState{}, false, err
	}
	if !getVal.isNull {
		if _, err := conn.do(ctx, c.timeout, "UNWATCH"); err != nil {
			return ClusterState{}, false, err
		}
		existing, err := decodeValidatedClusterState(getVal.str, c.storeID, c.modelID)
		if err != nil {
			return ClusterState{}, false, err
		}
		return existing, true, nil
	}
	if _, err := conn.do(ctx, c.timeout, "MULTI"); err != nil {
		return ClusterState{}, false, err
	}
	if _, err := conn.do(ctx, c.timeout, "SET", c.stateKey, encodedInitial); err != nil {
		return ClusterState{}, false, err
	}
	execVal, err := conn.do(ctx, c.timeout, "EXEC")
	if err != nil {
		return ClusterState{}, false, err
	}
	if execVal.isNull {
		return ClusterState{}, false, nil
	}
	return initial, true, nil
}

func (c *RedisStateCoordinator) Load(ctx context.Context) (ClusterState, error) {
	if ctx == nil {
		return ClusterState{}, fmt.Errorf("cluster coordinator requires a context")
	}
	if err := ctx.Err(); err != nil {
		return ClusterState{}, err
	}

	c.cacheMu.Lock()
	if c.hasCache && c.syncInterval > 0 && time.Since(c.lastSync) < c.syncInterval {
		out := c.cached.Clone()
		c.cacheMu.Unlock()
		return out, nil
	}
	c.cacheMu.Unlock()

	val, err := c.doSimple(ctx, "GET", c.stateKey)
	if err != nil {
		return ClusterState{}, err
	}
	if val.isNull {
		return ClusterState{}, fmt.Errorf("cluster state key %q is missing", c.stateKey)
	}
	state, err := decodeValidatedClusterState(val.str, c.storeID, c.modelID)
	if err != nil {
		return ClusterState{}, err
	}
	c.setCache(state)
	return state.Clone(), nil
}

func (c *RedisStateCoordinator) PublishRefresh(
	ctx context.Context,
	scope authorized.ArtifactAuthorizationScope,
	now time.Time,
) (ClusterState, error) {
	return c.updateStateCAS(ctx, func(current ClusterState) (ClusterState, error) {
		return mergeClusterRefresh(current, scope, now)
	})
}

func (c *RedisStateCoordinator) PublishRevoke(
	ctx context.Context,
	resourceIDs []protocol.ResourceID,
	retire bool,
	now time.Time,
) (ClusterState, error) {
	return c.updateStateCAS(ctx, func(current ClusterState) (ClusterState, error) {
		return mergeClusterRevoke(current, resourceIDs, retire, now)
	})
}

func (c *RedisStateCoordinator) updateStateCAS(
	ctx context.Context,
	mutate func(ClusterState) (ClusterState, error),
) (ClusterState, error) {
	if ctx == nil {
		return ClusterState{}, fmt.Errorf("cluster coordinator requires a context")
	}
	for attempt := 0; attempt < redisCASMaxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return ClusterState{}, err
		}
		conn, _, err := c.acquireConn(ctx)
		if err != nil {
			return ClusterState{}, err
		}
		next, done, connErr := c.casAttempt(ctx, conn, mutate)
		if connErr != nil {
			_ = conn.close()
			return ClusterState{}, connErr
		}
		c.releaseConn(conn)
		if done {
			c.setCache(next)
			return next.Clone(), nil
		}
		if err := sleepWithContext(ctx, casBackoff(attempt)); err != nil {
			return ClusterState{}, err
		}
	}
	return ClusterState{}, ErrClusterCoordinatorConflict
}

func (c *RedisStateCoordinator) casAttempt(
	ctx context.Context,
	conn *redisConn,
	mutate func(ClusterState) (ClusterState, error),
) (ClusterState, bool, error) {
	if _, err := conn.do(ctx, c.timeout, "WATCH", c.stateKey); err != nil {
		return ClusterState{}, false, err
	}
	getVal, err := conn.do(ctx, c.timeout, "GET", c.stateKey)
	if err != nil {
		return ClusterState{}, false, err
	}
	if getVal.isNull {
		_, _ = conn.do(ctx, c.timeout, "UNWATCH")
		return ClusterState{}, false, fmt.Errorf("cluster state key %q is not initialized", c.stateKey)
	}
	current, err := decodeValidatedClusterState(getVal.str, c.storeID, c.modelID)
	if err != nil {
		_, _ = conn.do(ctx, c.timeout, "UNWATCH")
		return ClusterState{}, false, err
	}
	next, err := mutate(current)
	if err != nil {
		_, _ = conn.do(ctx, c.timeout, "UNWATCH")
		return ClusterState{}, false, err
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		_, _ = conn.do(ctx, c.timeout, "UNWATCH")
		return ClusterState{}, false, err
	}
	if _, err := conn.do(ctx, c.timeout, "MULTI"); err != nil {
		return ClusterState{}, false, err
	}
	if _, err := conn.do(ctx, c.timeout, "SET", c.stateKey, string(encoded)); err != nil {
		return ClusterState{}, false, err
	}
	execVal, err := conn.do(ctx, c.timeout, "EXEC")
	if err != nil {
		return ClusterState{}, false, err
	}
	if execVal.isNull {
		return ClusterState{}, false, nil
	}
	return next, true, nil
}

// RateLimiter constructs a Redis-backed fixed-minute DistributedRateLimiter
// keyed by SHA-256(principalID) so raw principal identifiers are never stored
// as Redis keys.
func (c *RedisStateCoordinator) RateLimiter(rpm int) (DistributedRateLimiter, error) {
	if c == nil {
		return nil, fmt.Errorf("redis coordinator is required")
	}
	if rpm <= 0 {
		return nil, fmt.Errorf("rate limit RPM must be positive")
	}
	return &redisRateLimiter{
		coord: c,
		rpm:   int64(rpm),
	}, nil
}

type redisRateLimiter struct {
	coord *RedisStateCoordinator
	rpm   int64
}

func (l *redisRateLimiter) Allow(
	ctx context.Context,
	principalID string,
	now time.Time,
) (bool, time.Duration, error) {
	if ctx == nil {
		return false, 0, fmt.Errorf("rate limiter requires a context")
	}
	if err := ctx.Err(); err != nil {
		return false, 0, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	sum := sha256.Sum256([]byte(principalID))
	principalHash := hex.EncodeToString(sum[:16])
	minuteBucket := now.Unix() / 60
	key := fmt.Sprintf("%s:rl:%s:%d", l.coord.keyPrefix, principalHash, minuteBucket)

	conn, reused, err := l.coord.acquireConn(ctx)
	if err != nil {
		return false, 0, err
	}
	val, err := conn.do(ctx, l.coord.timeout, "INCR", key)
	if err != nil && reused && !isRedisProtocolError(err) {
		_ = conn.close()
		conn, err = l.coord.dialConn(ctx)
		if err != nil {
			return false, 0, err
		}
		val, err = conn.do(ctx, l.coord.timeout, "INCR", key)
	}
	if err != nil {
		_ = conn.close()
		return false, 0, err
	}
	if val.kind != respInteger {
		_ = conn.close()
		return false, 0, fmt.Errorf("unexpected redis INCR reply type %q", val.kind)
	}
	if val.integer == 1 {
		if _, expErr := conn.do(ctx, l.coord.timeout, "PEXPIRE", key, strconv.Itoa(redisRateLimitTTLMs)); expErr != nil {
			_ = conn.close()
			return false, 0, expErr
		}
	}
	l.coord.releaseConn(conn)

	if val.integer <= l.rpm {
		return true, 0, nil
	}
	remainingSecs := 60 - (now.Unix() % 60)
	if remainingSecs < 1 {
		remainingSecs = 1
	}
	return false, time.Duration(remainingSecs) * time.Second, nil
}

func (c *RedisStateCoordinator) Close() error {
	c.poolMu.Lock()
	c.closed = true
	conns := c.idle
	c.idle = nil
	c.poolMu.Unlock()

	var errs []error
	for _, conn := range conns {
		if err := conn.close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *RedisStateCoordinator) setCache(state ClusterState) {
	c.cacheMu.Lock()
	c.cached = state.Clone()
	c.hasCache = true
	c.lastSync = time.Now()
	c.cacheMu.Unlock()
}

func (c *RedisStateCoordinator) doSimple(ctx context.Context, args ...string) (respValue, error) {
	conn, reused, err := c.acquireConn(ctx)
	if err != nil {
		return respValue{}, err
	}
	val, err := conn.do(ctx, c.timeout, args...)
	if err != nil && reused && !isRedisProtocolError(err) {
		_ = conn.close()
		conn, err = c.dialConn(ctx)
		if err != nil {
			return respValue{}, err
		}
		val, err = conn.do(ctx, c.timeout, args...)
	}
	if err != nil {
		_ = conn.close()
		return respValue{}, err
	}
	c.releaseConn(conn)
	return val, nil
}

func isRedisProtocolError(err error) bool {
	return err != nil && strings.HasPrefix(err.Error(), "redis error:")
}

func (c *RedisStateCoordinator) acquireConn(ctx context.Context) (*redisConn, bool, error) {
	c.poolMu.Lock()
	if c.closed {
		c.poolMu.Unlock()
		return nil, false, fmt.Errorf("redis cluster coordinator is closed")
	}
	if n := len(c.idle); n > 0 {
		conn := c.idle[n-1]
		c.idle = c.idle[:n-1]
		c.poolMu.Unlock()
		return conn, true, nil
	}
	c.poolMu.Unlock()

	conn, err := c.dialConn(ctx)
	return conn, false, err
}

func (c *RedisStateCoordinator) releaseConn(conn *redisConn) {
	if conn == nil {
		return
	}
	c.poolMu.Lock()
	if c.closed || len(c.idle) >= defaultRedisMaxIdle {
		c.poolMu.Unlock()
		_ = conn.close()
		return
	}
	c.idle = append(c.idle, conn)
	c.poolMu.Unlock()
}

func (c *RedisStateCoordinator) dialConn(ctx context.Context) (*redisConn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	var rawConn net.Conn
	var err error
	dialer := &net.Dialer{Timeout: c.timeout}
	if c.endpoint.useTLS {
		tlsCfg := c.tlsConfig
		if tlsCfg == nil {
			tlsCfg = &tls.Config{ServerName: c.endpoint.host, MinVersion: tls.VersionTLS12}
		} else {
			tlsCfg = tlsCfg.Clone()
			if tlsCfg.ServerName == "" {
				tlsCfg.ServerName = c.endpoint.host
			}
		}
		rawConn, err = (&tls.Dialer{NetDialer: dialer, Config: tlsCfg}).DialContext(dialCtx, "tcp", c.endpoint.addr)
	} else {
		rawConn, err = dialer.DialContext(dialCtx, "tcp", c.endpoint.addr)
	}
	if err != nil {
		return nil, fmt.Errorf("dial redis %s: %w", c.endpoint.addr, err)
	}

	rc := &redisConn{
		conn: rawConn,
		r:    bufio.NewReader(rawConn),
	}
	if c.endpoint.password != "" {
		var authErr error
		if c.endpoint.username != "" {
			_, authErr = rc.do(ctx, c.timeout, "AUTH", c.endpoint.username, c.endpoint.password)
		} else {
			_, authErr = rc.do(ctx, c.timeout, "AUTH", c.endpoint.password)
		}
		if authErr != nil {
			_ = rc.close()
			return nil, fmt.Errorf("redis AUTH: %w", authErr)
		}
	}
	if c.endpoint.db > 0 {
		if _, err := rc.do(ctx, c.timeout, "SELECT", strconv.Itoa(c.endpoint.db)); err != nil {
			_ = rc.close()
			return nil, fmt.Errorf("redis SELECT %d: %w", c.endpoint.db, err)
		}
	}
	return rc, nil
}

type redisConn struct {
	conn net.Conn
	r    *bufio.Reader
}

func (c *redisConn) close() error {
	return c.conn.Close()
}

func (c *redisConn) do(ctx context.Context, timeout time.Duration, args ...string) (respValue, error) {
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := c.conn.SetDeadline(deadline); err != nil {
		return respValue{}, err
	}
	if err := writeRESPCommand(c.conn, args...); err != nil {
		return respValue{}, err
	}
	val, err := readRESPValue(c.r)
	if err != nil {
		return respValue{}, err
	}
	if val.kind == respError {
		return respValue{}, fmt.Errorf("redis error: %s", val.str)
	}
	return val, nil
}

type respKind byte

const (
	respSimpleString respKind = '+'
	respError        respKind = '-'
	respInteger      respKind = ':'
	respBulkString   respKind = '$'
	respArray        respKind = '*'
)

type respValue struct {
	kind    respKind
	str     string
	integer int64
	array   []respValue
	isNull  bool
}

func writeRESPCommand(w io.Writer, args ...string) error {
	var b strings.Builder
	b.WriteByte('*')
	b.WriteString(strconv.Itoa(len(args)))
	b.WriteString("\r\n")
	for _, arg := range args {
		b.WriteByte('$')
		b.WriteString(strconv.Itoa(len(arg)))
		b.WriteString("\r\n")
		b.WriteString(arg)
		b.WriteString("\r\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func readRESPValue(r *bufio.Reader) (respValue, error) {
	line, err := readRESPLine(r)
	if err != nil {
		return respValue{}, err
	}
	if len(line) == 0 {
		return respValue{}, fmt.Errorf("empty RESP frame")
	}
	kind := respKind(line[0])
	rest := line[1:]
	switch kind {
	case respSimpleString, respError:
		return respValue{kind: kind, str: rest}, nil
	case respInteger:
		n, err := strconv.ParseInt(rest, 10, 64)
		if err != nil {
			return respValue{}, fmt.Errorf("invalid RESP integer %q: %w", rest, err)
		}
		return respValue{kind: kind, integer: n}, nil
	case respBulkString:
		n, err := strconv.Atoi(rest)
		if err != nil {
			return respValue{}, fmt.Errorf("invalid RESP bulk length %q: %w", rest, err)
		}
		if n == -1 {
			return respValue{kind: kind, isNull: true}, nil
		}
		if n < 0 || n > maxRESPBulkStringBytes {
			return respValue{}, fmt.Errorf("RESP bulk length %d out of bounds", n)
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return respValue{}, err
		}
		if buf[n] != '\r' || buf[n+1] != '\n' {
			return respValue{}, fmt.Errorf("RESP bulk string missing CRLF terminator")
		}
		return respValue{kind: kind, str: string(buf[:n])}, nil
	case respArray:
		n, err := strconv.Atoi(rest)
		if err != nil {
			return respValue{}, fmt.Errorf("invalid RESP array length %q: %w", rest, err)
		}
		if n == -1 {
			return respValue{kind: kind, isNull: true}, nil
		}
		if n < 0 || n > 1024 {
			return respValue{}, fmt.Errorf("RESP array length %d out of bounds", n)
		}
		items := make([]respValue, n)
		for i := range n {
			item, err := readRESPValue(r)
			if err != nil {
				return respValue{}, err
			}
			items[i] = item
		}
		return respValue{kind: kind, array: items}, nil
	default:
		return respValue{}, fmt.Errorf("unsupported RESP prefix %q", line[0])
	}
}

func readRESPLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	if len(line) < 2 || line[len(line)-2] != '\r' {
		return "", fmt.Errorf("RESP line missing CRLF")
	}
	return line[:len(line)-2], nil
}

func decodeValidatedClusterState(raw, storeID, modelID string) (ClusterState, error) {
	var state ClusterState
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		return ClusterState{}, fmt.Errorf("decode redis cluster state: %w", err)
	}
	if err := state.Validate(); err != nil {
		return ClusterState{}, err
	}
	if err := ensureClusterScopeMatch(state, storeID, modelID); err != nil {
		return ClusterState{}, err
	}
	return state, nil
}

func casBackoff(attempt int) time.Duration {
	d := time.Duration(attempt+1) * 2 * time.Millisecond
	if d > 25*time.Millisecond {
		d = 25 * time.Millisecond
	}
	return d
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
