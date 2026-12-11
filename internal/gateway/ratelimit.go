package gateway

import (
	"container/list"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sync"
	"time"
)

const (
	defaultMaxRateLimitPrincipals = 10_000
	minRateLimitBurst             = 5
)

// RateLimitConfig configures per-principal token-bucket rate limiting.
type RateLimitConfig struct {
	RPM           int
	Burst         int
	MaxPrincipals int
}

type principalBucket struct {
	principalID string
	tokens      float64
	lastSeen    time.Time
}

// PrincipalRateLimiter enforces bounded, thread-safe per-principal token-bucket
// rate limits. Idle entries are evicted in LRU order once the tracked principal
// count reaches MaxPrincipals so forged or unbounded principal IDs cannot exhaust memory.
type PrincipalRateLimiter struct {
	rpm           int
	burst         int
	maxPrincipals int
	ratePerSec    float64

	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List
}

// NewPrincipalRateLimiter constructs a per-principal rate limiter at rpm requests/minute
// with burst capacity max(rpm/6, 5) and bounded tracking up to 10,000 principals.
func NewPrincipalRateLimiter(rpm int) (*PrincipalRateLimiter, error) {
	return NewPrincipalRateLimiterWithConfig(RateLimitConfig{RPM: rpm})
}

// NewPrincipalRateLimiterWithConfig constructs a PrincipalRateLimiter from explicit settings.
func NewPrincipalRateLimiterWithConfig(cfg RateLimitConfig) (*PrincipalRateLimiter, error) {
	if cfg.RPM <= 0 {
		return nil, fmt.Errorf("rate limit RPM must be positive")
	}
	burst := cfg.Burst
	if burst <= 0 {
		burst = cfg.RPM / 6
		if burst < minRateLimitBurst {
			burst = minRateLimitBurst
		}
	}
	maxPrincipals := cfg.MaxPrincipals
	if maxPrincipals <= 0 {
		maxPrincipals = defaultMaxRateLimitPrincipals
	}
	return &PrincipalRateLimiter{
		rpm:           cfg.RPM,
		burst:         burst,
		maxPrincipals: maxPrincipals,
		ratePerSec:    float64(cfg.RPM) / 60.0,
		entries:       make(map[string]*list.Element),
		order:         list.New(),
	}, nil
}

// Allow attempts to consume one token for principalID at timestamp now.
// When denied, retryAfter reports the positive duration until one token is available.
func (l *PrincipalRateLimiter) Allow(principalID string, now time.Time) (allowed bool, retryAfter time.Duration) {
	if l == nil || l.rpm <= 0 {
		return true, 0
	}
	if now.IsZero() {
		now = time.Now()
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if elem, ok := l.entries[principalID]; ok {
		bucket := elem.Value.(*principalBucket)
		l.order.MoveToBack(elem)
		if now.After(bucket.lastSeen) {
			elapsed := now.Sub(bucket.lastSeen).Seconds()
			bucket.tokens += elapsed * l.ratePerSec
			if bucket.tokens > float64(l.burst) {
				bucket.tokens = float64(l.burst)
			}
			bucket.lastSeen = now
		}
		if bucket.tokens >= 1.0 {
			bucket.tokens -= 1.0
			return true, 0
		}
		needed := 1.0 - bucket.tokens
		waitSeconds := needed / l.ratePerSec
		wait := time.Duration(math.Ceil(waitSeconds * float64(time.Second)))
		if wait <= 0 {
			wait = time.Millisecond
		}
		return false, wait
	}

	for len(l.entries) >= l.maxPrincipals && l.order.Len() > 0 {
		oldest := l.order.Front()
		l.order.Remove(oldest)
		evicted := oldest.Value.(*principalBucket)
		delete(l.entries, evicted.principalID)
	}

	bucket := &principalBucket{
		principalID: principalID,
		tokens:      float64(l.burst) - 1.0,
		lastSeen:    now,
	}
	elem := l.order.PushBack(bucket)
	l.entries[principalID] = elem
	return true, 0
}

// Len returns the number of currently tracked principal buckets.
func (l *PrincipalRateLimiter) Len() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// AdminAuditEvent is a content-free structured audit record for gateway admin operations.
type AdminAuditEvent struct {
	Timestamp     time.Time `json:"timestamp"`
	Action        string    `json:"action"` // "refresh" or "revoke"
	Status        string    `json:"status"` // "ok" or "error"
	RevisionEpoch uint64    `json:"revision_epoch,omitempty"`
	CacheEpoch    uint64    `json:"cache_epoch,omitempty"`
	RevokedCount  int       `json:"revoked_count,omitempty"`
	Retired       bool      `json:"retired,omitempty"`
}

type adminAuditEmitter struct {
	mu     sync.Mutex
	writer io.Writer
	now    func() time.Time
}

func newAdminAuditEmitter(writer io.Writer, now func() time.Time) *adminAuditEmitter {
	if writer == nil {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	return &adminAuditEmitter{
		writer: writer,
		now:    now,
	}
}

func (e *adminAuditEmitter) emit(event AdminAuditEvent) {
	if e == nil || e.writer == nil {
		return
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = e.now().UTC()
	} else {
		event.Timestamp = event.Timestamp.UTC()
	}
	emitAdminAudit(&e.mu, e.writer, event)
}

func emitAdminAudit(mu *sync.Mutex, w io.Writer, event AdminAuditEvent) {
	if w == nil {
		return
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		return
	}
	line := append(encoded, '\n')
	if mu != nil {
		mu.Lock()
		defer mu.Unlock()
	}
	_, _ = w.Write(line)
}
