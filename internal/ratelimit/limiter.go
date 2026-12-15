// Package ratelimit implements the token-bucket rate limiter shared between
// the HTTP S3 API and the native TCP protocol. Both transports import it; a
// second limiter would be a second definition of burst.
//
// Keys are transport-specific: the HTTP middleware limits by "ip:<client>"
// before authentication and by "<token_id>" after it; the proto server limits
// by "<token_id>" alone (see proto/server.go), so a token's budget is shared
// across all of its connections rather than granted per connection.
//
// Throughput (throughput.go) is the byte-denominated counterpart, and only the
// native server uses it: Limiter refuses requests, Throughput delays bytes.
package ratelimit

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

const defaultMaxBuckets = 65536

// Config holds rate-limiter configuration.
//
// Rate is requests per second. If Rate <= 0 the limiter is disabled (Allow
// always returns true). Burst is the maximum token-bucket capacity; if Burst
// <= 0 it defaults to 2 * Rate. MaxBuckets caps tracked keys to prevent
// unbounded memory growth under key/IP floods (defaults to defaultMaxBuckets).
type Config struct {
	Rate       float64
	Burst      int
	MaxBuckets int
}

// Limiter is a token-bucket limiter keyed by an opaque caller-supplied string.
// Safe for concurrent use. Buckets are lazily allocated per key and an idle
// cleanup goroutine evicts entries unused for more than 1 hour every 5 min.
type Limiter struct {
	config  Config
	buckets sync.Map // key string → *bucket
	count   atomic.Int64
	evictMu sync.Mutex

	stopCleanup chan struct{}
	stopOnce    sync.Once
}

type bucket struct {
	mu       sync.Mutex
	tokens   float64
	maxBurst float64
	rate     float64
	lastTime time.Time
	evicted  bool
}

// New constructs a Limiter. If cfg.Rate <= 0 the returned limiter permits all
// calls (this is the cheapest disabled state — no allocation per request).
//
// The cleanup goroutine is started automatically and stopped with Stop.
func New(cfg Config) *Limiter {
	if cfg.Burst <= 0 {
		cfg.Burst = max(int(cfg.Rate*2), 1)
	}
	if cfg.MaxBuckets <= 0 {
		cfg.MaxBuckets = defaultMaxBuckets
	}
	l := &Limiter{
		config:      cfg,
		stopCleanup: make(chan struct{}),
	}
	if cfg.Rate > 0 {
		go l.cleanupLoop()
	}
	return l
}

// Enabled reports whether this limiter will ever return false from Allow.
func (l *Limiter) Enabled() bool {
	return l != nil && l.config.Rate > 0
}

// Allow deducts one token for key and returns whether the request is permitted.
// If the limiter is disabled, Allow returns true without touching any state.
func (l *Limiter) Allow(key string) bool {
	if l == nil || l.config.Rate <= 0 {
		return true
	}

	now := time.Now()
	for {
		var b *bucket
		if val, ok := l.buckets.Load(key); ok {
			b = val.(*bucket)
		} else {
			b = l.loadOrCreateBucket(key, now)
		}

		b.mu.Lock()
		if b.evicted {
			b.mu.Unlock()
			continue
		}
		elapsed := now.Sub(b.lastTime).Seconds()
		if elapsed > 0 {
			b.tokens = math.Min(b.maxBurst, b.tokens+elapsed*b.rate)
			b.lastTime = now
		}

		allowed := b.tokens >= 1
		if allowed {
			b.tokens--
		}
		b.mu.Unlock()
		return allowed
	}
}

func (l *Limiter) loadOrCreateBucket(key string, now time.Time) *bucket {
	l.evictMu.Lock()
	defer l.evictMu.Unlock()

	if val, ok := l.buckets.Load(key); ok {
		return val.(*bucket)
	}
	if l.count.Load() >= int64(l.config.MaxBuckets) {
		l.evictLocked(now)
	}

	candidate := &bucket{
		tokens:   float64(l.config.Burst),
		maxBurst: float64(l.config.Burst),
		rate:     l.config.Rate,
		lastTime: now,
	}
	val, loaded := l.buckets.LoadOrStore(key, candidate)
	if !loaded {
		l.count.Add(1)
	}
	return val.(*bucket)
}

func (l *Limiter) deleteBucket(key any, b *bucket) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.evicted {
		return false
	}
	if l.buckets.CompareAndDelete(key, b) {
		b.evicted = true
		l.count.Add(-1)
		return true
	}
	return false
}

func (l *Limiter) evictLocked(now time.Time) {
	cutoff := now.Add(-1 * time.Hour)
	l.buckets.Range(func(key, value any) bool {
		b := value.(*bucket)
		b.mu.Lock()
		idle := !b.evicted && b.lastTime.Before(cutoff)
		if idle && l.buckets.CompareAndDelete(key, b) {
			b.evicted = true
			l.count.Add(-1)
		}
		b.mu.Unlock()
		return true
	})

	if l.count.Load() < int64(l.config.MaxBuckets) {
		return
	}

	l.buckets.Range(func(key, value any) bool {
		if l.count.Load() < int64(l.config.MaxBuckets) {
			return false
		}
		l.deleteBucket(key, value.(*bucket))
		return l.count.Load() >= int64(l.config.MaxBuckets)
	})
}

// RetryAfterSeconds returns a hint (in whole seconds) for the Retry-After
// header. Returns 0 when the limiter is disabled.
func (l *Limiter) RetryAfterSeconds() int {
	if l == nil || l.config.Rate <= 0 {
		return 0
	}
	return int(math.Ceil(1.0 / l.config.Rate))
}

// Stop halts the background cleanup goroutine. Safe to call multiple times.
func (l *Limiter) Stop() {
	if l == nil {
		return
	}
	l.stopOnce.Do(func() { close(l.stopCleanup) })
}

// bucketCount reports how many buckets the limiter currently holds. It exists so
// the cleanup loop's tests can assert that eviction actually happened.
func (l *Limiter) bucketCount() int {
	n := 0
	l.buckets.Range(func(_, _ any) bool {
		n++
		return true
	})
	return n
}

func (l *Limiter) cleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-l.stopCleanup:
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-1 * time.Hour)
			l.buckets.Range(func(key, value any) bool {
				b := value.(*bucket)
				b.mu.Lock()
				idle := !b.evicted && b.lastTime.Before(cutoff)
				if idle && l.buckets.CompareAndDelete(key, b) {
					b.evicted = true
					l.count.Add(-1)
				}
				b.mu.Unlock()
				return true
			})
		}
	}
}
