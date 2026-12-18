// Package ratelimit throttles and locks out callers of skvault's redeem path (and repeated authentication failures).
//
// Two mechanisms, both keyed by a caller key (a principal name, or a remote address for requests that do not authenticate):
//
//   - a token bucket (Rate per second, Burst) bounds how fast a key may call at all: excess calls get 429 without touching a lease;
//   - a failure counter: MaxFailures failed attempts within Window lock the key out for Lockout. A success resets the counter. While locked
//     out, every call is refused before any lease is looked up, so a stolen runner credential cannot be used to guess lease tokens or to probe
//     bindings.
//
// Separately, LeaseFailure counts binding failures (wrong digest, run or domain) per lease; the server revokes a lease after
// MaxLeaseFailures of them, because a legitimate runner presents the right bindings the first time.
//
// State is in memory and per process: a restart clears it (the leases themselves stay revoked).
package ratelimit

import (
	"sync"
	"time"
)

// Config sets the limits; zero values take the defaults.
type Config struct {
	Rate             float64       // calls per second per key (default 5)
	Burst            int           // bucket size (default 20)
	MaxFailures      int           // failures within Window that lock a key out (default 5)
	Window           time.Duration // default 5 minutes
	Lockout          time.Duration // default 15 minutes
	MaxLeaseFailures int           // binding failures that revoke a lease (default 3)
}

type bucket struct {
	tokens float64
	last   time.Time
}

type failures struct {
	count       int
	first       time.Time
	lockedUntil time.Time
}

// Limiter is safe for concurrent use.
type Limiter struct {
	cfg      Config
	mu       sync.Mutex
	buckets  map[string]*bucket
	failures map[string]*failures
	leases   map[string]int
	Now      func() time.Time
}

// New returns a limiter with defaults filled in.
func New(c Config) *Limiter {
	if c.Rate <= 0 {
		c.Rate = 5
	}
	if c.Burst <= 0 {
		c.Burst = 20
	}
	if c.MaxFailures <= 0 {
		c.MaxFailures = 5
	}
	if c.Window <= 0 {
		c.Window = 5 * time.Minute
	}
	if c.Lockout <= 0 {
		c.Lockout = 15 * time.Minute
	}
	if c.MaxLeaseFailures <= 0 {
		c.MaxLeaseFailures = 3
	}
	return &Limiter{cfg: c, buckets: map[string]*bucket{}, failures: map[string]*failures{}, leases: map[string]int{}, Now: time.Now}
}

// Config returns the effective configuration.
func (l *Limiter) Config() Config { return l.cfg }

// Decision is the answer of Allow.
type Decision int

const (
	Allowed Decision = iota
	RateLimited
	LockedOut
)

// Allow takes one token for key. It refuses a locked-out key (and reports how long the lockout lasts) and a key over its rate.
func (l *Limiter) Allow(key string) (Decision, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	l.prune(now)
	if f := l.failures[key]; f != nil && now.Before(f.lockedUntil) {
		return LockedOut, f.lockedUntil.Sub(now)
	}
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: float64(l.cfg.Burst), last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.cfg.Rate
	if b.tokens > float64(l.cfg.Burst) {
		b.tokens = float64(l.cfg.Burst)
	}
	b.last = now
	if b.tokens < 1 {
		return RateLimited, time.Duration((1 - b.tokens) / l.cfg.Rate * float64(time.Second))
	}
	b.tokens--
	return Allowed, 0
}

// Locked reports whether key is locked out (without taking a token).
func (l *Limiter) Locked(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	if f := l.failures[key]; f != nil && now.Before(f.lockedUntil) {
		return true, f.lockedUntil.Sub(now)
	}
	return false, 0
}

// Failure records a failed attempt of key and reports whether this failure locked the key out.
func (l *Limiter) Failure(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	f := l.failures[key]
	if f == nil || now.Sub(f.first) > l.cfg.Window {
		f = &failures{first: now}
		l.failures[key] = f
	}
	f.count++
	if f.count >= l.cfg.MaxFailures && !now.Before(f.lockedUntil) {
		f.lockedUntil = now.Add(l.cfg.Lockout)
		f.count, f.first = 0, now
		return true
	}
	return false
}

// Success clears the failure counter of key (a lockout in force stays in force).
func (l *Limiter) Success(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if f := l.failures[key]; f != nil && !l.Now().Before(f.lockedUntil) {
		delete(l.failures, key)
	}
}

// LeaseFailure records a binding failure on a lease and reports whether the lease has now reached MaxLeaseFailures (the caller revokes it).
func (l *Limiter) LeaseFailure(leaseID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.leases[leaseID]++
	if l.leases[leaseID] >= l.cfg.MaxLeaseFailures {
		delete(l.leases, leaseID)
		return true
	}
	return false
}

// prune drops idle entries so the maps cannot grow without bound.
func (l *Limiter) prune(now time.Time) {
	if len(l.buckets) < 10000 && len(l.failures) < 10000 && len(l.leases) < 10000 {
		return
	}
	for k, b := range l.buckets {
		if now.Sub(b.last) > time.Duration(float64(l.cfg.Burst)/l.cfg.Rate*float64(time.Second)) {
			delete(l.buckets, k)
		}
	}
	for k, f := range l.failures {
		if now.Sub(f.first) > l.cfg.Window && !now.Before(f.lockedUntil) {
			delete(l.failures, k)
		}
	}
	if len(l.leases) >= 10000 {
		l.leases = map[string]int{}
	}
}
