// Package revocation follows skgate's signed revocation feed (skgate docs/REVOCATION_FEED.md, pkg/revfeed) and applies it to skvault's leases.
//
// skgate is the revocation authority (decision D5). A Watcher keeps the verified revfeed.State on disk (mode 0600) and in memory, polls the feed,
// and after every successful sync revokes every outstanding lease whose artifact is revoked or quarantined for the lease's environment and tenant
// (skgate's rules, revfeed.State.Blocked). Every revoked lease and every advance of the feed head is recorded in the audit chain.
//
// A page that would roll the state back, skip events, continue another history, is not signed by the pinned decision key, is for another gate,
// a non-production gate (in production) or is stale is refused by revfeed.Verify; the state is kept unchanged and the refusal is audited.
//
// Fail closed: the revocation state is "unknown" until the first successful sync of this process and whenever the last successful sync is older
// than MaxAge. While it is unknown, Check refuses (the server answers 503, no lease use is consumed) and no lease is issued.
package revocation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"

	"github.com/domehahn/skvault/pkg/audit"
	"github.com/domehahn/skvault/pkg/lease"
)

var (
	// ErrUnknown means the revocation state is not known to be current (never synced, or the last sync is older than MaxAge).
	ErrUnknown = errors.New("revocation state unknown: the skgate revocation feed has not been verified recently")
	// ErrBlocked means the lease's artifact (tree or package digest) or the authorization's signing key is revoked or quarantined.
	ErrBlocked = errors.New("revoked or quarantined by skgate")
)

// Syncer fetches and verifies the feed from a state; revfeed.Client implements it.
type Syncer interface {
	Sync(ctx context.Context, st revfeed.State) (revfeed.State, error)
}

// Principal is the audit principal of feed-driven revocations.
const Principal = "skgate-revocation-feed"

// MaxMaxAge bounds the configurable staleness window.
const MaxMaxAge = time.Hour

// Config wires a Watcher.
type Config struct {
	Feed      Syncer
	StatePath string
	// MaxAge is how long a successful sync keeps the state current (default 60 s, at most MaxMaxAge).
	MaxAge time.Duration
	Leases *lease.Manager
	Audit  *audit.Log
	Now    func() time.Time
}

// Watcher is safe for concurrent use.
type Watcher struct {
	cfg      Config
	mu       sync.RWMutex
	st       revfeed.State
	syncedAt time.Time
	lastErr  string
	syncMu   sync.Mutex
}

// New loads the persisted state (a missing file is the empty state). The state is not current until the first Sync.
func New(c Config) (*Watcher, error) {
	if c.Feed == nil || c.StatePath == "" || c.Leases == nil || c.Audit == nil {
		return nil, errors.New("revocation: feed, state path, leases and audit are required")
	}
	if c.MaxAge == 0 {
		c.MaxAge = 60 * time.Second
	}
	if c.MaxAge < 0 || c.MaxAge > MaxMaxAge {
		return nil, fmt.Errorf("revocation: max age must be within (0, %s]", MaxMaxAge)
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if fi, err := os.Stat(c.StatePath); err == nil && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("revocation: state file %s must not be accessible to group or others", c.StatePath)
	}
	st, err := revfeed.LoadState(c.StatePath)
	if err != nil {
		return nil, err
	}
	return &Watcher{cfg: c, st: st}, nil
}

// Status is a snapshot for operators.
type Status struct {
	GateID    string    `json:"gate_id"`
	Head      uint64    `json:"head"`
	HeadHash  string    `json:"head_hash"`
	Records   int       `json:"records_in_force"`
	SyncedAt  time.Time `json:"synced_at"`
	Current   bool      `json:"current"`
	LastError string    `json:"last_error,omitempty"`
}

func (w *Watcher) current(now time.Time) bool {
	return !w.syncedAt.IsZero() && now.Sub(w.syncedAt) <= w.cfg.MaxAge && !now.Before(w.syncedAt.Add(-time.Minute))
}

// Status reports the state.
func (w *Watcher) Status() Status {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return Status{GateID: w.st.GateID, Head: w.st.Head, HeadHash: w.st.HeadHash, Records: len(w.st.Records), SyncedAt: w.syncedAt,
		Current: w.current(w.cfg.Now()), LastError: w.lastErr}
}

// identifiers are the revocation identifiers a lease rests on: its tree digest, its package digest, and the key that signed its authorization.
func identifiers(skillDigest, packageDigest, signerKeyID string) []string {
	ids := []string{skillDigest}
	if packageDigest != "" && packageDigest != skillDigest {
		ids = append(ids, packageDigest)
	}
	if signerKeyID != "" {
		ids = append(ids, "key:"+signerKeyID)
	}
	return ids
}

func blocked(st revfeed.State, ids []string, env, tenant string) (string, bool) {
	for _, id := range ids {
		if id == "" {
			continue
		}
		if st.Revoked(id, env, tenant) {
			return "revoked " + id, true
		}
		if st.Quarantined(id, env, tenant) {
			return "quarantined " + id, true
		}
	}
	return "", false
}

// Check is the redeem-time check of one lease: ErrUnknown while the state is not current, ErrBlocked (wrapped, with the identifier) when the
// lease is revoked or quarantined.
func (w *Watcher) Check(l lease.Lease) error {
	return w.CheckIdentifiers(l.SkillDigest, l.PackageDigest, l.SignerKeyID, l.Environment, l.Tenant)
}

// CheckIdentifiers is Check for an authorization before a lease exists (issue time).
func (w *Watcher) CheckIdentifiers(skillDigest, packageDigest, signerKeyID, env, tenant string) error {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if !w.current(w.cfg.Now()) {
		return ErrUnknown
	}
	if why, ok := blocked(w.st, identifiers(skillDigest, packageDigest, signerKeyID), env, tenant); ok {
		return fmt.Errorf("%w: %s (feed head %d)", ErrBlocked, why, w.st.Head)
	}
	return nil
}

func (w *Watcher) refused(err error) {
	w.mu.Lock()
	msg := err.Error()
	changed := msg != w.lastErr
	w.lastErr = msg
	head := w.st.Head
	w.mu.Unlock()
	if !changed {
		return
	}
	// a refused page is audited once per distinct reason: the state was kept, and the operator must see a rollback or forgery attempt
	kind := "unavailable"
	for _, e := range []error{revfeed.ErrRollback, revfeed.ErrGap, revfeed.ErrFork, revfeed.ErrSignature, revfeed.ErrGate, revfeed.ErrStale, revfeed.ErrNonce, revfeed.ErrMalformed} {
		if errors.Is(err, e) {
			kind = strings.TrimPrefix(e.Error(), "revfeed: ")
			break
		}
	}
	_, _ = w.cfg.Audit.Append(audit.Event{Action: audit.ActionFeedRefused, Principal: Principal,
		Details: fmt.Sprintf("feed refused (%s); state kept at head %d", kind, head)})
}

// Sync fetches and verifies the feed up to the gate's head, persists the new state, and sweeps the leases. On any feed error the state (in memory
// and on disk) is unchanged; the state stays current only until MaxAge after the last successful sync.
func (w *Watcher) Sync(ctx context.Context) error {
	w.syncMu.Lock()
	defer w.syncMu.Unlock()
	w.mu.RLock()
	prev := w.st
	w.mu.RUnlock()
	next, err := w.cfg.Feed.Sync(ctx, prev)
	if err != nil {
		w.refused(err)
		return err
	}
	if err := revfeed.SaveState(w.cfg.StatePath, next); err != nil {
		w.refused(fmt.Errorf("state not persisted: %w", err))
		return err
	}
	w.mu.Lock()
	w.st, w.syncedAt, w.lastErr = next, w.cfg.Now(), ""
	w.mu.Unlock()
	var errs []error
	if next.Head != prev.Head || next.HeadHash != prev.HeadHash {
		if _, err := w.cfg.Audit.Append(audit.Event{Action: audit.ActionFeed, Principal: Principal,
			Details: fmt.Sprintf("gate %s feed head %d -> %d (%s), %d records in force", next.GateID, prev.Head, next.Head, next.HeadHash, len(next.Records))}); err != nil {
			errs = append(errs, err)
		}
	}
	if _, err := w.Sweep(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Sweep revokes every outstanding lease blocked under the current state (whether or not the state is current: revoking is the safe direction)
// and records each revocation in the audit chain. It is idempotent: a lease revoked once is not matched again.
func (w *Watcher) Sweep() ([]lease.Lease, error) {
	w.mu.RLock()
	st := w.st
	w.mu.RUnlock()
	if len(st.Records) == 0 {
		return nil, nil
	}
	why := map[string]string{}
	hit, err := w.cfg.Leases.RevokeMatching(func(l lease.Lease) bool {
		r, ok := blocked(st, identifiers(l.SkillDigest, l.PackageDigest, l.SignerKeyID), l.Environment, l.Tenant)
		if ok {
			why[l.LeaseID] = r
		}
		return ok
	}, func(l lease.Lease) string {
		return fmt.Sprintf("skgate revocation feed (head %d): %s", st.Head, why[l.LeaseID])
	})
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, l := range hit {
		if _, err := w.cfg.Audit.Append(audit.Event{Action: audit.ActionRevoke, Principal: Principal, LeaseID: l.LeaseID, AuthorizationID: l.AuthorizationID,
			RunID: l.RunID, SkillDigest: l.SkillDigest, SecretName: l.SecretName, Details: l.RevokedReason}); err != nil {
			errs = append(errs, err)
		}
	}
	return hit, errors.Join(errs...)
}

// Run syncs every interval until ctx ends. Errors are kept in Status (and audited once per distinct reason); the state goes stale on its own.
func (w *Watcher) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		sctx, cancel := context.WithTimeout(ctx, interval+10*time.Second)
		_ = w.Sync(sctx)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
