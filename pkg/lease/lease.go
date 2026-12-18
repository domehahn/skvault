// Package lease issues and redeems short-lived, single-purpose leases on named secrets.
//
// A lease is bound to: the secret name, the skill tree digest (artifact_digest of the skgate execution authorization), the run id, the
// authorization id and decision id, optionally one egress domain, an expiry that never exceeds the authorization's, and a use count
// of 1..10. The bearer token is returned once and only its SHA-256 is stored. State is persisted (atomic replace, mode 0600) so a
// token printed by one process can be redeemed through the server by another and survives restarts.
//
// Redemption fails closed: every binding the lease carries must be presented and must match; an empty digest, run id or (when the
// lease has a domain) an empty domain is a mismatch, never a wildcard.
package lease

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/domehahn/skvault/pkg/treedigest"
)

const (
	MaxUsesLimit = 10
	MaxTTL       = time.Hour
	TokenPrefix  = "skv_"
)

// Errors returned by Redeem; the API maps them to one generic denial plus an audited reason code.
var (
	ErrNotFound       = errors.New("lease not found")
	ErrRevoked        = errors.New("lease revoked")
	ErrExpired        = errors.New("lease expired")
	ErrDigestMismatch = errors.New("skill digest mismatch")
	ErrRunMismatch    = errors.New("run id mismatch")
	ErrDomain         = errors.New("egress domain not allowed")
	ErrExhausted      = errors.New("lease use limit reached")
	ErrDuplicate      = errors.New("a lease for this authorization and secret already exists")
	ErrInvalid        = errors.New("invalid lease request")
)

type Lease struct {
	LeaseID         string     `json:"lease_id"`
	TokenHash       string     `json:"token_hash,omitempty"`
	SecretName      string     `json:"secret_name"`
	SkillDigest     string     `json:"skill_digest"`
	PackageDigest   string     `json:"package_digest,omitempty"`
	SignerKeyID     string     `json:"signer_key_id,omitempty"`
	AllowedDomain   string     `json:"allowed_domain,omitempty"`
	AuthorizationID string     `json:"authorization_id"`
	DecisionID      string     `json:"decision_id,omitempty"`
	RunID           string     `json:"run_id"`
	Environment     string     `json:"environment,omitempty"`
	Tenant          string     `json:"tenant,omitempty"`
	IssuedBy        string     `json:"issued_by,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       time.Time  `json:"expires_at"`
	MaxUses         int        `json:"max_uses"`
	UseCount        int        `json:"use_count"`
	Revoked         bool       `json:"revoked"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
	RevokedReason   string     `json:"revoked_reason,omitempty"`
}

// Public returns a copy without the token hash.
func (l Lease) Public() Lease { l.TokenHash = ""; return l }

// IssueRequest is everything needed to create a lease; the server fills the bindings from a verified skgate authorization.
type IssueRequest struct {
	SecretName      string
	SkillDigest     string
	PackageDigest   string // the admitted package digest when the authorization carries one (skgate keys revocations by it)
	SignerKeyID     string // the skgate decision key that signed the authorization
	AllowedDomain   string
	AuthorizationID string
	DecisionID      string
	RunID           string
	Environment     string
	Tenant          string
	IssuedBy        string
	TTL             time.Duration
	NotAfter        time.Time // the lease never outlives this (the authorization's expiry); zero means no extra bound
	MaxUses         int
}

type state struct {
	Version int               `json:"version"`
	Leases  map[string]*Lease `json:"leases"` // by lease_id
}

// Manager is safe for concurrent use. With a path it persists every change; with an empty path it is memory only (tests).
type Manager struct {
	mu    sync.Mutex
	path  string
	st    state
	byTok map[string]string // token hash -> lease id
	Now   func() time.Time
	lock  func()
}

// NewMemory returns a non-persistent manager.
func NewMemory() *Manager {
	return &Manager{st: state{Version: 1, Leases: map[string]*Lease{}}, byTok: map[string]string{}, Now: time.Now}
}

// Open loads (or creates) the persistent state at path and takes an exclusive process lock on it: two servers must never write
// the same state file.
func Open(path string) (*Manager, error) {
	m := NewMemory()
	m.path = path
	unlock, err := lockFile(path + ".lock")
	if err != nil {
		return nil, err
	}
	m.lock = unlock
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o077 != 0 {
			unlock()
			return nil, fmt.Errorf("lease store %s must not be accessible to group or others", path)
		}
		if err := json.Unmarshal(raw, &m.st); err != nil || m.st.Version != 1 {
			unlock()
			return nil, fmt.Errorf("lease store %s is corrupt or has an unsupported version", path)
		}
		if m.st.Leases == nil {
			m.st.Leases = map[string]*Lease{}
		}
		for id, l := range m.st.Leases {
			if l.LeaseID != id || len(l.TokenHash) != 64 {
				unlock()
				return nil, fmt.Errorf("lease store %s is corrupt (record %s)", path, id)
			}
			m.byTok[l.TokenHash] = id
		}
	case os.IsNotExist(err):
		if err := m.persist(); err != nil {
			unlock()
			return nil, err
		}
	default:
		unlock()
		return nil, err
	}
	return m, nil
}

// Close releases the process lock.
func (m *Manager) Close() {
	if m.lock != nil {
		m.lock()
		m.lock = nil
	}
}

func hashToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// Issue creates a lease and returns it together with the bearer token (shown once, never stored).
func (m *Manager) Issue(r IssueRequest) (Lease, string, error) {
	switch {
	case r.SecretName == "" || r.AuthorizationID == "" || r.RunID == "":
		return Lease{}, "", fmt.Errorf("%w: secret name, authorization id and run id are required", ErrInvalid)
	case !validDigest(r.SkillDigest):
		return Lease{}, "", fmt.Errorf("%w: skill digest must be sha256:<64 hex>", ErrInvalid)
	case r.PackageDigest != "" && !validDigest(r.PackageDigest):
		return Lease{}, "", fmt.Errorf("%w: package digest must be sha256:<64 hex>", ErrInvalid)
	case r.TTL <= 0 || r.TTL > MaxTTL:
		return Lease{}, "", fmt.Errorf("%w: ttl must be within (0, %s]", ErrInvalid, MaxTTL)
	case r.MaxUses < 1 || r.MaxUses > MaxUsesLimit:
		return Lease{}, "", fmt.Errorf("%w: max uses must be 1..%d", ErrInvalid, MaxUsesLimit)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.Now().UTC()
	exp := now.Add(r.TTL)
	if !r.NotAfter.IsZero() && r.NotAfter.Before(exp) {
		exp = r.NotAfter.UTC()
	}
	if !exp.After(now) {
		return Lease{}, "", fmt.Errorf("%w: authorization already expired", ErrInvalid)
	}
	for _, l := range m.st.Leases {
		if l.AuthorizationID == r.AuthorizationID && l.SecretName == r.SecretName {
			return Lease{}, "", ErrDuplicate
		}
	}
	token := TokenPrefix + randHex(32)
	l := &Lease{
		LeaseID: "lease_" + randHex(16), TokenHash: hashToken(token), SecretName: r.SecretName, SkillDigest: r.SkillDigest,
		PackageDigest: r.PackageDigest, SignerKeyID: r.SignerKeyID,
		AllowedDomain: r.AllowedDomain, AuthorizationID: r.AuthorizationID, DecisionID: r.DecisionID, RunID: r.RunID,
		Environment: r.Environment, Tenant: r.Tenant, IssuedBy: r.IssuedBy, CreatedAt: now, ExpiresAt: exp, MaxUses: r.MaxUses,
	}
	m.st.Leases[l.LeaseID] = l
	m.byTok[l.TokenHash] = l.LeaseID
	if err := m.persist(); err != nil {
		delete(m.st.Leases, l.LeaseID)
		delete(m.byTok, l.TokenHash)
		return Lease{}, "", err
	}
	return l.Public(), token, nil
}

// Lookup returns the lease a token belongs to without consuming a use (used to audit denials).
func (m *Manager) Lookup(token string) (Lease, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.find(token); l != nil {
		return l.Public(), true
	}
	return Lease{}, false
}

func (m *Manager) find(token string) *Lease {
	h := hashToken(token)
	id, ok := m.byTok[h]
	if !ok {
		return nil
	}
	l := m.st.Leases[id]
	if l == nil || subtle.ConstantTimeCompare([]byte(l.TokenHash), []byte(h)) != 1 {
		return nil
	}
	return l
}

// Check validates every binding without consuming a use.
func (m *Manager) check(l *Lease, skillDigest, runID, domain string, now time.Time) error {
	switch {
	case l.Revoked:
		return ErrRevoked
	case !now.Before(l.ExpiresAt):
		return ErrExpired
	case skillDigest == "" || l.SkillDigest != skillDigest:
		return ErrDigestMismatch
	case runID == "" || l.RunID != runID:
		return ErrRunMismatch
	case l.AllowedDomain != "" && l.AllowedDomain != domain:
		return ErrDomain
	case l.UseCount >= l.MaxUses:
		return ErrExhausted
	}
	return nil
}

// Redeem validates the token and all bindings and, on success, consumes one use (persisted before it returns). The check, the
// increment and the persistence are one atomic step under the lock, so concurrent redeemers cannot exceed max uses.
func (m *Manager) Redeem(token, skillDigest, runID, domain string) (Lease, error) {
	return m.RedeemChecked(token, skillDigest, runID, domain, nil)
}

// RedeemChecked is Redeem with an extra gate: after every binding matched, and still under the lock, guard (if not nil) sees the lease; an
// error from it refuses the redemption without consuming a use and is returned as is. skvault uses it for the revocation-feed check, so a
// revocation applied by the feed cannot race a redemption that already passed its own check.
func (m *Manager) RedeemChecked(token, skillDigest, runID, domain string, guard func(Lease) error) (Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.find(token)
	if l == nil {
		return Lease{}, ErrNotFound
	}
	if err := m.check(l, skillDigest, runID, domain, m.Now().UTC()); err != nil {
		return l.Public(), err
	}
	if guard != nil {
		if err := guard(l.Public()); err != nil {
			return l.Public(), err
		}
	}
	l.UseCount++
	if err := m.persist(); err != nil {
		l.UseCount--
		return l.Public(), err
	}
	return l.Public(), nil
}

// Refund gives one use back (the caller could not deliver the secret after a successful Redeem, e.g. the audit log was not writable).
func (m *Manager) Refund(leaseID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.st.Leases[leaseID]
	if l == nil || l.UseCount == 0 {
		return ErrNotFound
	}
	l.UseCount--
	return m.persist()
}

// Revoke revokes one lease by id. Revoking an already revoked lease succeeds.
func (m *Manager) Revoke(leaseID, reason string) (Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.st.Leases[leaseID]
	if l == nil {
		return Lease{}, ErrNotFound
	}
	if !l.Revoked {
		old := *l
		now := m.Now().UTC()
		l.Revoked, l.RevokedAt, l.RevokedReason = true, &now, reason
		if err := m.persist(); err != nil {
			*l = old
			return Lease{}, err
		}
	}
	return l.Public(), nil
}

// Filter selects leases to revoke; at least one field is required (an empty filter would revoke everything).
type Filter struct {
	ArtifactDigest  string
	AuthorizationID string
	RunID           string
}

// RevokeBy revokes every not yet revoked lease matching all given fields and returns the affected leases (skgate revoked or
// quarantined an artifact, or an authorization/run was cancelled).
func (m *Manager) RevokeBy(f Filter, reason string) ([]Lease, error) {
	if f == (Filter{}) {
		return nil, fmt.Errorf("%w: an empty filter would revoke every lease", ErrInvalid)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.Now().UTC()
	var hit []*Lease
	for _, l := range m.st.Leases {
		if l.Revoked {
			continue
		}
		if (f.ArtifactDigest == "" || l.SkillDigest == f.ArtifactDigest) && (f.AuthorizationID == "" || l.AuthorizationID == f.AuthorizationID) && (f.RunID == "" || l.RunID == f.RunID) {
			hit = append(hit, l)
		}
	}
	for _, l := range hit {
		l.Revoked, l.RevokedAt, l.RevokedReason = true, &now, reason
	}
	if err := m.persist(); err != nil {
		for _, l := range hit {
			l.Revoked, l.RevokedAt, l.RevokedReason = false, nil, ""
		}
		return nil, err
	}
	out := make([]Lease, 0, len(hit))
	for _, l := range hit {
		out = append(out, l.Public())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LeaseID < out[j].LeaseID })
	return out, nil
}

// RevokeMatching revokes every not yet revoked, unexpired lease for which match returns true (the revocation feed's sweep) and returns the
// affected leases. It is all or nothing: if the state cannot be persisted nothing is revoked and the error is returned.
func (m *Manager) RevokeMatching(match func(Lease) bool, reason func(Lease) string) ([]Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.Now().UTC()
	var hit []*Lease
	for _, l := range m.st.Leases {
		if !l.Revoked && now.Before(l.ExpiresAt) && match(l.Public()) {
			hit = append(hit, l)
		}
	}
	if len(hit) == 0 {
		return nil, nil
	}
	for _, l := range hit {
		l.Revoked, l.RevokedAt, l.RevokedReason = true, &now, reason(l.Public())
	}
	if err := m.persist(); err != nil {
		for _, l := range hit {
			l.Revoked, l.RevokedAt, l.RevokedReason = false, nil, ""
		}
		return nil, err
	}
	out := make([]Lease, 0, len(hit))
	for _, l := range hit {
		out = append(out, l.Public())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LeaseID < out[j].LeaseID })
	return out, nil
}

// Get returns one lease (without token hash).
func (m *Manager) Get(leaseID string) (Lease, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.st.Leases[leaseID]; l != nil {
		return l.Public(), true
	}
	return Lease{}, false
}

// List returns all leases without token hashes, oldest first.
func (m *Manager) List() []Lease {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Lease, 0, len(m.st.Leases))
	for _, l := range m.st.Leases {
		out = append(out, l.Public())
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt) || (out[i].CreatedAt.Equal(out[j].CreatedAt) && out[i].LeaseID < out[j].LeaseID)
	})
	return out
}

func (m *Manager) persist() error {
	if m.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(m.st, "", " ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(m.path), ".skvault-lease-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, m.path)
}

func validDigest(v string) bool { return treedigest.Valid(v) }
