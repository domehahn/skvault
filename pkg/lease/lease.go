package lease

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

type Lease struct {
	LeaseID       string    `json:"lease_id"`
	Token         string    `json:"token"`
	SecretName    string    `json:"secret_name"`
	SkillDigest   string    `json:"skill_digest"`
	AllowedDomain string    `json:"allowed_domain,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	MaxUses       int       `json:"max_uses"`
	UseCount      int       `json:"use_count"`
	Revoked       bool      `json:"revoked"`
}

type Manager struct {
	mu     sync.Mutex
	leases map[string]*Lease
}

func NewManager() *Manager {
	return &Manager{
		leases: make(map[string]*Lease),
	}
}

func (m *Manager) Create(secretName, skillDigest, allowedDomain string, ttl time.Duration, maxUses int) (*Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	b := make([]byte, 16)
	_, _ = rand.Read(b)
	tokenBytes := make([]byte, 32)
	_, _ = rand.Read(tokenBytes)

	now := time.Now().UTC()
	l := &Lease{
		LeaseID:       "lease_" + hex.EncodeToString(b),
		Token:         "skv_" + hex.EncodeToString(tokenBytes),
		SecretName:    secretName,
		SkillDigest:   skillDigest,
		AllowedDomain: allowedDomain,
		CreatedAt:     now,
		ExpiresAt:     now.Add(ttl),
		MaxUses:       maxUses,
		UseCount:      0,
		Revoked:       false,
	}

	m.leases[l.Token] = l
	return l, nil
}

func (m *Manager) ValidateAndUse(token, skillDigest, targetDomain string) (*Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	l, ok := m.leases[token]
	if !ok {
		return nil, errors.New("lease token not found")
	}

	if l.Revoked {
		return nil, errors.New("lease token has been revoked")
	}

	if time.Now().UTC().After(l.ExpiresAt) {
		return nil, errors.New("lease token has expired")
	}

	if l.SkillDigest != "" && l.SkillDigest != skillDigest {
		return nil, fmt.Errorf("skill digest mismatch: token bound to %s, got %s", l.SkillDigest, skillDigest)
	}

	if l.AllowedDomain != "" && targetDomain != "" && l.AllowedDomain != targetDomain {
		return nil, fmt.Errorf("domain egress restriction violated: token restricted to %s, target %s", l.AllowedDomain, targetDomain)
	}

	if l.MaxUses > 0 && l.UseCount >= l.MaxUses {
		return nil, errors.New("lease token maximum usage limit exceeded")
	}

	l.UseCount++
	return l, nil
}

func (m *Manager) Revoke(leaseIDOrToken string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, l := range m.leases {
		if l.LeaseID == leaseIDOrToken || l.Token == leaseIDOrToken {
			l.Revoked = true
			return nil
		}
	}
	return errors.New("lease not found")
}
