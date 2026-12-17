// Package auth maps bearer tokens to named principals with one role each. Only SHA-256 hashes of the tokens are configured.
//
// Roles are separated on purpose:
//
//	issuer   create leases from a verified skgate execution authorization (the orchestrator)
//	runner   redeem a lease for the secret value (skrun); the only role that can ever receive a secret value
//	revoker  revoke leases (skgate revocation / quarantine propagation, operators)
//	auditor  read leases (without tokens) and the audit chain
//	admin    store secrets, plus revoker and auditor rights; an admin can NOT redeem and so can not read a secret back
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
)

type Role string

const (
	Issuer  Role = "issuer"
	Runner  Role = "runner"
	Revoker Role = "revoker"
	Auditor Role = "auditor"
	Admin   Role = "admin"
)

var valid = map[Role]bool{Issuer: true, Runner: true, Revoker: true, Auditor: true, Admin: true}

// Allowed lists the roles that may call an operation.
var (
	CanIssue  = []Role{Issuer}
	CanRedeem = []Role{Runner}
	CanRevoke = []Role{Revoker, Admin}
	CanAudit  = []Role{Auditor, Admin}
	CanStore  = []Role{Admin}
)

type Principal struct {
	Name string `json:"name"`
	Role Role   `json:"role"`
	// TokenSHA256 is the hex SHA-256 of the bearer token.
	TokenSHA256 string `json:"token_sha256"`
	hash        [32]byte
}

type Registry struct {
	ps []*Principal
}

// Load reads a principals file ({"principals":[...]}); the file must not be accessible to group or others.
func Load(path string) (*Registry, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("principals file %s must not be accessible to group or others", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

func Parse(raw []byte) (*Registry, error) {
	var f struct {
		Principals []*Principal `json:"principals"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("principals: %w", err)
	}
	if len(f.Principals) == 0 {
		return nil, fmt.Errorf("principals: none configured")
	}
	names, hashes := map[string]bool{}, map[string]bool{}
	for _, p := range f.Principals {
		if p.Name == "" || !valid[p.Role] {
			return nil, fmt.Errorf("principals: %q needs a name and a role of issuer|runner|revoker|auditor|admin", p.Name)
		}
		b, err := hex.DecodeString(p.TokenSHA256)
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("principals: %s: token_sha256 must be 64 hex characters", p.Name)
		}
		if names[p.Name] || hashes[p.TokenSHA256] {
			return nil, fmt.Errorf("principals: %s: duplicate name or token (one token must not serve two principals)", p.Name)
		}
		names[p.Name], hashes[p.TokenSHA256] = true, true
		copy(p.hash[:], b)
	}
	return &Registry{ps: f.Principals}, nil
}

// Authenticate returns the principal for a request's bearer token, or nil. Every principal is compared (constant time per
// comparison, no early exit) so response time does not reveal which one matched.
func (r *Registry) Authenticate(req *http.Request) *Principal {
	h := req.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(h, "Bearer ")
	if !ok || tok == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(tok))
	var found *Principal
	for _, p := range r.ps {
		if subtle.ConstantTimeCompare(sum[:], p.hash[:]) == 1 {
			found = p
		}
	}
	return found
}

// Has reports whether the principal holds one of the roles.
func (p *Principal) Has(roles []Role) bool {
	for _, r := range roles {
		if p.Role == r {
			return true
		}
	}
	return false
}

// NewToken returns a fresh random bearer token and the principals-file entry for it.
func NewToken(name string, role Role) (token string, entry Principal, err error) {
	if name == "" || !valid[role] {
		return "", Principal{}, fmt.Errorf("a name and a valid role are required")
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", Principal{}, err
	}
	token = "skvp_" + hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(token))
	return token, Principal{Name: name, Role: role, TokenSHA256: hex.EncodeToString(sum[:])}, nil
}
