// Package auth maps a request to a named principal with one role. A principal is identified by a verified mTLS client certificate
// (cert_identity, optionally pinned by cert_sha256), by a bearer token (only its SHA-256 is configured), or by both.
//
// Rules (AuthenticateRequest):
//   - a verified client certificate that matches a principal makes that the principal; a bearer token presented with it must be that same
//     principal's token, and a principal configured with a token must present it (certificate and token are then two factors);
//   - a principal configured with a cert_identity is never authenticated by its token alone, nor with another principal's certificate;
//   - with requireCert (production) a request without a certificate principal is refused: a bearer-only principal cannot exist in production.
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
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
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
	// TokenSHA256 is the hex SHA-256 of the bearer token (optional when CertIdentity is set).
	TokenSHA256 string `json:"token_sha256,omitempty"`
	// CertIdentity names the client certificate of this principal: "uri:<URI SAN>" (e.g. a SPIFFE id), "dns:<DNS SAN>" or "cn:<subject CN>".
	CertIdentity string `json:"cert_identity,omitempty"`
	// CertSHA256 optionally pins the exact leaf certificate (hex SHA-256 of its DER).
	CertSHA256 string `json:"cert_sha256,omitempty"`
	hash       [32]byte
	hasToken   bool
}

// Errors of AuthenticateRequest.
var (
	ErrUnauthenticated   = errors.New("authentication required")
	ErrCertRequired      = errors.New("a client certificate that names a configured principal is required")
	ErrPrincipalMismatch = errors.New("the bearer token and the client certificate name different principals")
	ErrTokenRequired     = errors.New("this principal must also present its bearer token")
	ErrCertBound         = errors.New("this principal is bound to a client certificate and must present it")
)

var certIdentityRE = regexp.MustCompile(`^(uri|dns|cn):[^\s\x00]{1,512}$`)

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
	names, hashes, idents := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range f.Principals {
		if p.Name == "" || !valid[p.Role] {
			return nil, fmt.Errorf("principals: %q needs a name and a role of issuer|runner|revoker|auditor|admin", p.Name)
		}
		if p.TokenSHA256 == "" && p.CertIdentity == "" {
			return nil, fmt.Errorf("principals: %s: needs token_sha256, cert_identity or both", p.Name)
		}
		if p.TokenSHA256 != "" {
			b, err := hex.DecodeString(p.TokenSHA256)
			if err != nil || len(b) != 32 {
				return nil, fmt.Errorf("principals: %s: token_sha256 must be 64 hex characters", p.Name)
			}
			copy(p.hash[:], b)
			p.hasToken = true
		}
		if p.CertIdentity != "" && !certIdentityRE.MatchString(p.CertIdentity) {
			return nil, fmt.Errorf("principals: %s: cert_identity must be uri:<URI SAN>, dns:<DNS SAN> or cn:<common name>", p.Name)
		}
		if p.CertSHA256 != "" {
			if p.CertIdentity == "" {
				return nil, fmt.Errorf("principals: %s: cert_sha256 needs cert_identity", p.Name)
			}
			if b, err := hex.DecodeString(p.CertSHA256); err != nil || len(b) != 32 || strings.ToLower(p.CertSHA256) != p.CertSHA256 {
				return nil, fmt.Errorf("principals: %s: cert_sha256 must be 64 lowercase hex characters", p.Name)
			}
		}
		if names[p.Name] || (p.hasToken && hashes[p.TokenSHA256]) {
			return nil, fmt.Errorf("principals: %s: duplicate name or token (one token must not serve two principals)", p.Name)
		}
		if p.CertIdentity != "" && idents[p.CertIdentity] {
			return nil, fmt.Errorf("principals: %s: duplicate cert_identity (one certificate must not serve two principals)", p.Name)
		}
		names[p.Name], hashes[p.TokenSHA256], idents[p.CertIdentity] = true, true, true
	}
	return &Registry{ps: f.Principals}, nil
}

// BearerOnly returns the names of principals without a cert_identity (a production server refuses to start with any).
func (r *Registry) BearerOnly() []string {
	var out []string
	for _, p := range r.ps {
		if p.CertIdentity == "" {
			out = append(out, p.Name)
		}
	}
	return out
}

// byToken returns the principal of a bearer token, or nil. Every principal is compared (constant time per comparison, no early exit) so
// response time does not reveal which one matched.
func (r *Registry) byToken(tok string) *Principal {
	sum := sha256.Sum256([]byte(tok))
	var found *Principal
	for _, p := range r.ps {
		if subtle.ConstantTimeCompare(sum[:], p.hash[:]) == 1 && p.hasToken {
			found = p
		}
	}
	return found
}

// CertMatches reports whether a verified leaf certificate carries the principal's cert_identity (and, if pinned, is that exact certificate).
func (p *Principal) CertMatches(c *x509.Certificate) bool {
	if p.CertIdentity == "" || c == nil {
		return false
	}
	kind, val, _ := strings.Cut(p.CertIdentity, ":")
	ok := false
	switch kind {
	case "uri":
		for _, u := range c.URIs {
			ok = ok || u.String() == val
		}
	case "dns":
		for _, d := range c.DNSNames {
			ok = ok || d == val
		}
	case "cn":
		ok = c.Subject.CommonName == val
	}
	if ok && p.CertSHA256 != "" {
		sum := sha256.Sum256(c.Raw)
		ok = subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(p.CertSHA256)) == 1
	}
	return ok
}

// verifiedLeaf is the client certificate, only when the TLS stack verified its chain against the configured client CA.
func verifiedLeaf(req *http.Request) *x509.Certificate {
	if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || len(req.TLS.VerifiedChains[0]) == 0 {
		return nil
	}
	return req.TLS.VerifiedChains[0][0]
}

func (r *Registry) byCert(c *x509.Certificate) *Principal {
	var found *Principal
	n := 0
	for _, p := range r.ps {
		if p.CertMatches(c) {
			found, n = p, n+1
		}
	}
	if n != 1 { // a certificate that names two principals names none
		return nil
	}
	return found
}

// Authenticate returns the principal of a request, or nil (AuthenticateRequest without requireCert).
func (r *Registry) Authenticate(req *http.Request) *Principal {
	p, _ := r.AuthenticateRequest(req, false)
	return p
}

// AuthenticateRequest applies the rules in the package comment. requireCert is production mode.
func (r *Registry) AuthenticateRequest(req *http.Request, requireCert bool) (*Principal, error) {
	h := req.Header.Get("Authorization")
	tok, hasBearer := strings.CutPrefix(h, "Bearer ")
	// "Bearer" with no token (the HTTP layer trims the trailing space of "Bearer ") is no bearer token: skrun sends it when its runner
	// principal is certificate-only
	if h != "" && h != "Bearer" && !hasBearer {
		return nil, ErrUnauthenticated
	}
	hasBearer = hasBearer && tok != ""
	var tokP *Principal
	if hasBearer {
		if tokP = r.byToken(tok); tokP == nil {
			return nil, ErrUnauthenticated
		}
	}
	certP := r.byCert(verifiedLeaf(req))
	switch {
	case certP != nil && hasBearer && tokP != certP:
		return nil, ErrPrincipalMismatch
	case certP != nil && certP.hasToken && !hasBearer:
		return nil, ErrTokenRequired
	case certP != nil:
		return certP, nil
	case requireCert:
		return nil, ErrCertRequired
	case tokP != nil && tokP.CertIdentity != "":
		return nil, ErrCertBound
	case tokP != nil:
		return tokP, nil
	}
	return nil, ErrUnauthenticated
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
