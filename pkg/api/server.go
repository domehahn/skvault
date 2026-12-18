// Package api is the authenticated HTTP surface of skvault (see docs/API.md).
//
// Every state change is audited in the hash chain; if the audit record cannot be written the operation fails closed (a lease issued
// without a record is revoked, a use consumed without a record is refunded and the secret is not delivered).
package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/domehahn/skvault/pkg/audit"
	"github.com/domehahn/skvault/pkg/auth"
	"github.com/domehahn/skvault/pkg/gateauth"
	"github.com/domehahn/skvault/pkg/lease"
	"github.com/domehahn/skvault/pkg/ratelimit"
	"github.com/domehahn/skvault/pkg/revocation"
	"github.com/domehahn/skvault/pkg/secretstore"
	"github.com/domehahn/skvault/pkg/treedigest"
)

const maxBody = 1 << 20

// RevocationChecker is the revocation-feed view the server needs (revocation.Watcher implements it).
type RevocationChecker interface {
	// Check is the redeem-time check of a lease: revocation.ErrUnknown when the state is not current, revocation.ErrBlocked when revoked.
	Check(l lease.Lease) error
	// CheckIdentifiers is the issue-time check of an authorization.
	CheckIdentifiers(skillDigest, packageDigest, signerKeyID, env, tenant string) error
	Status() revocation.Status
}

// Config wires the server. Leases, Secrets, Audit, AuditPath, Gate, Principals and Environment are required; Production requires the rest.
type Config struct {
	Leases     *lease.Manager
	Secrets    secretstore.Backend
	Audit      *audit.Log
	AuditPath  string
	Gate       *gateauth.KeySet
	Principals *auth.Registry
	// Environment is the one environment this vault serves; an authorization for another environment is refused.
	Environment string
	// Revocations, when set, is consulted at issue and at redeem (fail closed while the feed state is not current).
	Revocations RevocationChecker
	// Limiter, when set, rate-limits redeem and locks out callers after repeated failures.
	Limiter *ratelimit.Limiter
	// RequireClientCert makes the principal come from the verified mTLS client certificate (no bearer-only principal).
	RequireClientCert bool
	// Production refuses to build a server without Revocations, Limiter, RequireClientCert, a bearer-only-free principal registry and an
	// OpenBao KV + Transit secret backend.
	Production bool
	Now        func() time.Time
}

type server struct{ Config }

// ValidateProduction reports why c is not a production configuration (nil when it is).
func (c Config) ValidateProduction() error {
	var why []string
	if c.Revocations == nil {
		why = append(why, "no skgate revocation feed")
	}
	if c.Limiter == nil {
		why = append(why, "no redeem rate limit / lockout")
	}
	if !c.RequireClientCert {
		why = append(why, "principals are not taken from mTLS client certificates")
	}
	if c.Principals != nil {
		if b := c.Principals.BearerOnly(); len(b) > 0 {
			why = append(why, "bearer-only principals "+strings.Join(b, ", "))
		}
	}
	if c.Secrets != nil {
		if d := c.Secrets.Describe(); d.Backend != "openbao-kv" || d.KeyProtection != "openbao-transit" {
			why = append(why, fmt.Sprintf("secret backend %s with %s keys (production needs openbao-kv with openbao-transit)", d.Backend, d.KeyProtection))
		}
	}
	if len(why) > 0 {
		return errors.New("api: not a production configuration: " + strings.Join(why, "; "))
	}
	return nil
}

// New returns the handler.
func New(c Config) (http.Handler, error) {
	if c.Leases == nil || c.Secrets == nil || c.Audit == nil || c.Gate == nil || c.Principals == nil || c.Environment == "" || c.AuditPath == "" {
		return nil, errors.New("api: leases, secrets, audit, gate keys, principals, environment and audit path are all required")
	}
	if c.Production {
		if err := c.ValidateProduction(); err != nil {
			return nil, err
		}
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	s := &server{c}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("POST /v1/leases", s.guard(auth.CanIssue, s.issue))
	mux.HandleFunc("POST /v1/redeem", s.guard(auth.CanRedeem, s.redeem))
	mux.HandleFunc("POST /v1/leases/{id}/revoke", s.guard(auth.CanRevoke, s.revoke))
	mux.HandleFunc("POST /v1/revocations", s.guard(auth.CanRevoke, s.revokeBy))
	mux.HandleFunc("GET /v1/leases", s.guard(auth.CanAudit, s.list))
	mux.HandleFunc("GET /v1/leases/{id}", s.guard(auth.CanAudit, s.get))
	mux.HandleFunc("PUT /v1/secrets/{name}", s.guard(auth.CanStore, s.putSecret))
	mux.HandleFunc("GET /v1/secrets", s.guard(auth.CanStore, s.listSecrets))
	mux.HandleFunc("GET /v1/audit", s.guard(auth.CanAudit, s.auditRead))
	mux.HandleFunc("GET /v1/audit/verify", s.guard(auth.CanAudit, s.auditVerify))
	mux.HandleFunc("GET /v1/revocation-feed", s.guard(auth.CanAudit, s.feedStatus))
	return mux, nil
}

func remoteKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return "addr:" + host
}

// limited answers 429 when key is locked out or over its rate; it reports whether the request was refused.
func (s *server) limited(w http.ResponseWriter, key string) bool {
	if s.Limiter == nil {
		return false
	}
	d, retry := s.Limiter.Allow(key)
	if d == ratelimit.Allowed {
		return false
	}
	secs := int(retry/time.Second) + 1
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	reason := "rate_limited"
	if d == ratelimit.LockedOut {
		reason = "locked_out"
	}
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many requests", "reason": reason})
	return true
}

// failed counts a failure of key and audits a lockout when this failure caused one.
func (s *server) failed(key, principal string) {
	if s.Limiter != nil && s.Limiter.Failure(key) {
		s.record(audit.Event{Action: audit.ActionLockout, Principal: principal,
			Details: fmt.Sprintf("%s locked out for %s after %d failures", key, s.Limiter.Config().Lockout, s.Limiter.Config().MaxFailures)})
	}
}

type handler func(w http.ResponseWriter, r *http.Request, p *auth.Principal)

func (s *server) guard(roles []auth.Role, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		addr := remoteKey(r)
		if s.Limiter != nil {
			if locked, retry := s.Limiter.Locked(addr + "/auth"); locked {
				w.Header().Set("Retry-After", strconv.Itoa(int(retry/time.Second)+1))
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed authentications", "reason": "locked_out"})
				return
			}
		}
		p, aerr := s.Principals.AuthenticateRequest(r, s.RequireClientCert)
		if p == nil {
			s.failed(addr+"/auth", "")
			w.Header().Set("WWW-Authenticate", `Bearer realm="skvault"`)
			msg := "authentication required"
			if aerr != nil && !errors.Is(aerr, auth.ErrUnauthenticated) {
				msg = aerr.Error()
			}
			writeErr(w, 401, msg)
			return
		}
		if !p.Has(roles) {
			writeErr(w, 403, "role not permitted for this operation")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		h(w, r, p)
	}
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, 400, "invalid request body")
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		writeErr(w, 400, "trailing data after request body")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// record appends an audit event; the bool tells whether it is in the chain.
func (s *server) record(e audit.Event) bool {
	_, err := s.Audit.Append(e)
	return err == nil
}

// ---- issue ----

type issueReq struct {
	SignedAuthorization gateauth.Envelope `json:"signed_authorization"`
	SecretName          string            `json:"secret_name"`
	AllowedDomain       string            `json:"allowed_domain,omitempty"`
	TTLSeconds          int               `json:"ttl_seconds,omitempty"`
	MaxUses             int               `json:"max_uses,omitempty"`
}

func (s *server) issue(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req issueReq
	if !decode(w, r, &req) {
		return
	}
	deny := func(code int, reason string, a *gateauth.Authorization) {
		ev := audit.Event{Action: audit.ActionDenied, Principal: p.Name, SecretName: req.SecretName, Details: "issue refused: " + reason}
		if a != nil {
			ev.AuthorizationID, ev.RunID, ev.SkillDigest = a.AuthorizationID, a.RunID, a.ArtifactDigest
		}
		s.record(ev)
		writeErr(w, code, reason)
	}
	a, err := s.Gate.Verify(req.SignedAuthorization, s.Now())
	if err != nil {
		deny(403, "execution authorization rejected: "+err.Error(), nil)
		return
	}
	switch {
	case a.Environment != s.Environment:
		deny(403, "authorization is for another environment", a)
		return
	case !secretstore.ValidName(req.SecretName):
		deny(400, "invalid secret name", a)
		return
	case !a.AllowsSecret(req.SecretName):
		deny(403, "secret is not in the authorization's runtime_policy.allowed_secrets", a)
		return
	}
	if s.Revocations != nil {
		if err := s.Revocations.CheckIdentifiers(a.ArtifactDigest, a.PackageDigest, a.KeyID, a.Environment, a.Tenant); errors.Is(err, revocation.ErrUnknown) {
			deny(503, err.Error(), a)
			return
		} else if err != nil {
			deny(403, "artifact "+err.Error(), a)
			return
		}
	}
	if ok, err := s.Secrets.Exists(req.SecretName); err != nil {
		writeErr(w, 503, "secret backend unavailable")
		return
	} else if !ok {
		deny(404, "secret does not exist", a)
		return
	}
	ttl := 5 * time.Minute
	if req.TTLSeconds != 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	uses := req.MaxUses
	if uses == 0 {
		uses = 1
	}
	if uses > a.MaxUses {
		deny(400, "max_uses exceeds the authorization's max_uses", a)
		return
	}
	l, token, err := s.Leases.Issue(lease.IssueRequest{
		SecretName: req.SecretName, SkillDigest: a.ArtifactDigest, PackageDigest: a.PackageDigest, SignerKeyID: a.KeyID, AllowedDomain: req.AllowedDomain, AuthorizationID: a.AuthorizationID,
		DecisionID: a.DecisionID, RunID: a.RunID, Environment: a.Environment, Tenant: a.Tenant, IssuedBy: p.Name, TTL: ttl, NotAfter: a.Expires(), MaxUses: uses,
	})
	switch {
	case errors.Is(err, lease.ErrDuplicate):
		deny(409, err.Error(), a)
		return
	case errors.Is(err, lease.ErrInvalid):
		deny(400, err.Error(), a)
		return
	case err != nil:
		writeErr(w, 500, "lease store unavailable")
		return
	}
	if !s.record(audit.Event{Action: audit.ActionIssue, Principal: p.Name, LeaseID: l.LeaseID, AuthorizationID: l.AuthorizationID, RunID: l.RunID,
		SkillDigest: l.SkillDigest, SecretName: l.SecretName, Details: fmt.Sprintf("expires %s, max_uses %d", l.ExpiresAt.Format(time.RFC3339), l.MaxUses)}) {
		_, _ = s.Leases.Revoke(l.LeaseID, "audit log unavailable at issue")
		writeErr(w, 503, "audit log unavailable; lease revoked")
		return
	}
	writeJSON(w, 201, map[string]any{"lease": l, "token": token})
}

// ---- redeem ----

type redeemReq struct {
	Token       string `json:"token"`
	SkillDigest string `json:"skill_digest"`
	RunID       string `json:"run_id"`
	Domain      string `json:"domain,omitempty"`
}

func reason(err error) string {
	switch {
	case errors.Is(err, lease.ErrNotFound):
		return "unknown_token"
	case errors.Is(err, lease.ErrRevoked):
		return "revoked"
	case errors.Is(err, lease.ErrExpired):
		return "expired"
	case errors.Is(err, lease.ErrDigestMismatch):
		return "digest_mismatch"
	case errors.Is(err, lease.ErrRunMismatch):
		return "run_mismatch"
	case errors.Is(err, lease.ErrDomain):
		return "domain_not_allowed"
	case errors.Is(err, lease.ErrExhausted):
		return "uses_exhausted"
	}
	return "error"
}

func (s *server) redeem(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	key := "principal:" + p.Name
	if s.limited(w, key) {
		return
	}
	var req redeemReq
	if !decode(w, r, &req) {
		s.failed(key, p.Name)
		return
	}
	if !treedigest.Valid(req.SkillDigest) {
		// a digest that is not sha256:<64 lowercase hex> is never compared: it is refused before any lease is looked up. The reason code stays
		// digest_mismatch (the contract skrun knows); the audit record says why.
		s.failed(key, p.Name)
		s.record(audit.Event{Action: audit.ActionDenied, Principal: p.Name, RunID: req.RunID, Details: "redeem refused: digest_mismatch (skill_digest is not sha256:<64 lowercase hex>)"})
		writeJSON(w, 403, map[string]string{"error": "lease denied", "reason": "digest_mismatch"})
		return
	}
	var guard func(lease.Lease) error
	if s.Revocations != nil {
		guard = s.Revocations.Check
	}
	l, err := s.Leases.RedeemChecked(req.Token, req.SkillDigest, req.RunID, req.Domain, guard)
	switch {
	case errors.Is(err, revocation.ErrUnknown):
		// not the caller's fault and nothing was consumed: 503, which skrun may retry
		s.record(audit.Event{Action: audit.ActionDenied, Principal: p.Name, LeaseID: l.LeaseID, AuthorizationID: l.AuthorizationID, RunID: req.RunID,
			SkillDigest: req.SkillDigest, SecretName: l.SecretName, Details: "redeem refused: revocation_state_unknown"})
		writeJSON(w, 503, map[string]string{"error": "revocation state unknown; no use was consumed", "reason": "revocation_state_unknown"})
		return
	case errors.Is(err, revocation.ErrBlocked):
		// the feed knows of the revocation but the sweep has not reached this lease yet: revoke it now
		if rl, rerr := s.Leases.Revoke(l.LeaseID, "skgate revocation feed at redeem: "+err.Error()); rerr == nil {
			s.record(audit.Event{Action: audit.ActionRevoke, Principal: revocation.Principal, LeaseID: rl.LeaseID, AuthorizationID: rl.AuthorizationID,
				RunID: rl.RunID, SkillDigest: rl.SkillDigest, SecretName: rl.SecretName, Details: rl.RevokedReason})
		}
		s.record(audit.Event{Action: audit.ActionDenied, Principal: p.Name, LeaseID: l.LeaseID, AuthorizationID: l.AuthorizationID, RunID: req.RunID,
			SkillDigest: req.SkillDigest, SecretName: l.SecretName, Details: "redeem refused: revoked (" + err.Error() + ")"})
		writeJSON(w, 403, map[string]string{"error": "lease denied", "reason": "revoked"})
		return
	}
	if err != nil {
		code := reason(err)
		if code == "error" { // persistence failure: nothing was consumed
			writeErr(w, 503, "lease store unavailable")
			return
		}
		s.failed(key, p.Name)
		// the token itself is never written to the audit log
		s.record(audit.Event{Action: audit.ActionDenied, Principal: p.Name, LeaseID: l.LeaseID, AuthorizationID: l.AuthorizationID, RunID: req.RunID,
			SkillDigest: req.SkillDigest, SecretName: l.SecretName, Details: "redeem refused: " + code})
		switch code {
		case "digest_mismatch", "run_mismatch", "domain_not_allowed":
			// a legitimate runner presents the right bindings the first time: repeated binding failures revoke the lease
			if s.Limiter != nil && l.LeaseID != "" && s.Limiter.LeaseFailure(l.LeaseID) {
				if rl, rerr := s.Leases.Revoke(l.LeaseID, "too many failed redemptions"); rerr == nil {
					s.record(audit.Event{Action: audit.ActionRevoke, Principal: p.Name, LeaseID: rl.LeaseID, AuthorizationID: rl.AuthorizationID,
						RunID: rl.RunID, SkillDigest: rl.SkillDigest, SecretName: rl.SecretName, Details: "lockout: too many failed redemptions"})
				}
			}
		}
		writeJSON(w, 403, map[string]string{"error": "lease denied", "reason": code})
		return
	}
	if s.Limiter != nil {
		s.Limiter.Success(key)
	}
	val, err := s.Secrets.Get(l.SecretName)
	if err != nil {
		_ = s.Leases.Refund(l.LeaseID)
		writeErr(w, 503, "secret unavailable; no use was consumed")
		return
	}
	if !s.record(audit.Event{Action: audit.ActionAccess, Principal: p.Name, LeaseID: l.LeaseID, AuthorizationID: l.AuthorizationID, RunID: l.RunID,
		SkillDigest: l.SkillDigest, SecretName: l.SecretName, Details: fmt.Sprintf("use %d of %d", l.UseCount, l.MaxUses)}) {
		_ = s.Leases.Refund(l.LeaseID)
		writeErr(w, 503, "audit log unavailable; secret not delivered")
		return
	}
	writeJSON(w, 200, map[string]any{"lease_id": l.LeaseID, "secret_name": l.SecretName, "value_b64": base64.StdEncoding.EncodeToString(val), "remaining_uses": l.MaxUses - l.UseCount})
}

// ---- revoke ----

type revokeReq struct {
	Reason string `json:"reason"`
}

func (s *server) revoke(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req revokeReq
	if !decode(w, r, &req) {
		return
	}
	l, err := s.Leases.Revoke(r.PathValue("id"), "revoked by "+p.Name+": "+req.Reason)
	switch {
	case errors.Is(err, lease.ErrNotFound):
		writeErr(w, 404, "lease not found")
		return
	case err != nil:
		writeErr(w, 503, "lease store unavailable")
		return
	}
	// A failed audit write here does not undo the revocation: revoking is the safe direction.
	ok := s.record(audit.Event{Action: audit.ActionRevoke, Principal: p.Name, LeaseID: l.LeaseID, AuthorizationID: l.AuthorizationID, RunID: l.RunID,
		SkillDigest: l.SkillDigest, SecretName: l.SecretName, Details: req.Reason})
	writeJSON(w, 200, map[string]any{"lease": l, "audited": ok})
}

type revokeByReq struct {
	ArtifactDigest  string `json:"artifact_digest,omitempty"`
	AuthorizationID string `json:"authorization_id,omitempty"`
	RunID           string `json:"run_id,omitempty"`
	Reason          string `json:"reason"`
}

func (s *server) revokeBy(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	var req revokeByReq
	if !decode(w, r, &req) {
		return
	}
	if req.ArtifactDigest != "" && !treedigest.Valid(req.ArtifactDigest) {
		writeErr(w, 400, "artifact_digest must be sha256:<64 lowercase hex>")
		return
	}
	hit, err := s.Leases.RevokeBy(lease.Filter{ArtifactDigest: req.ArtifactDigest, AuthorizationID: req.AuthorizationID, RunID: req.RunID}, "revoked by "+p.Name+": "+req.Reason)
	switch {
	case errors.Is(err, lease.ErrInvalid):
		writeErr(w, 400, "at least one of artifact_digest, authorization_id, run_id is required")
		return
	case err != nil:
		writeErr(w, 503, "lease store unavailable")
		return
	}
	audited := true
	for _, l := range hit {
		audited = s.record(audit.Event{Action: audit.ActionRevoke, Principal: p.Name, LeaseID: l.LeaseID, AuthorizationID: l.AuthorizationID, RunID: l.RunID,
			SkillDigest: l.SkillDigest, SecretName: l.SecretName, Details: req.Reason}) && audited
	}
	writeJSON(w, 200, map[string]any{"revoked": len(hit), "audited": audited})
}

// ---- read ----

func (s *server) list(w http.ResponseWriter, _ *http.Request, _ *auth.Principal) {
	writeJSON(w, 200, map[string]any{"leases": s.Leases.List()})
}

func (s *server) get(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	l, ok := s.Leases.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "lease not found")
		return
	}
	writeJSON(w, 200, l)
}

type putSecretReq struct {
	ValueB64 string `json:"value_b64"`
}

func (s *server) putSecret(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	name := r.PathValue("name")
	var req putSecretReq
	if !decode(w, r, &req) {
		return
	}
	val, err := base64.StdEncoding.Strict().DecodeString(req.ValueB64)
	if err != nil {
		writeErr(w, 400, "value_b64 must be canonical base64")
		return
	}
	if err := s.Secrets.Put(name, val); err != nil {
		writeErr(w, 400, "secret not stored: "+err.Error())
		return
	}
	if !s.record(audit.Event{Action: audit.ActionSecret, Principal: p.Name, SecretName: name}) {
		writeErr(w, 503, "secret stored but audit log unavailable")
		return
	}
	writeJSON(w, 200, map[string]string{"secret_name": name, "status": "stored"})
}

func (s *server) listSecrets(w http.ResponseWriter, _ *http.Request, _ *auth.Principal) {
	names, err := s.Secrets.List()
	if err != nil {
		writeErr(w, 503, "secret backend unavailable")
		return
	}
	writeJSON(w, 200, map[string]any{"secret_names": names, "backend": s.Secrets.Describe()})
}

func (s *server) feedStatus(w http.ResponseWriter, _ *http.Request, _ *auth.Principal) {
	if s.Revocations == nil {
		writeJSON(w, 200, map[string]any{"configured": false})
		return
	}
	writeJSON(w, 200, map[string]any{"configured": true, "status": s.Revocations.Status()})
}

func (s *server) auditRead(w http.ResponseWriter, r *http.Request, _ *auth.Principal) {
	after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	limit := 100
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 1000 {
		limit = v
	}
	ev, err := audit.Read(s.AuditPath, after, limit)
	if err != nil {
		writeErr(w, 503, "audit log unreadable")
		return
	}
	writeJSON(w, 200, map[string]any{"events": ev})
}

func (s *server) auditVerify(w http.ResponseWriter, _ *http.Request, _ *auth.Principal) {
	n, head, err := audit.Verify(s.AuditPath)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "verified_events": n})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "events": n, "head_hash": head})
}
