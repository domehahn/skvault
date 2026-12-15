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
	"net/http"
	"strconv"
	"time"

	"github.com/domehahn/skvault/pkg/audit"
	"github.com/domehahn/skvault/pkg/auth"
	"github.com/domehahn/skvault/pkg/gateauth"
	"github.com/domehahn/skvault/pkg/lease"
	"github.com/domehahn/skvault/pkg/secretstore"
)

const maxBody = 1 << 20

// Config wires the server. Every field except Now is required.
type Config struct {
	Leases     *lease.Manager
	Secrets    *secretstore.Store
	Audit      *audit.Log
	AuditPath  string
	Gate       *gateauth.KeySet
	Principals *auth.Registry
	// Environment is the one environment this vault serves; an authorization for another environment is refused.
	Environment string
	Now         func() time.Time
}

type server struct{ Config }

// New returns the handler.
func New(c Config) (http.Handler, error) {
	if c.Leases == nil || c.Secrets == nil || c.Audit == nil || c.Gate == nil || c.Principals == nil || c.Environment == "" || c.AuditPath == "" {
		return nil, errors.New("api: leases, secrets, audit, gate keys, principals, environment and audit path are all required")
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
	return mux, nil
}

type handler func(w http.ResponseWriter, r *http.Request, p *auth.Principal)

func (s *server) guard(roles []auth.Role, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		p := s.Principals.Authenticate(r)
		if p == nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="skvault"`)
			writeErr(w, 401, "authentication required")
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
	case !s.Secrets.Has(req.SecretName):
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
		SecretName: req.SecretName, SkillDigest: a.ArtifactDigest, AllowedDomain: req.AllowedDomain, AuthorizationID: a.AuthorizationID,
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
	var req redeemReq
	if !decode(w, r, &req) {
		return
	}
	l, err := s.Leases.Redeem(req.Token, req.SkillDigest, req.RunID, req.Domain)
	if err != nil {
		code := reason(err)
		if code == "error" { // persistence failure: nothing was consumed
			writeErr(w, 503, "lease store unavailable")
			return
		}
		// the token itself is never written to the audit log
		s.record(audit.Event{Action: audit.ActionDenied, Principal: p.Name, LeaseID: l.LeaseID, AuthorizationID: l.AuthorizationID, RunID: req.RunID,
			SkillDigest: req.SkillDigest, SecretName: l.SecretName, Details: "redeem refused: " + code})
		writeJSON(w, 403, map[string]string{"error": "lease denied", "reason": code})
		return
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
	writeJSON(w, 200, map[string]any{"secret_names": s.Secrets.Names()})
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
