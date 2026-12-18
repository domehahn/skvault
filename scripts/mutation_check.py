#!/usr/bin/env python3
"""Mutation check: break each security-relevant guard, require that the tests notice, restore the file.

usage: scripts/mutation_check.py
Exit status 0 only if every mutation was killed (a test failed). Files are restored byte for byte, also on SIGINT/SIGTERM.
"""
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# (name, file, old, new, test selector); old must occur exactly once in file
M = [
    # key derivation / crypto
    ("crypto: per-secret salt ignored", "pkg/crypto/crypto.go", "hkdf.New(sha256.New, master, salt,", "hkdf.New(sha256.New, master, nil,", "./pkg/crypto"),
    ("crypto: secret name not in HKDF info", "pkg/crypto/crypto.go", 'hkdf.New(sha256.New, master, salt, []byte("skvault/secret/v1\\x00"+name))', 'hkdf.New(sha256.New, master, salt, []byte("skvault/secret/v1\\x00"))', "./pkg/crypto"),
    ("crypto: weak passphrase accepted", "pkg/crypto/crypto.go", "len(passphrase) < 12", "len(passphrase) < 0", "./pkg/crypto"),
    ("crypto: all-zero master key accepted", "pkg/crypto/crypto.go", "if or == 0 {", "if false {", "./pkg/crypto"),
    ("crypto: short salt accepted", "pkg/crypto/crypto.go", "if len(salt) < SaltSize {\n\t\treturn nil, fmt.Errorf(\"salt must be at least %d bytes\", SaltSize)\n\t}\n\tr :=", "r :=", "./pkg/crypto"),
    # audit chain
    ("audit: prev_hash not checked", "pkg/audit/audit.go", "if e.PrevHash != prev {", "if false {", "./pkg/audit"),
    ("audit: sequence not checked", "pkg/audit/audit.go", "if e.Seq != n+1 {", "if false {", "./pkg/audit"),
    ("audit: hash not recomputed", "pkg/audit/audit.go", "if hashOf(e) != e.Hash {", "if false {", "./pkg/audit"),
    ("audit: truncated record accepted", "pkg/audit/audit.go", "if line[len(line)-1] != '\\n' {", "if false {", "./pkg/audit"),
    ("audit: head not restored on reopen", "pkg/audit/audit.go", "l.seq, l.head = n, head", "_, _ = n, head", "./pkg/audit"),
    ("audit: pinned head not compared", "pkg/audit/audit.go", "if n != seq || head != hash {", "if false {", "./pkg/audit"),
    ("audit: file mode widened", "pkg/audit/audit.go", "os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)", "os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o666)", "./pkg/audit"),
    # lease
    ("lease: digest binding skipped", "pkg/lease/lease.go", 'case skillDigest == "" || l.SkillDigest != skillDigest:', "case false:", "./pkg/lease"),
    ("lease: empty digest is a wildcard", "pkg/lease/lease.go", 'case skillDigest == "" || l.SkillDigest != skillDigest:', 'case skillDigest != "" && l.SkillDigest != skillDigest:', "./pkg/lease"),
    ("lease: run binding skipped", "pkg/lease/lease.go", 'case runID == "" || l.RunID != runID:', "case false:", "./pkg/lease"),
    ("lease: omitted domain bypasses the binding", "pkg/lease/lease.go", 'case l.AllowedDomain != "" && l.AllowedDomain != domain:', 'case l.AllowedDomain != "" && domain != "" && l.AllowedDomain != domain:', "./pkg/lease"),
    ("lease: use limit off by one", "pkg/lease/lease.go", "case l.UseCount >= l.MaxUses:", "case l.UseCount > l.MaxUses:", "./pkg/lease"),
    ("lease: expiry ignored", "pkg/lease/lease.go", "case !now.Before(l.ExpiresAt):", "case false:", "./pkg/lease"),
    ("lease: revocation ignored", "pkg/lease/lease.go", "case l.Revoked:\n\t\treturn ErrRevoked", "case false:\n\t\treturn ErrRevoked", "./pkg/lease"),
    ("lease: lease may outlive its authorization", "pkg/lease/lease.go", "if !r.NotAfter.IsZero() && r.NotAfter.Before(exp) {", "if false {", "./pkg/lease"),
    ("lease: second token for one authorization+secret", "pkg/lease/lease.go", "if l.AuthorizationID == r.AuthorizationID && l.SecretName == r.SecretName {", "if l.AuthorizationID == r.AuthorizationID && l.SecretName == r.SecretName && false {", "./pkg/lease"),
    ("lease: empty revoke filter revokes everything", "pkg/lease/lease.go", "if f == (Filter{}) {", "if false {", "./pkg/lease"),
    ("lease: token stored in clear", "pkg/lease/lease.go", "TokenHash: hashToken(token),", "TokenHash: token,", "./pkg/lease"),
    ("lease: state file mode widened", "pkg/lease/lease.go", "tmp.Chmod(0o600)", "tmp.Chmod(0o644)", "./pkg/lease"),
    ("lease: state file mode not checked", "pkg/lease/lease.go", "fi.Mode().Perm()&0o077 != 0 {\n\t\t\tunlock()", "fi.Mode().Perm()&0o077 != 0 && false {\n\t\t\tunlock()", "./pkg/lease"),
    ("lease: no process lock", "pkg/lease/lock_unix.go", "if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {", "if false {", "./pkg/lease"),
    ("lease: use not persisted", "pkg/lease/lease.go", "	l.UseCount++\n	if err := m.persist(); err != nil {", "	l.UseCount++\n	if err := error(nil); err != nil {", "./pkg/lease"),
    ("lease: ttl cap removed", "pkg/lease/lease.go", "case r.TTL <= 0 || r.TTL > MaxTTL:", "case r.TTL <= 0:", "./pkg/lease"),
    ("lease: unlimited uses accepted", "pkg/lease/lease.go", "case r.MaxUses < 1 || r.MaxUses > MaxUsesLimit:", "case r.MaxUses > MaxUsesLimit:", "./pkg/lease"),
    # skgate authorization
    ("gateauth: signature not verified", "pkg/gateauth/gateauth.go", "if ed25519.Verify(k.pub, pae, sig) {", "if ed25519.Verify(k.pub, pae, sig) || true {", "./pkg/gateauth"),
    ("gateauth: payload type not checked", "pkg/gateauth/gateauth.go", "if env.PayloadType != PayloadType {", "if false {", "./pkg/gateauth"),
    ("gateauth: payload type not in the signed bytes", "pkg/gateauth/gateauth.go", "pae := PAE(PayloadType, raw)", 'pae := PAE("", raw)', "./pkg/gateauth"),
    ("gateauth: audience not checked", "pkg/gateauth/gateauth.go", "case a.Audience != Audience:", "case false:", "./pkg/gateauth"),
    ("gateauth: expiry not checked", "pkg/gateauth/gateauth.go", "case !now.Before(exp):", "case false:", "./pkg/gateauth"),
    ("gateauth: future issuance accepted", "pkg/gateauth/gateauth.go", "case issued.After(now.Add(clockSkew)):", "case false:", "./pkg/gateauth"),
    ("gateauth: lifetime bound removed", "pkg/gateauth/gateauth.go", "exp.Sub(issued) > MaxLifetime ||", "false ||", "./pkg/gateauth"),
    ("gateauth: duplicate members accepted", "pkg/gateauth/gateauth.go", "if err := rejectDuplicateKeys(raw); err != nil {", "if err := rejectDuplicateKeys(raw); err != nil && false {", "./pkg/gateauth"),
    ("gateauth: unknown members accepted", "pkg/gateauth/gateauth.go", "	var a Authorization\n	dec := json.NewDecoder(bytes.NewReader(raw))\n	dec.DisallowUnknownFields()", "	var a Authorization\n	dec := json.NewDecoder(bytes.NewReader(raw))", "./pkg/gateauth"),
    ("gateauth: revoked key accepted", "pkg/gateauth/gateauth.go", "if k.Revoked {", "if false {", "./pkg/gateauth"),
    ("gateauth: key not checked at issued_at", "pkg/gateauth/gateauth.go", "!signer.validAt(now) || !signer.validAt(issued)", "!signer.validAt(now)", "./pkg/gateauth"),
    ("gateauth: payload key_id not bound to the signer", "pkg/gateauth/gateauth.go", "if a.KeyID != signer.KeyID {", "if false {", "./pkg/gateauth"),
    ("gateauth: runtime policy not bound to the artifact", "pkg/gateauth/gateauth.go", "case a.RuntimePolicy.ArtifactDigest != a.ArtifactDigest:", "case false:", "./pkg/gateauth"),
    ("gateauth: CR/LF in base64 tolerated", "pkg/gateauth/gateauth.go", 'if strings.ContainsAny(s, "\\r\\n") {', 'if strings.ContainsAny(s, "") {', "./pkg/gateauth"),
    ("gateauth: max_uses bound removed", "pkg/gateauth/gateauth.go", "case a.MaxUses < 1 || a.MaxUses > MaxUses:", "case false:", "./pkg/gateauth"),
    # API
    ("api: secret allow-list not enforced", "pkg/api/server.go", "case !a.AllowsSecret(req.SecretName):", "case false:", "./pkg/api"),
    ("api: environment not enforced", "pkg/api/server.go", "case a.Environment != s.Environment:", "case false:", "./pkg/api"),
    ("api: lease uses may exceed the authorization", "pkg/api/server.go", "if uses > a.MaxUses {", "if false {", "./pkg/api"),
    ("api: secret delivered without audit record", "pkg/api/server.go", "if !s.record(audit.Event{Action: audit.ActionAccess,", "if false && !s.record(audit.Event{Action: audit.ActionAccess,", "./pkg/api"),
    ("api: use not refunded when the audit write fails", "pkg/api/server.go", '_ = s.Leases.Refund(l.LeaseID)\n\t\twriteErr(w, 503, "audit log unavailable; secret not delivered")', 'writeErr(w, 503, "audit log unavailable; secret not delivered")', "./pkg/api"),
    ("api: lease without audit record stays active", "pkg/api/server.go", '_, _ = s.Leases.Revoke(l.LeaseID, "audit log unavailable at issue")', "", "./pkg/api"),
    ("api: roles not enforced", "pkg/api/server.go", "if !p.Has(roles) {", "if false {", "./pkg/api"),
    ("api: authentication not enforced", "pkg/api/server.go", "if p == nil {", "if p == nil && false {", "./pkg/api"),
    ("api: unknown request fields accepted", "pkg/api/server.go", "dec.DisallowUnknownFields()", "", "./pkg/api"),
    ("api: request size not limited", "pkg/api/server.go", "r.Body = http.MaxBytesReader(w, r.Body, maxBody)", "", "./pkg/api"),
    ("api: refused issuance not audited", "pkg/api/server.go", 'Action: audit.ActionDenied, Principal: p.Name, SecretName: req.SecretName, Details: "issue refused: " + reason}', 'Action: audit.ActionAccess, Principal: p.Name, SecretName: req.SecretName, Details: "issue refused: " + reason}', "./pkg/api"),
    ("api: secret stored in the clear in audit details", "pkg/api/server.go", "SkillDigest: l.SkillDigest, SecretName: l.SecretName, Details: fmt.Sprintf(\"use %d of %d\", l.UseCount, l.MaxUses)})", "SkillDigest: l.SkillDigest, SecretName: l.SecretName, Details: string(val)})", "./pkg/api"),
    # principals
    ("auth: admin may redeem", "pkg/auth/auth.go", "CanRedeem = []Role{Runner}", "CanRedeem = []Role{Runner, Admin}", "./pkg/api"),
    ("auth: any token matches the last principal", "pkg/auth/auth.go", "subtle.ConstantTimeCompare(sum[:], p.hash[:]) == 1", "subtle.ConstantTimeCompare(sum[:], p.hash[:]) >= 0", "./pkg/auth"),
    ("auth: one token may serve two principals", "pkg/auth/auth.go", "if names[p.Name] || (p.hasToken && hashes[p.TokenSHA256]) {", "if false {", "./pkg/auth"),
    ("auth: principals file mode not checked", "pkg/auth/auth.go", "if fi.Mode().Perm()&0o077 != 0 {", "if fi.Mode().Perm()&0o077 != 0 && false {", "./pkg/auth"),
    # secret store
    ("secretstore: file mode not checked", "pkg/secretstore/store.go", "fi.Mode().Perm()&0o077 != 0 {", "fi.Mode().Perm()&0o077 != 0 && false {", "./pkg/secretstore"),
    ("secretstore: secret name not authenticated", "pkg/secretstore/store.go", "ct, err := crypto.Encrypt(value, key, []byte(name))", "ct, err := crypto.Encrypt(value, key, nil)", "./pkg/secretstore"),
    ("secretstore: key file store opened with passphrase", "pkg/secretstore/store.go", "if s.data.KDF != nil {\n\t\t\treturn nil, errors.New(\"store was created from a passphrase;", "if false {\n\t\t\treturn nil, errors.New(\"store was created from a passphrase;", "./pkg/secretstore"),
    ("secretstore: invalid names accepted", "pkg/secretstore/store.go", "if !ValidName(name) {\n\t\treturn errors.New(\"invalid secret name\")", "if false {\n\t\treturn errors.New(\"invalid secret name\")", "./pkg/secretstore"),
    # server and client
    ("cmd: plain http on non-loopback", "cmd/skvault/main.go", "if !tlsOn && !isLoopbackAddr(*v.listen) {", "if false {", "./cmd/skvault"),
    ("cmd: client certificates not required", "cmd/skvault/main.go", "cfg.ClientCAs, cfg.ClientAuth = pool, tls.RequireAndVerifyClientCert", "cfg.ClientCAs, cfg.ClientAuth = pool, tls.NoClientCert", "./cmd/skvault"),
    ("cmd: master key file mode not checked", "cmd/skvault/main.go", "if fi.Mode().Perm()&0o077 != 0 {\n\t\treturn nil, fmt.Errorf(\"master key file", "if fi.Mode().Perm()&0o077 != 0 && false {\n\t\treturn nil, fmt.Errorf(\"master key file", "./cmd/skvault"),
    ("cmd: keygen overwrites", "cmd/skvault/main.go", "os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600", "os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600", "./cmd/skvault"),
    ("cmd: keygen file mode", "cmd/skvault/main.go", "os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600", "os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644", "./cmd/skvault"),
    ("client: plain http to remote host", "pkg/client/client.go", 'if u.Scheme == "http" && !isLoopback(u.Hostname()) {', "if false {", "./pkg/api"),
    ("client: redirects followed", "pkg/client/client.go", "CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },", "", "./pkg/api"),
    # WP7: tree digest format
    ("treedigest: upper-case hex accepted", "pkg/treedigest/treedigest.go", "(c < 'a' || c > 'f')", "(c < 'a' || c > 'f') && (c < 'A' || c > 'F')", "./pkg/treedigest"),
    ("treedigest: length not checked", "pkg/treedigest/treedigest.go", "if !ok || len(raw) != 64 {", "if !ok {", "./pkg/treedigest"),
    ("gateauth: package digest format not checked", "pkg/gateauth/gateauth.go", 'case a.PackageDigest != "" && !ValidDigest(a.PackageDigest):', "case false:", "./pkg/gateauth"),
    ("api: malformed redeem digest compared", "pkg/api/server.go", "if !treedigest.Valid(req.SkillDigest) {", "if false {", "./pkg/api"),
    # WP7: revocation feed
    ("revocation: stale state treated as current", "pkg/revocation/revocation.go", "!w.syncedAt.IsZero() && now.Sub(w.syncedAt) <= w.cfg.MaxAge", "true", "./pkg/revocation"),
    ("revocation: package digest not an identifier", "pkg/revocation/revocation.go", "ids = append(ids, packageDigest)", "_ = packageDigest", "./pkg/revocation"),
    ("revocation: quarantine ignored", "pkg/revocation/revocation.go", "if st.Quarantined(id, env, tenant) {", "if false {", "./pkg/revocation"),
    ("revocation: sweep does not revoke", "pkg/revocation/revocation.go", "if _, err := w.Sweep(); err != nil {", "if false {", "./pkg/revocation"),
    ("revocation: refused page not audited", "pkg/revocation/revocation.go", "_, _ = w.cfg.Audit.Append(audit.Event{Action: audit.ActionFeedRefused,", "_ = (audit.Event{Action: audit.ActionFeedRefused,", "./pkg/revocation"),
    ("revocation: state saved before verification result", "pkg/revocation/revocation.go", "next, err := w.cfg.Feed.Sync(ctx, prev)\n\tif err != nil {", "next, err := w.cfg.Feed.Sync(ctx, prev)\n\tif err != nil && false {", "./pkg/revocation"),
    ("api: redeem without revocation check", "pkg/api/server.go", "guard = s.Revocations.Check", "guard = nil", "./pkg/api"),
    ("api: issue without revocation check", "pkg/api/server.go", "if err := s.Revocations.CheckIdentifiers(a.ArtifactDigest, a.PackageDigest, a.KeyID, a.Environment, a.Tenant); errors.Is(err, revocation.ErrUnknown) {", "if err := error(nil); errors.Is(err, revocation.ErrUnknown) {", "./pkg/api"),
    ("lease: guard skipped", "pkg/lease/lease.go", "if err := guard(l.Public()); err != nil {", "if err := guard(l.Public()); err != nil && false {", "./pkg/lease"),
    # WP7: OpenBao
    ("openbao: plain http to a remote host", "pkg/openbao/openbao.go", '(u.Scheme != "https" && !(u.Scheme == "http" && IsLoopbackHost(u.Hostname())))', '(u.Scheme != "https" && u.Scheme != "http")', "./pkg/openbao"),
    ("openbao: redirects followed", "pkg/openbao/openbao.go", "cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }", "", "./pkg/openbao"),
    ("openbao: transit signature of another version accepted", "pkg/openbao/openbao.go", 'if parts[1] != "v"+strconv.Itoa(t.version) {', "if false {", "./pkg/openbao"),
    ("secretstore: envelope name not authenticated", "pkg/secretstore/transit.go", 'return []byte("skvault/secret/envelope/v1\\x00" + name)', 'return []byte("skvault/secret/envelope/v1\\x00")', "./pkg/secretstore"),
    ("secretstore: foreign kv entry accepted", "pkg/secretstore/kv.go", 'if d["schema"] != kvSchema || d["protection"] != k.sealer.Protection() || d["ciphertext"] == "" {', "if false {", "./pkg/secretstore"),
    ("secretstore: kv failure reported as absent", "pkg/secretstore/kv.go", "\treturn err == nil, err\n", "\treturn err == nil, nil\n", "./pkg/secretstore"),
    ("api: production accepts an in-memory master key", "pkg/api/server.go", 'd.Backend != "openbao-kv" || d.KeyProtection != "openbao-transit"', "false", "./pkg/api"),
    ("cmd: production accepts a master key file", "cmd/skvault/main.go", 'if *v.mkFile != "" || *v.passEnv != "" {', "if false {", "./cmd/skvault"),
    # WP7: principal from the client certificate
    ("auth: token and certificate may name different principals", "pkg/auth/auth.go", "case certP != nil && hasBearer && tokP != certP:", "case false:", "./pkg/api"),
    ("auth: certificate-bound principal by token alone", "pkg/auth/auth.go", 'case tokP != nil && tokP.CertIdentity != "":', "case false:", "./pkg/api"),
    ("auth: production accepts bearer-only", "pkg/auth/auth.go", "case requireCert:\n\t\treturn nil, ErrCertRequired", "case false:\n\t\treturn nil, ErrCertRequired", "./pkg/api"),
    ("auth: unverified certificate used", "pkg/auth/auth.go", "if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || len(req.TLS.VerifiedChains[0]) == 0 {", "if req.TLS == nil || len(req.TLS.PeerCertificates) == 0 {\n\t\treturn nil\n\t}\n\tif false {", "./pkg/auth"),
    ("auth: certificate pin ignored", "pkg/auth/auth.go", "if ok && p.CertSHA256 != \"\" {", "if false {", "./pkg/auth"),
    # WP7: anchors
    ("anchor: truncation not detected", "pkg/audit/audit.go", "if seq > n {", "if false {", "./pkg/anchor"),
    ("anchor: rewrite not detected", "pkg/audit/audit.go", "if got[seq] != h {", "if false {", "./pkg/anchor"),
    ("anchor: signature not verified", "pkg/anchor/anchor.go", "if s.KeyID == KeyID(k) && ed25519.Verify(k, PAE(env.PayloadType, raw), sig) {", "if s.KeyID == KeyID(k) {", "./pkg/anchor"),
    ("anchor: anchor chain not checked", "pkg/anchor/anchor.go", "case h.PrevAnchor != rep.LastPayloadDigest:", "case false:", "./pkg/anchor"),
    ("anchor: anchor sequence not checked", "pkg/anchor/anchor.go", "case h.AnchorSeq != rep.Anchors+1:", "case false:", "./pkg/anchor"),
    # WP7: rate limit and lockout
    ("ratelimit: lockout ignored", "pkg/ratelimit/ratelimit.go", "if f := l.failures[key]; f != nil && now.Before(f.lockedUntil) {\n\t\treturn LockedOut", "if f := l.failures[key]; f != nil && now.Before(f.lockedUntil) && false {\n\t\treturn LockedOut", "./pkg/api"),
    ("ratelimit: success lifts a lockout", "pkg/ratelimit/ratelimit.go", "if f := l.failures[key]; f != nil && !l.Now().Before(f.lockedUntil) {", "if f := l.failures[key]; f != nil {", "./pkg/ratelimit"),
    ("api: redeem failures not counted", "pkg/api/server.go", "\t\ts.failed(key, p.Name)\n\t\t// the token itself", "\t\t// the token itself", "./pkg/api"),
    ("api: binding failures never revoke the lease", "pkg/api/server.go", "if s.Limiter != nil && l.LeaseID != \"\" && s.Limiter.LeaseFailure(l.LeaseID) {", "if false {", "./pkg/api"),
]

_saved = {}


def restore():
    for f, b in _saved.items():
        (ROOT / f).write_bytes(b)
    _saved.clear()


def on_signal(signum, frame):
    restore()
    sys.exit(130)


def main():
    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)
    killed = bad = 0
    for name, f, old, new, sel in M:
        path = ROOT / f
        orig = path.read_bytes()
        src = orig.decode()
        if src.count(old) != 1:
            print(f"BROKEN   {name}: pattern occurs {src.count(old)} times in {f}")
            bad += 1
            continue
        _saved[f] = orig
        try:
            path.write_text(src.replace(old, new))
            p = subprocess.run(["go", "test", "-count=1", "-timeout", "120s", sel], cwd=ROOT, capture_output=True, text=True)
            out = p.stdout + p.stderr
        finally:
            restore()
        if p.returncode != 0 and "[build failed]" not in out and "FAIL" in out:
            print(f"KILLED   {name}")
            killed += 1
        elif p.returncode != 0:
            print(f"BUILDERR {name} (mutant does not compile; fix the mutation)\n{out[-300:]}")
            bad += 1
        else:
            print(f"SURVIVED {name}")
            bad += 1
    print(f"{killed} killed, {bad} survived/broken, {len(M)} total")
    sys.exit(0 if bad == 0 else 1)


if __name__ == "__main__":
    main()
