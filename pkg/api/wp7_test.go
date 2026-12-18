package api_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"

	"github.com/domehahn/skvault/internal/obstub"
	"github.com/domehahn/skvault/internal/testkit"
	"github.com/domehahn/skvault/pkg/api"
	"github.com/domehahn/skvault/pkg/audit"
	"github.com/domehahn/skvault/pkg/auth"
	"github.com/domehahn/skvault/pkg/gateauth"
	"github.com/domehahn/skvault/pkg/lease"
	"github.com/domehahn/skvault/pkg/openbao"
	"github.com/domehahn/skvault/pkg/ratelimit"
	"github.com/domehahn/skvault/pkg/revocation"
	"github.com/domehahn/skvault/pkg/secretstore"
)

type gateauthAuth = gateauth.Authorization

// vault is a server with the WP7 pieces: a revocation watcher on a stub skgate feed, a limiter, and bearer principals.
type vault struct {
	*env
	feed    *testkit.Feed
	feedSrv *httptest.Server
	watcher *revocation.Watcher
	limiter *ratelimit.Limiter
	now     time.Time
}

func newVault(t *testing.T, mutate func(*api.Config)) *vault {
	t.Helper()
	v := &vault{env: &env{t: t, dir: t.TempDir(), gate: testkit.NewGate(), toks: map[auth.Role]string{}}, now: time.Now()}
	v.auditP = filepath.Join(v.dir, "audit.jsonl")
	var ps []auth.Principal
	for _, r := range []auth.Role{auth.Issuer, auth.Runner, auth.Revoker, auth.Auditor, auth.Admin} {
		tok, p, _ := auth.NewToken(string(r)+"-1", r)
		v.toks[r] = tok
		ps = append(ps, p)
	}
	raw, _ := json.Marshal(map[string]any{"principals": ps})
	reg, err := auth.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	v.feed = v.gate.NewFeed("gate-a")
	v.feedSrv = httptest.NewServer(v.feed)
	t.Cleanup(v.feedSrv.Close)
	if v.leases, err = lease.Open(filepath.Join(v.dir, "leases.json")); err != nil {
		t.Fatal(err)
	}
	if v.secrets, err = secretstore.Open(filepath.Join(v.dir, "secrets.json"), bytes.Repeat([]byte{7}, 32), ""); err != nil {
		t.Fatal(err)
	}
	al, err := audit.Open(v.auditP)
	if err != nil {
		t.Fatal(err)
	}
	v.watcher, err = revocation.New(revocation.Config{
		Feed:      revfeed.Client{BaseURL: v.feedSrv.URL, HTTPClient: v.feedSrv.Client(), Options: revfeed.Options{PublicKey: v.gate.Pub, GateID: "gate-a", RequireProduction: true}},
		StatePath: filepath.Join(v.dir, "feed.json"), MaxAge: time.Minute, Leases: v.leases, Audit: al, Now: func() time.Time { return v.now }})
	if err != nil {
		t.Fatal(err)
	}
	v.limiter = ratelimit.New(ratelimit.Config{Rate: 1000, Burst: 1000, MaxFailures: 5, Window: time.Minute, Lockout: time.Hour, MaxLeaseFailures: 3})
	cfg := api.Config{Leases: v.leases, Secrets: v.secrets, Audit: al, AuditPath: v.auditP, Gate: v.gate.KeySet(), Principals: reg, Environment: "prod",
		Revocations: v.watcher, Limiter: v.limiter}
	if mutate != nil {
		mutate(&cfg)
	}
	h, err := api.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	v.srv = httptest.NewServer(h)
	t.Cleanup(v.srv.Close)
	v.sync()
	return v
}

func (v *vault) sync() {
	v.t.Helper()
	if err := v.watcher.Sync(context.Background()); err != nil {
		v.t.Fatal(err)
	}
}

func (v *vault) auditCount(action, detail string) int {
	ev, _ := audit.Read(v.auditP, 0, 100000)
	n := 0
	for _, e := range ev {
		if e.Action == action && strings.Contains(e.Details, detail) {
			n++
		}
	}
	return n
}

func (v *vault) leaseState(id string) lease.Lease {
	l, _ := v.leases.Get(id)
	return l
}

func TestRevokeDuringALeaseRefusesRedeemAndRevokesTheLease(t *testing.T) {
	v := newVault(t, nil)
	v.putSecret()
	id, tok := v.goodLease()
	// skgate revokes the artifact while the lease is outstanding; the next feed sync revokes the lease
	v.feed.Revoke(testkit.Digest("a"), "", "")
	v.sync()
	if l := v.leaseState(id); !l.Revoked || !strings.Contains(l.RevokedReason, "revocation feed") {
		t.Fatalf("lease not revoked by the feed: %+v", l)
	}
	if code, out := v.redeem(tok, testkit.Digest("a"), "run-1", ""); code != 403 || out["reason"] != "revoked" {
		t.Fatalf("redeem after revocation: %d %v", code, out)
	}
	if v.auditCount(audit.ActionRevoke, "revocation feed") != 1 || v.auditCount(audit.ActionFeed, "head 0 -> 1") != 1 {
		t.Fatal("feed revocation not in the audit chain")
	}
	// and no new lease is issued for the revoked digest
	if code, out := v.issue(func(a *gateauthAuth) { a.AuthorizationID = "auth-2"; a.RunID = "run-2" }, nil); code != 403 || !strings.Contains(fmt.Sprint(out), "revoked") {
		t.Fatalf("issue for a revoked digest: %d %v", code, out)
	}
	if _, _, err := audit.Verify(v.auditP); err != nil {
		t.Fatal(err)
	}
}

// blockingChecker reports every lease as blocked: the race where the feed knows a revocation but the sweep has not reached the lease.
type blockingChecker struct{}

func (blockingChecker) Check(lease.Lease) error {
	return fmt.Errorf("%w: revoked sha256:aa (feed head 9)", revocation.ErrBlocked)
}
func (blockingChecker) CheckIdentifiers(string, string, string, string, string) error { return nil }
func (blockingChecker) Status() revocation.Status                                     { return revocation.Status{} }

func TestRedeemTimeCheckRevokesALeaseTheSweepMissed(t *testing.T) {
	v := newVault(t, func(c *api.Config) { c.Revocations = blockingChecker{} })
	v.putSecret()
	id, tok := v.goodLease()
	if code, out := v.redeem(tok, testkit.Digest("a"), "run-1", ""); code != 403 || out["reason"] != "revoked" {
		t.Fatalf("%d %v", code, out)
	}
	if l := v.leaseState(id); !l.Revoked || l.UseCount != 0 {
		t.Fatalf("lease must be revoked with no use consumed: %+v", l)
	}
}

func TestStaleFeedFailsClosedAndConsumesNothing(t *testing.T) {
	v := newVault(t, nil)
	v.putSecret()
	id, tok := v.goodLease()
	// skgate becomes unreachable and the last verified sync ages beyond the max age
	v.feed.Configure(func(fd *testkit.Feed) { fd.Down = true })
	_ = v.watcher.Sync(context.Background())
	v.now = v.now.Add(61 * time.Second)
	code, out := v.redeem(tok, testkit.Digest("a"), "run-1", "")
	if code != 503 || out["reason"] != "revocation_state_unknown" {
		t.Fatalf("stale feed: %d %v", code, out)
	}
	if l := v.leaseState(id); l.UseCount != 0 || l.Revoked {
		t.Fatalf("a refused redeem consumed a use: %+v", l)
	}
	if code, _ := v.issue(func(a *gateauthAuth) { a.AuthorizationID = "auth-2"; a.RunID = "run-2" }, nil); code != 503 {
		t.Fatalf("issue with a stale feed: %d", code)
	}
	// the feed comes back: the same token now works (the 503 was retryable)
	v.feed.Configure(func(fd *testkit.Feed) { fd.Down = false })
	v.sync()
	if code, out := v.redeem(tok, testkit.Digest("a"), "run-1", ""); code != 200 {
		t.Fatalf("after recovery: %d %v", code, out)
	}
	if v.auditCount(audit.ActionFeedRefused, "unavailable") != 1 || v.auditCount(audit.ActionDenied, "revocation_state_unknown") != 1 {
		t.Fatal("stale refusal not audited")
	}
	// the operator status endpoint reports the feed
	code, st := v.do(auth.Auditor, "GET", "/v1/revocation-feed", nil)
	if code != 200 || st["configured"] != true {
		t.Fatalf("%d %v", code, st)
	}
}

func TestForgedFeedPageLeavesStateAndLeasesUnchanged(t *testing.T) {
	v := newVault(t, nil)
	v.putSecret()
	id, tok := v.goodLease()
	v.feed.Configure(func(fd *testkit.Feed) { fd.ForgeKey = true })
	v.feed.Revoke(testkit.Digest("a"), "", "")
	if err := v.watcher.Sync(context.Background()); !errors.Is(err, revfeed.ErrSignature) {
		t.Fatalf("forged page: %v", err)
	}
	if l := v.leaseState(id); l.Revoked {
		t.Fatal("a forged page revoked a lease")
	}
	if st := v.watcher.Status(); st.Head != 0 {
		t.Fatalf("forged page moved the state: %+v", st)
	}
	// within the max age the last verified state still answers
	if code, _ := v.redeem(tok, testkit.Digest("a"), "run-1", ""); code != 200 {
		t.Fatalf("%d", code)
	}
}

func TestRedeemLockoutAndLeaseRevocationAfterBindingFailures(t *testing.T) {
	v := newVault(t, nil)
	v.putSecret()
	id, tok := v.goodLease()
	// binding failures on one lease revoke it after three
	for i := 0; i < 3; i++ {
		if code, out := v.redeem(tok, testkit.Digest("c"), "run-1", ""); code != 403 || out["reason"] != "digest_mismatch" {
			t.Fatalf("%d %v", code, out)
		}
	}
	if l := v.leaseState(id); !l.Revoked || l.UseCount != 0 {
		t.Fatalf("lease not revoked after repeated binding failures: %+v", l)
	}
	if code, out := v.redeem(tok, testkit.Digest("a"), "run-1", ""); code != 403 || out["reason"] != "revoked" {
		t.Fatalf("%d %v", code, out)
	}
	// that was the fifth failure of the runner principal (3 mismatches, 1 revoked counts too): one more guess locks it out
	for i := 0; i < 2; i++ {
		v.redeem("skv_"+strings.Repeat("0", 64), testkit.Digest("a"), "run-1", "")
	}
	code, out := v.redeem("skv_"+strings.Repeat("1", 64), testkit.Digest("a"), "run-1", "")
	if code != 429 || out["reason"] != "locked_out" {
		t.Fatalf("locked-out principal: %d %v", code, out)
	}
	if v.auditCount(audit.ActionLockout, "principal:runner-1 locked out") != 1 {
		t.Fatal("lockout not audited")
	}
	// a locked-out principal cannot redeem even a valid lease
	v.feed.Revoke(testkit.Digest("f"), "", "") // unrelated
	v.sync()
	_, tok2 := func() (string, string) {
		code, out := v.issue(func(a *gateauthAuth) { a.AuthorizationID = "auth-9"; a.RunID = "run-9" }, nil)
		if code != 201 {
			t.Fatalf("%d %v", code, out)
		}
		return "", out["token"].(string)
	}()
	if code, _ := v.redeem(tok2, testkit.Digest("a"), "run-9", ""); code != 429 {
		t.Fatalf("locked-out principal redeemed: %d", code)
	}
	// other principals are not affected
	if code, _ := v.do(auth.Auditor, "GET", "/v1/leases", nil); code != 200 {
		t.Fatal("auditor affected by the runner lockout")
	}
}

func TestRedeemRateLimitAndAuthFailureLockout(t *testing.T) {
	v := newVault(t, func(c *api.Config) {
		c.Limiter = ratelimit.New(ratelimit.Config{Rate: 0.001, Burst: 2, MaxFailures: 3, Window: time.Minute, Lockout: time.Hour})
	})
	for i := 0; i < 2; i++ {
		v.redeem("skv_x", testkit.Digest("a"), "run-1", "")
	}
	if code, out := v.redeem("skv_x", testkit.Digest("a"), "run-1", ""); code != 429 || (out["reason"] != "rate_limited" && out["reason"] != "locked_out") {
		t.Fatalf("rate limit: %d %v", code, out)
	}
	// unauthenticated guesses from one address are locked out too
	bad := func() int {
		req, _ := http.NewRequest("GET", v.srv.URL+"/v1/leases", nil)
		req.Header.Set("Authorization", "Bearer skvp_guess")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for i := 0; i < 3; i++ {
		if c := bad(); c != 401 {
			t.Fatalf("guess %d: %d", i, c)
		}
	}
	if c := bad(); c != 429 {
		t.Fatalf("address not locked out after failed authentications: %d", c)
	}
}

func TestProductionConfigurationIsEnforced(t *testing.T) {
	v := newVault(t, nil)
	al, _ := audit.Open(filepath.Join(v.dir, "audit2.jsonl"))
	tok, bearer, _ := auth.NewToken("runner-bearer", auth.Runner)
	_ = tok
	raw, _ := json.Marshal(map[string]any{"principals": []any{bearer}})
	bearerReg, _ := auth.Parse(raw)
	certReg := certRegistry(t)
	base := api.Config{Leases: v.leases, Secrets: v.secrets, Audit: al, AuditPath: filepath.Join(v.dir, "audit2.jsonl"), Gate: v.gate.KeySet(),
		Principals: certReg, Environment: "prod", Production: true, Revocations: v.watcher, Limiter: v.limiter, RequireClientCert: true}
	// the in-memory master key store is refused
	if _, err := api.New(base); err == nil || !strings.Contains(err.Error(), "openbao-kv with openbao-transit") {
		t.Fatalf("master-key store accepted in production: %v", err)
	}
	s := obstub.New()
	defer s.Close()
	s.AddAESKey("transit", "skvault")
	oc, _ := openbao.New(openbao.Config{Addr: s.URL, Token: s.Token})
	ts, err := secretstore.NewTransitSealer(context.Background(), oc, "transit", "skvault")
	if err != nil {
		t.Fatal(err)
	}
	kv, _ := secretstore.NewKVStore(oc, "secret", "skvault/prod", ts)
	fileTransit, _ := secretstore.OpenTransit(filepath.Join(v.dir, "transit-secrets.json"), ts)
	good := base
	good.Secrets = kv
	if _, err := api.New(good); err != nil {
		t.Fatalf("complete production configuration refused: %v", err)
	}
	for name, mut := range map[string]func(*api.Config){
		"no feed":                 func(c *api.Config) { c.Revocations = nil },
		"no limiter":              func(c *api.Config) { c.Limiter = nil },
		"bearer principals":       func(c *api.Config) { c.RequireClientCert = false },
		"bearer-only principal":   func(c *api.Config) { c.Principals = bearerReg },
		"file store with transit": func(c *api.Config) { c.Secrets = fileTransit },
	} {
		c := good
		mut(&c)
		if _, err := api.New(c); err == nil {
			t.Errorf("%s: accepted in production", name)
		}
	}
}

func certRegistry(t *testing.T) *auth.Registry {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"principals": []map[string]any{
		{"name": "orchestrator", "role": "issuer", "cert_identity": "uri:spiffe://chain/orchestrator"},
		{"name": "skrun", "role": "runner", "cert_identity": "uri:spiffe://chain/skrun"},
		{"name": "ops", "role": "admin", "cert_identity": "cn:ops"},
	}})
	reg, err := auth.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func TestPrincipalComesFromTheClientCertificate(t *testing.T) {
	ca := testkit.NewCA("clients")
	gate := testkit.NewGate()
	runnerTok, runnerP, _ := auth.NewToken("skrun-2fa", auth.Runner)
	runnerP.CertIdentity = "uri:spiffe://chain/skrun-2fa"
	issuerTok, issuerP, _ := auth.NewToken("legacy-issuer", auth.Issuer)
	raw, _ := json.Marshal(map[string]any{"principals": []any{
		map[string]any{"name": "orchestrator", "role": "issuer", "cert_identity": "uri:spiffe://chain/orchestrator"},
		map[string]any{"name": "skrun", "role": "runner", "cert_identity": "uri:spiffe://chain/skrun"},
		map[string]any{"name": "ops", "role": "admin", "cert_identity": "cn:ops"},
		runnerP, issuerP,
	}})
	reg, err := auth.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	leases, _ := lease.Open(filepath.Join(dir, "leases.json"))
	defer leases.Close()
	secrets, _ := secretstore.Open(filepath.Join(dir, "s.json"), bytes.Repeat([]byte{9}, 32), "")
	_ = secrets.Put("GITHUB_TOKEN", []byte(secretValue))
	al, _ := audit.Open(filepath.Join(dir, "audit.jsonl"))
	mk := func(requireCert bool, clientAuth tls.ClientAuthType) *httptest.Server {
		h, err := api.New(api.Config{Leases: leases, Secrets: secrets, Audit: al, AuditPath: filepath.Join(dir, "audit.jsonl"), Gate: gate.KeySet(),
			Principals: reg, Environment: "prod", RequireClientCert: requireCert})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(h)
		srv.TLS = &tls.Config{ClientCAs: ca.Pool(), ClientAuth: clientAuth, MinVersion: tls.VersionTLS12}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}
	srv := mk(true, tls.VerifyClientCertIfGiven)
	call := func(srv *httptest.Server, cert *tls.Certificate, token, method, path string, body any) (int, map[string]any) {
		tr := srv.Client().Transport.(*http.Transport).Clone()
		if cert != nil {
			tr.TLSClientConfig.Certificates = []tls.Certificate{*cert}
		}
		hc := &http.Client{Transport: tr}
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader(b))
		switch token {
		case "":
		case "EMPTY": // what skrun's SkvaultProvider sends when it has no runner token: "Bearer " with nothing after it
			req.Header.Set("Authorization", "Bearer ")
		default:
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	orch := ca.Leaf("orchestrator", []string{"spiffe://chain/orchestrator"}, false)
	skrun := ca.Leaf("skrun", []string{"spiffe://chain/skrun"}, false)
	nobody := ca.Leaf("nobody", []string{"spiffe://chain/nobody"}, false)
	foreignCA := testkit.NewCA("evil")
	forged := foreignCA.Leaf("skrun", []string{"spiffe://chain/skrun"}, false)

	// the orchestrator's certificate alone issues a lease (no bearer token configured for it)
	a := gate.Auth()
	code, out := call(srv, &orch, "", "POST", "/v1/leases", map[string]any{"signed_authorization": gate.SignAuth(a), "secret_name": "GITHUB_TOKEN"})
	if code != 201 {
		t.Fatalf("issue by certificate: %d %v", code, out)
	}
	leaseTok := out["token"].(string)
	redeem := map[string]string{"token": leaseTok, "skill_digest": a.ArtifactDigest, "run_id": a.RunID}
	// wrong-certificate principal: the orchestrator's certificate cannot redeem (role), whatever token it carries
	if code, _ := call(srv, &orch, "", "POST", "/v1/redeem", redeem); code != 403 {
		t.Fatalf("issuer certificate redeemed: %d", code)
	}
	// a runner bearer token with the orchestrator's certificate names two principals: refused
	if code, out := call(srv, &orch, runnerTok, "POST", "/v1/redeem", redeem); code != 401 || !strings.Contains(fmt.Sprint(out), "different principals") {
		t.Fatalf("token/certificate mismatch: %d %v", code, out)
	}
	// a certificate of no configured principal, or none at all: refused in production even with a valid token
	if code, _ := call(srv, &nobody, runnerTok, "POST", "/v1/redeem", redeem); code != 401 {
		t.Fatalf("unknown certificate: %d", code)
	}
	if code, out := call(srv, nil, issuerTok, "GET", "/v1/leases", nil); code != 401 || !strings.Contains(fmt.Sprint(out), "client certificate") {
		t.Fatalf("bearer-only in production: %d %v", code, out)
	}
	// a principal configured with both needs both
	twoFA := ca.Leaf("skrun-2fa", []string{"spiffe://chain/skrun-2fa"}, false)
	if code, out := call(srv, &twoFA, "", "POST", "/v1/redeem", redeem); code != 401 || !strings.Contains(fmt.Sprint(out), "bearer token") {
		t.Fatalf("2FA principal without its token: %d %v", code, out)
	}
	// the right certificate redeems (skrun sends "Bearer " with an empty token when it has none)
	code, out = call(srv, &skrun, "EMPTY", "POST", "/v1/redeem", redeem)
	if code != 200 {
		t.Fatalf("redeem by certificate: %d %v", code, out)
	}
	// the audit names the certificate principal
	ev, _ := audit.Read(filepath.Join(dir, "audit.jsonl"), 0, 1000)
	if last := ev[len(ev)-1]; last.Action != audit.ActionAccess || last.Principal != "skrun" {
		t.Fatalf("audit principal: %+v", last)
	}

	// skrun's production shape: certificate plus its runner token (two factors of one principal)
	a2 := gate.Auth()
	a2.AuthorizationID, a2.RunID = "auth-2fa", "run-2fa"
	code, out = call(srv, &orch, "", "POST", "/v1/leases", map[string]any{"signed_authorization": gate.SignAuth(a2), "secret_name": "GITHUB_TOKEN"})
	if code != 201 {
		t.Fatalf("%d %v", code, out)
	}
	redeem2 := map[string]string{"token": out["token"].(string), "skill_digest": a2.ArtifactDigest, "run_id": a2.RunID}
	if code, _ := call(srv, &skrun, runnerTok, "POST", "/v1/redeem", redeem2); code != 401 {
		t.Fatalf("2FA token with another runner's certificate: %d", code)
	}
	if code, out := call(srv, &twoFA, runnerTok, "POST", "/v1/redeem", redeem2); code != 200 {
		t.Fatalf("certificate + token: %d %v", code, out)
	}

	// a server requiring client certificates at the TLS layer refuses a certificate from another CA outright
	strict := mk(true, tls.RequireAndVerifyClientCert)
	tr := strict.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.Certificates = []tls.Certificate{forged}
	if resp, err := (&http.Client{Transport: tr}).Get(strict.URL + "/healthz"); err == nil {
		resp.Body.Close()
		t.Fatal("certificate from a foreign CA accepted")
	}

	// outside production a principal bound to a certificate is still never authenticated by its token alone
	lax := mk(false, tls.VerifyClientCertIfGiven)
	if code, out := call(lax, nil, runnerTok, "GET", "/v1/leases", nil); code != 401 || !strings.Contains(fmt.Sprint(out), "bound to a client certificate") {
		t.Fatalf("certificate-bound principal by token alone: %d %v", code, out)
	}
	if code, _ := call(lax, nil, issuerTok, "GET", "/v1/leases", nil); code != 403 { // a legacy bearer principal still authenticates (role denies)
		t.Fatalf("legacy bearer principal: %d", code)
	}
}

func TestMalformedDigestIsRefusedBeforeAnyLeaseLookup(t *testing.T) {
	v := newVault(t, nil)
	v.putSecret()
	id, tok := v.goodLease()
	upper := "sha256:" + strings.Repeat("A", 64) // the bound digest in another spelling
	for _, d := range []string{upper, "sha256:" + strings.Repeat("a", 63), strings.Repeat("a", 64), " " + testkit.Digest("a")} {
		if code, out := v.redeem(tok, d, "run-1", ""); code != 403 || out["reason"] != "digest_mismatch" {
			t.Fatalf("%q: %d %v", d, code, out)
		}
	}
	// refused on format, not compared: the lease's binding-failure counter is untouched and the audit says why
	if l := v.leaseState(id); l.Revoked || l.UseCount != 0 {
		t.Fatalf("a format refusal counted against the lease: %+v", l)
	}
	if v.auditCount(audit.ActionDenied, "not sha256:<64 lowercase hex>") != 4 {
		t.Fatal("format refusals not audited as such")
	}
	if code, _ := v.do(auth.Revoker, "POST", "/v1/revocations", map[string]string{"artifact_digest": upper, "reason": "x"}); code != 400 {
		t.Fatalf("revoke-by with a malformed digest: %d", code)
	}
}
