package api_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domehahn/skvault/internal/testkit"
	"github.com/domehahn/skvault/pkg/api"
	"github.com/domehahn/skvault/pkg/audit"
	"github.com/domehahn/skvault/pkg/auth"
	"github.com/domehahn/skvault/pkg/client"
	"github.com/domehahn/skvault/pkg/gateauth"
	"github.com/domehahn/skvault/pkg/lease"
	"github.com/domehahn/skvault/pkg/secretstore"
)

const secretValue = "ghp_TOPSECRETVALUE_1234567890"

type env struct {
	t       *testing.T
	dir     string
	gate    *testkit.Gate
	srv     *httptest.Server
	leases  *lease.Manager
	toks    map[auth.Role]string
	auditP  string
	secrets *secretstore.Store
	pj      []byte
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, dir: t.TempDir(), gate: testkit.NewGate(), toks: map[auth.Role]string{}}
	e.auditP = filepath.Join(e.dir, "audit.jsonl")
	var ps []auth.Principal
	for _, r := range []auth.Role{auth.Issuer, auth.Runner, auth.Revoker, auth.Auditor, auth.Admin} {
		tok, p, err := auth.NewToken(string(r)+"-1", r)
		if err != nil {
			t.Fatal(err)
		}
		e.toks[r] = tok
		ps = append(ps, p)
	}
	raw, _ := json.Marshal(map[string]any{"principals": ps})
	e.pj = raw
	reg, err := auth.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	e.start(reg)
	return e
}

func (e *env) start(reg *auth.Registry) {
	e.t.Helper()
	var err error
	if e.leases, err = lease.Open(filepath.Join(e.dir, "leases.json")); err != nil {
		e.t.Fatal(err)
	}
	if e.secrets, err = secretstore.Open(filepath.Join(e.dir, "secrets.json"), bytes.Repeat([]byte{7}, 32), ""); err != nil {
		e.t.Fatal(err)
	}
	al, err := audit.Open(e.auditP)
	if err != nil {
		e.t.Fatal(err)
	}
	h, err := api.New(api.Config{Leases: e.leases, Secrets: e.secrets, Audit: al, AuditPath: e.auditP, Gate: e.gate.KeySet(), Principals: reg, Environment: "prod"})
	if err != nil {
		e.t.Fatal(err)
	}
	e.srv = httptest.NewServer(h)
}

func (e *env) stop() { e.srv.Close(); e.leases.Close() }

func (e *env) cl(r auth.Role) *client.Client {
	return &client.Client{BaseURL: e.srv.URL, Token: e.toks[r]}
}

func (e *env) do(role auth.Role, method, path string, body any) (int, map[string]any) {
	e.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	if tok, ok := e.toks[role]; ok {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (e *env) putSecret() {
	e.t.Helper()
	if err := e.cl(auth.Admin).PutSecret(context.Background(), "GITHUB_TOKEN", []byte(secretValue)); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) issue(mut func(*gateauth.Authorization), req map[string]any) (int, map[string]any) {
	a := e.gate.Auth()
	if mut != nil {
		mut(&a)
	}
	body := map[string]any{"signed_authorization": e.gate.SignAuth(a), "secret_name": "GITHUB_TOKEN"}
	for k, v := range req {
		body[k] = v
	}
	return e.do(auth.Issuer, "POST", "/v1/leases", body)
}

func (e *env) goodLease() (string, string) {
	e.t.Helper()
	code, out := e.issue(nil, nil)
	if code != 201 {
		e.t.Fatalf("issue: %d %v", code, out)
	}
	return out["lease"].(map[string]any)["lease_id"].(string), out["token"].(string)
}

func (e *env) redeem(tok, digest, run, domain string) (int, map[string]any) {
	return e.do(auth.Runner, "POST", "/v1/redeem", map[string]string{"token": tok, "skill_digest": digest, "run_id": run, "domain": domain})
}

func TestHappyPathAndTheSecretOnlyLeavesViaRedeem(t *testing.T) {
	e := newEnv(t)
	defer e.stop()
	e.putSecret()
	_, tok := e.goodLease()
	code, out := e.redeem(tok, testkit.Digest("a"), "run-1", "")
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	v, _ := base64.StdEncoding.DecodeString(out["value_b64"].(string))
	if string(v) != secretValue || out["remaining_uses"].(float64) != 0 {
		t.Fatalf("%v", out)
	}
	// the single use is spent
	if code, out := e.redeem(tok, testkit.Digest("a"), "run-1", ""); code != 403 || out["reason"] != "uses_exhausted" {
		t.Fatalf("%d %v", code, out)
	}
	// the secret value and token are in no file except the encrypted secret store, and in no audit record
	for _, f := range []string{"leases.json", "audit.jsonl", "secrets.json"} {
		raw, _ := os.ReadFile(filepath.Join(e.dir, f))
		if strings.Contains(string(raw), secretValue) || strings.Contains(string(raw), tok) {
			t.Fatalf("secret value or token found in %s", f)
		}
	}
}

func TestRoleSeparation(t *testing.T) {
	e := newEnv(t)
	defer e.stop()
	e.putSecret()
	id, tok := e.goodLease()
	type call struct {
		role         auth.Role
		method, path string
		body         any
	}
	denied := []call{
		{auth.Admin, "POST", "/v1/redeem", map[string]string{"token": tok, "skill_digest": testkit.Digest("a"), "run_id": "run-1"}}, // admin can not read a secret back
		{auth.Issuer, "POST", "/v1/redeem", map[string]string{"token": tok}},
		{auth.Auditor, "POST", "/v1/redeem", map[string]string{"token": tok}},
		{auth.Runner, "POST", "/v1/leases", map[string]string{}},
		{auth.Admin, "POST", "/v1/leases", map[string]string{}},
		{auth.Runner, "POST", "/v1/leases/" + id + "/revoke", map[string]string{}},
		{auth.Issuer, "POST", "/v1/revocations", map[string]string{"run_id": "run-1"}},
		{auth.Runner, "PUT", "/v1/secrets/X", map[string]string{"value_b64": "AA=="}},
		{auth.Issuer, "PUT", "/v1/secrets/X", map[string]string{"value_b64": "AA=="}},
		{auth.Revoker, "PUT", "/v1/secrets/X", map[string]string{"value_b64": "AA=="}},
		{auth.Runner, "GET", "/v1/audit", nil},
		{auth.Issuer, "GET", "/v1/leases", nil},
		{auth.Auditor, "GET", "/v1/secrets", nil},
	}
	for _, c := range denied {
		if code, _ := e.do(c.role, c.method, c.path, c.body); code != 403 {
			t.Errorf("%s %s as %s: %d", c.method, c.path, c.role, code)
		}
	}
	// unauthenticated and wrong tokens
	if code, _ := e.do("none", "GET", "/v1/audit", nil); code != 401 {
		t.Fatal(code)
	}
	e.toks["bad"] = "skvp_" + strings.Repeat("0", 64)
	if code, _ := e.do("bad", "GET", "/v1/audit", nil); code != 401 {
		t.Fatal(code)
	}
	if code, _ := e.do("none", "GET", "/healthz", nil); code != 200 {
		t.Fatal("healthz must be open")
	}
}

func TestIssueRefusals(t *testing.T) {
	e := newEnv(t)
	defer e.stop()
	e.putSecret()
	now := time.Now().UTC()
	cases := map[string]struct {
		mut  func(*gateauth.Authorization)
		req  map[string]any
		want int
	}{
		"other environment":        {func(a *gateauth.Authorization) { a.Environment = "staging" }, nil, 403},
		"secret not authorized":    {func(a *gateauth.Authorization) { a.RuntimePolicy.AllowedSecrets = []string{"OTHER"} }, nil, 403},
		"no secrets authorized":    {func(a *gateauth.Authorization) { a.RuntimePolicy.AllowedSecrets = nil }, nil, 403},
		"expired authorization":    {func(a *gateauth.Authorization) { a.ExpiresAt = now.Add(-time.Minute).Format(time.RFC3339) }, nil, 403},
		"wrong audience":           {func(a *gateauth.Authorization) { a.Audience = "other" }, nil, 403},
		"uses above authorization": {nil, map[string]any{"max_uses": 2}, 400},
		"secret name not in store": {func(a *gateauth.Authorization) { a.RuntimePolicy.AllowedSecrets = []string{"MISSING"} }, map[string]any{"secret_name": "MISSING"}, 404},
		"invalid secret name":      {func(a *gateauth.Authorization) { a.RuntimePolicy.AllowedSecrets = []string{"../x"} }, map[string]any{"secret_name": "../x"}, 400},
		"ttl too long":             {nil, map[string]any{"ttl_seconds": 7200}, 400},
		"negative ttl":             {nil, map[string]any{"ttl_seconds": -5}, 400},
	}
	for name, c := range cases {
		if code, out := e.issue(c.mut, c.req); code != c.want {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	// unsigned / foreign-signed authorization
	other := testkit.NewGate()
	body := map[string]any{"signed_authorization": other.SignAuth(other.Auth()), "secret_name": "GITHUB_TOKEN"}
	if code, _ := e.do(auth.Issuer, "POST", "/v1/leases", body); code != 403 {
		t.Errorf("authorization signed by an untrusted key: %d", code)
	}
	// every refusal is in the audit chain
	ev, _ := audit.Read(e.auditP, 0, 1000)
	denied := 0
	for _, x := range ev {
		if x.Action == audit.ActionDenied {
			denied++
		}
	}
	if denied < len(cases) {
		t.Errorf("only %d denials audited", denied)
	}
}

func TestSecondLeaseForTheSameAuthorizationIsRefused(t *testing.T) {
	e := newEnv(t)
	defer e.stop()
	e.putSecret()
	e.goodLease()
	if code, _ := e.issue(nil, nil); code != 409 {
		t.Fatalf("%d", code)
	}
}

func TestRedeemBindings(t *testing.T) {
	e := newEnv(t)
	defer e.stop()
	e.putSecret()
	_, tok := e.goodLease()
	for name, c := range map[string]struct{ digest, run, reason string }{
		"other tree digest": {testkit.Digest("c"), "run-1", "digest_mismatch"},
		"other run":         {testkit.Digest("a"), "run-2", "run_mismatch"},
		"no digest":         {"", "run-1", "digest_mismatch"},
	} {
		if code, out := e.redeem(tok, c.digest, c.run, ""); code != 403 || out["reason"] != c.reason {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	if code, out := e.redeem("skv_"+strings.Repeat("0", 64), testkit.Digest("a"), "run-1", ""); code != 403 || out["reason"] != "unknown_token" {
		t.Errorf("%d %v", code, out)
	}
	if code, _ := e.redeem(tok, testkit.Digest("a"), "run-1", ""); code != 200 {
		t.Fatal("legitimate redeem must still work after denied attempts")
	}
}

func TestDomainBinding(t *testing.T) {
	e := newEnv(t)
	defer e.stop()
	e.putSecret()
	code, out := e.issue(nil, map[string]any{"allowed_domain": "api.github.com"})
	if code != 201 {
		t.Fatal(out)
	}
	tok := out["token"].(string)
	if code, out := e.redeem(tok, testkit.Digest("a"), "run-1", ""); code != 403 || out["reason"] != "domain_not_allowed" {
		t.Errorf("omitting the domain must not bypass the binding: %d %v", code, out)
	}
	if code, _ := e.redeem(tok, testkit.Digest("a"), "run-1", "evil.example"); code != 403 {
		t.Error("other domain accepted")
	}
	if code, _ := e.redeem(tok, testkit.Digest("a"), "run-1", "api.github.com"); code != 200 {
		t.Error("right domain refused")
	}
}

func TestLeaseIsValidatedAcrossProcessesAndRestarts(t *testing.T) {
	e := newEnv(t)
	e.putSecret()
	_, tok := e.goodLease()
	// "process 1" exits; "process 2" starts on the same data directory
	e.stop()
	reg, _ := auth.Parse(e.pj)
	e.start(reg)
	defer e.stop()
	if code, out := e.redeem(tok, testkit.Digest("a"), "run-1", ""); code != 200 {
		t.Fatalf("the token printed by the first process must be valid in the second: %d %v", code, out)
	}
	if n, _, err := audit.Verify(e.auditP); err != nil || n < 3 {
		t.Fatalf("audit chain across restart: %d %v", n, err)
	}
}

func TestRevocationStopsRedemption(t *testing.T) {
	e := newEnv(t)
	defer e.stop()
	e.putSecret()
	id, tok := e.goodLease()
	if code, _ := e.do(auth.Revoker, "POST", "/v1/leases/"+id+"/revoke", map[string]string{"reason": "test"}); code != 200 {
		t.Fatal(code)
	}
	if code, out := e.redeem(tok, testkit.Digest("a"), "run-1", ""); code != 403 || out["reason"] != "revoked" {
		t.Fatalf("%d %v", code, out)
	}
	if code, _ := e.do(auth.Revoker, "POST", "/v1/leases/lease_nope/revoke", map[string]string{}); code != 404 {
		t.Fatal(code)
	}
}

func TestSkgateRevocationPropagatesToOutstandingLeases(t *testing.T) {
	e := newEnv(t)
	defer e.stop()
	e.putSecret()
	_, tok := e.goodLease()
	n, err := e.cl(auth.Revoker).RevokeBy(context.Background(), testkit.Digest("a"), "", "", "skgate quarantined the artifact")
	if err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if code, out := e.redeem(tok, testkit.Digest("a"), "run-1", ""); code != 403 || out["reason"] != "revoked" {
		t.Fatalf("%d %v", code, out)
	}
	if code, _ := e.do(auth.Revoker, "POST", "/v1/revocations", map[string]string{"reason": "x"}); code != 400 {
		t.Fatal("empty filter must be refused")
	}
}

func TestAuditChainRecordsEverythingAndNoSecretMaterial(t *testing.T) {
	e := newEnv(t)
	defer e.stop()
	e.putSecret()
	id, tok := e.goodLease()
	e.redeem(tok, testkit.Digest("c"), "run-1", "")
	e.redeem(tok, testkit.Digest("a"), "run-1", "")
	e.do(auth.Revoker, "POST", "/v1/leases/"+id+"/revoke", map[string]string{"reason": "done"})
	code, out := e.do(auth.Auditor, "GET", "/v1/audit/verify", nil)
	if code != 200 || out["ok"] != true || out["events"].(float64) != 5 {
		t.Fatalf("%d %v", code, out)
	}
	ev, _ := audit.Read(e.auditP, 0, 100)
	var kinds []string
	for _, x := range ev {
		kinds = append(kinds, x.Action)
	}
	if strings.Join(kinds, ",") != "SECRET_PUT,ISSUE,DENIED,ACCESS,REVOKE" {
		t.Fatalf("%v", kinds)
	}
	raw, _ := os.ReadFile(e.auditP)
	if strings.Contains(string(raw), tok) || strings.Contains(string(raw), secretValue) {
		t.Fatal("secret material in the audit log")
	}
	// tampering is reported by the API
	b, _ := os.ReadFile(e.auditP)
	_ = os.WriteFile(e.auditP, []byte(strings.Replace(string(b), "DENIED", "ACCESS", 1)), 0o600)
	if _, out := e.do(auth.Auditor, "GET", "/v1/audit/verify", nil); out["ok"] != false {
		t.Fatalf("tampering not reported: %v", out)
	}
}

func TestFailsClosedWhenTheAuditLogCannotBeWritten(t *testing.T) {
	e := newEnv(t)
	defer e.stop()
	e.putSecret()
	_, tok := e.goodLease()
	// make the audit file unwritable by replacing it with a directory
	_ = os.Remove(e.auditP)
	_ = os.Mkdir(e.auditP, 0o700)
	if code, _ := e.redeem(tok, testkit.Digest("a"), "run-1", ""); code != 503 {
		t.Fatalf("secret delivered without an audit record: %d", code)
	}
	// the failed attempt did not burn the single use
	l := e.leases.List()
	if len(l) != 1 || l[0].UseCount != 0 {
		t.Fatalf("use consumed without delivery: %+v", l)
	}
	if code, _ := e.issue(func(a *gateauth.Authorization) { a.AuthorizationID = "auth-2" }, nil); code != 503 {
		t.Fatalf("lease issued without an audit record: %d", code)
	}
	for _, x := range e.leases.List() {
		if x.AuthorizationID == "auth-2" && !x.Revoked {
			t.Fatal("lease issued without audit record was left active")
		}
	}
}

func TestRequestHygiene(t *testing.T) {
	e := newEnv(t)
	defer e.stop()
	for name, body := range map[string]string{
		"unknown field": `{"token":"x","skill_digest":"y","run_id":"z","extra":1}`,
		"trailing":      `{"token":"x"} {}`,
		"not json":      `nope`,
	} {
		req, _ := http.NewRequest("POST", e.srv.URL+"/v1/redeem", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+e.toks[auth.Runner])
		resp, _ := http.DefaultClient.Do(req)
		if resp.StatusCode != 400 {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
		resp.Body.Close()
	}
	big := strings.Repeat("a", 2<<20)
	req, _ := http.NewRequest("POST", e.srv.URL+"/v1/redeem", strings.NewReader(`{"token":"`+big+`"}`))
	req.Header.Set("Authorization", "Bearer "+e.toks[auth.Runner])
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 400 {
		t.Errorf("oversized body: %d", resp.StatusCode)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("responses must not be cacheable")
	}
	resp.Body.Close()
}

func TestSecretStoreEndpoints(t *testing.T) {
	e := newEnv(t)
	defer e.stop()
	if code, _ := e.do(auth.Admin, "PUT", "/v1/secrets/bad%20name", map[string]string{"value_b64": "AAAA"}); code != 400 {
		t.Fatal(code)
	}
	if code, _ := e.do(auth.Admin, "PUT", "/v1/secrets/OK", map[string]string{"value_b64": "not base64!"}); code != 400 {
		t.Fatal(code)
	}
	if code, _ := e.do(auth.Admin, "PUT", "/v1/secrets/OK", map[string]string{"value_b64": ""}); code != 400 {
		t.Fatal("empty value accepted")
	}
	e.putSecret()
	code, out := e.do(auth.Admin, "GET", "/v1/secrets", nil)
	if code != 200 || len(out["secret_names"].([]any)) != 1 || strings.Contains(toJSON(out), secretValue) {
		t.Fatalf("%v", out)
	}
}

func toJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestSkrunProviderEndToEnd(t *testing.T) {
	e := newEnv(t)
	defer e.stop()
	e.putSecret()
	a := e.gate.Auth()
	env := e.gate.SignAuth(a)
	rawEnv, _ := json.Marshal(env)
	_, tok, err := e.cl(auth.Issuer).CreateLease(context.Background(), client.IssueRequest{SignedAuthorization: rawEnv, SecretName: "GITHUB_TOKEN"})
	if err != nil {
		t.Fatal(err)
	}
	p := &client.Provider{Client: e.cl(auth.Runner), SkillDigest: a.ArtifactDigest, RunID: a.RunID, Leases: map[string]string{"GITHUB_TOKEN": tok}}
	got, err := p.GetSecret(context.Background(), "GITHUB_TOKEN")
	if err != nil || got != secretValue {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := p.GetSecret(context.Background(), "GITHUB_TOKEN"); err == nil {
		t.Fatal("single-use lease redeemed twice")
	} else if strings.Contains(err.Error(), secretValue) || strings.Contains(err.Error(), tok) {
		t.Fatal("error leaks material")
	}
	if _, err := p.GetSecret(context.Background(), "NOT_LEASED"); err == nil {
		t.Fatal("secret without lease served (no ambient fallback allowed)")
	}
	// wrong tree digest: the runner computed another digest than the one authorized
	e2 := &client.Provider{Client: e.cl(auth.Runner), SkillDigest: testkit.Digest("9"), RunID: a.RunID, Leases: map[string]string{"GITHUB_TOKEN": tok}}
	if _, err := e2.GetSecret(context.Background(), "GITHUB_TOKEN"); err == nil {
		t.Fatal("served for the wrong digest")
	}
}

func TestClientRefusesPlainHTTPToRemoteHostAndRedirects(t *testing.T) {
	c := &client.Client{BaseURL: "http://vault.example.com", Token: "t"}
	if _, err := c.Redeem(context.Background(), "x", "y", "z", ""); err == nil || !strings.Contains(err.Error(), "plain http") {
		t.Fatalf("%v", err)
	}
	hits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 307) }))
	defer redir.Close()
	hc, _ := client.HTTPClient("", "", "")
	c2 := &client.Client{BaseURL: redir.URL, Token: "t", HTTP: hc}
	if _, err := c2.Redeem(context.Background(), "x", "y", "z", ""); err == nil || hits != 0 {
		t.Fatalf("redirect followed (hits=%d, err=%v)", hits, err)
	}
}

func TestConcurrentRedeemOverHTTPNeverExceedsUses(t *testing.T) {
	e := newEnv(t)
	defer e.stop()
	e.putSecret()
	_, tok := e.goodLease()
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if code, _ := e.redeem(tok, testkit.Digest("a"), "run-1", ""); code == 200 {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d deliveries for a single-use lease", ok)
	}
}
