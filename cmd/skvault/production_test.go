package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skvault/internal/obstub"
	"github.com/domehahn/skvault/internal/testkit"
	"github.com/domehahn/skvault/pkg/client"
	"github.com/domehahn/skvault/pkg/openbao"
)

// prodDeployment is a --production skvault process with every production dependency on loopback: an OpenBao stand-in (KV v2 + Transit),
// a skgate revocation feed, an mTLS CA and certificate-only principals.
type prodDeployment struct {
	t                                   *testing.T
	dir, addr                           string
	gate                                *testkit.Gate
	feed                                *testkit.Feed
	feedSrv                             *httptest.Server
	bao                                 *obstub.Server
	anchorPub                           string
	args                                []string
	proc                                *exec.Cmd
	caPEM                               string
	certs                               map[string][2]string // principal -> cert, key paths
	principalsPath, auditPath, sinkPath string
}

func (d *prodDeployment) p(n string) string { return filepath.Join(d.dir, n) }

func newProd(t *testing.T) *prodDeployment {
	t.Helper()
	d := &prodDeployment{t: t, dir: t.TempDir(), gate: testkit.NewGate(), addr: freeAddr(t), certs: map[string][2]string{}}
	d.bao = obstub.New()
	t.Cleanup(d.bao.Close)
	d.bao.AddAESKey("transit", "skvault-wrap")
	d.anchorPub = hex.EncodeToString(d.bao.AddEd25519Key("transit", "skvault-anchor"))
	d.feed = d.gate.NewFeed("gate-prod")
	d.feed.Token = "feed-reader-token-0123456789"
	d.feedSrv = httptest.NewServer(d.feed)
	t.Cleanup(d.feedSrv.Close)

	ca := testkit.NewCA("skvault-test-ca")
	d.caPEM = d.p("ca.pem")
	if err := ca.WritePEM(d.caPEM); err != nil {
		t.Fatal(err)
	}
	srv := ca.Leaf("skvault", nil, true)
	_ = testkit.WritePEM(srv, d.p("srv.pem"), d.p("srv.key"))
	var ps []map[string]any
	for _, x := range []struct{ name, role string }{{"orchestrator", "issuer"}, {"skrun", "runner"}, {"ops", "admin"}, {"auditor", "auditor"}} {
		id := "spiffe://chain/" + x.name
		c := ca.Leaf(x.name, []string{id}, false)
		cp, kp := d.p(x.name+".pem"), d.p(x.name+".key")
		_ = testkit.WritePEM(c, cp, kp)
		d.certs[x.name] = [2]string{cp, kp}
		ps = append(ps, map[string]any{"name": x.name, "role": x.role, "cert_identity": "uri:" + id})
	}
	raw, _ := json.Marshal(map[string]any{"principals": ps})
	d.principalsPath = d.p("principals.json")
	_ = os.WriteFile(d.principalsPath, raw, 0o600)
	_ = os.WriteFile(d.p("gate.pub"), []byte(hex.EncodeToString(d.gate.Pub)), 0o600)
	_ = os.WriteFile(d.p("bao.token"), []byte(d.bao.Token+"\n"), 0o600)
	_ = os.WriteFile(d.p("feed.token"), []byte(d.feed.Token), 0o600)
	_ = os.WriteFile(d.p("anchor.pub"), []byte(d.anchorPub+"\n"), 0o600)
	d.auditPath, d.sinkPath = filepath.Join(d.p("data"), "audit.jsonl"), d.p("anchors.jsonl")
	d.args = []string{"serve", "--production", "--dir", d.p("data"), "--environment", "prod", "--principals", d.principalsPath, "--gate-keys", d.p("gate.pub"),
		"--listen", d.addr, "--tls-cert", d.p("srv.pem"), "--tls-key", d.p("srv.key"), "--client-ca", d.caPEM,
		"--openbao-addr", d.bao.URL, "--openbao-token-file", d.p("bao.token"), "--secret-backend", "openbao-kv", "--transit-key", "skvault-wrap",
		"--feed-url", d.feedSrv.URL, "--feed-gate-id", "gate-prod", "--feed-token-file", d.p("feed.token"), "--feed-interval", "100ms", "--feed-max-age", "1s",
		"--anchor-file", d.sinkPath, "--anchor-transit-key", "skvault-anchor", "--anchor-interval", "100ms", "--vault-id", "vault-prod-1"}
	return d
}

func (d *prodDeployment) client(principal string) *client.Client {
	d.t.Helper()
	hc, err := client.HTTPClient(d.caPEM, d.certs[principal][0], d.certs[principal][1])
	if err != nil {
		d.t.Fatal(err)
	}
	return &client.Client{BaseURL: "https://" + d.addr, HTTP: hc}
}

func (d *prodDeployment) start() {
	d.t.Helper()
	d.proc = exec.Command(bin, d.args...)
	var stderr strings.Builder
	d.proc.Stderr = &stderr
	if err := d.proc.Start(); err != nil {
		d.t.Fatal(err)
	}
	hc, _ := client.HTTPClient(d.caPEM, d.certs["auditor"][0], d.certs["auditor"][1])
	for i := 0; i < 100; i++ {
		if r, err := hc.Get("https://" + d.addr + "/healthz"); err == nil {
			r.Body.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	d.t.Fatalf("production server did not come up: %s", stderr.String())
}

func (d *prodDeployment) stop() {
	if d.proc != nil && d.proc.Process != nil {
		_ = d.proc.Process.Signal(os.Interrupt)
		_ = d.proc.Wait()
	}
}

func (d *prodDeployment) leaseRevoked(id string) bool {
	hc, _ := client.HTTPClient(d.caPEM, d.certs["auditor"][0], d.certs["auditor"][1])
	r, err := hc.Get("https://" + d.addr + "/v1/leases/" + id)
	if err != nil {
		return false
	}
	defer r.Body.Close()
	var l struct{ Revoked bool }
	_ = json.NewDecoder(r.Body).Decode(&l)
	return l.Revoked
}

func TestProductionDeploymentEndToEnd(t *testing.T) {
	d := newProd(t)
	d.start()
	defer d.stop()
	ctx := context.Background()
	if err := d.client("ops").PutSecret(ctx, "GITHUB_TOKEN", []byte("ghp_PRODUCTION_SECRET_77")); err != nil {
		t.Fatal(err)
	}
	// the secret lives in OpenBao KV as a Transit envelope, not on the vault's disk
	rec := d.bao.RawKV("secret", "skvault/prod/GITHUB_TOKEN")
	if !strings.HasPrefix(rec["wrapped_key"], "vault:v1:") || strings.Contains(fmt.Sprint(rec), "PRODUCTION_SECRET") {
		t.Fatalf("kv record: %v", rec)
	}
	if _, err := os.Stat(filepath.Join(d.p("data"), "secrets.json")); err == nil {
		t.Fatal("a local secret file exists in production")
	}

	issue := func(authID, runID string) (string, string, error) {
		a := d.gate.Auth()
		a.Environment, a.AuthorizationID, a.RunID = "prod", authID, runID
		raw, _ := json.Marshal(d.gate.SignAuth(a))
		l, tok, err := d.client("orchestrator").CreateLease(ctx, client.IssueRequest{SignedAuthorization: raw, SecretName: "GITHUB_TOKEN"})
		return l.LeaseID, tok, err
	}
	_, tok, err := issue("auth-1", "run-1")
	if err != nil {
		t.Fatal(err)
	}
	// skrun's provider with only its client certificate
	prov := &client.Provider{Client: d.client("skrun"), SkillDigest: testkit.Digest("a"), RunID: "run-1", Leases: map[string]string{"GITHUB_TOKEN": tok}}
	if v, err := prov.GetSecret(ctx, "GITHUB_TOKEN"); err != nil || v != "ghp_PRODUCTION_SECRET_77" {
		t.Fatalf("%q %v", v, err)
	}
	// the wrong certificate principal cannot redeem
	id2, tok2, err := issue("auth-2", "run-2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.client("orchestrator").Redeem(ctx, tok2, testkit.Digest("a"), "run-2", ""); err == nil {
		t.Fatal("issuer certificate redeemed")
	}
	// skgate revokes the artifact while lease 2 is outstanding: the feed revokes it within an interval
	d.feed.Revoke(testkit.Digest("a"), "", "")
	deadline := time.Now().Add(5 * time.Second)
	for !d.leaseRevoked(id2) {
		if time.Now().After(deadline) {
			t.Fatal("lease not revoked after the skgate revocation")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := d.client("skrun").Redeem(ctx, tok2, testkit.Digest("a"), "run-2", ""); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("redeem after revocation: %v", err)
	}
	if _, _, err := issue("auth-3", "run-3"); err == nil {
		t.Fatal("lease issued for a revoked artifact")
	}
	// skgate goes away: beyond the max age every redeem and issue fails closed with a retryable 503
	b := d.gate.Auth()
	b.ArtifactDigest, b.RuntimePolicy.ArtifactDigest, b.AuthorizationID, b.RunID = testkit.Digest("b"), testkit.Digest("b"), "auth-4", "run-4"
	raw, _ := json.Marshal(d.gate.SignAuth(b))
	_, tok4, err := d.client("orchestrator").CreateLease(ctx, client.IssueRequest{SignedAuthorization: raw, SecretName: "GITHUB_TOKEN"})
	if err != nil {
		t.Fatal(err)
	}
	d.feed.Configure(func(fd *testkit.Feed) { fd.Down = true })
	time.Sleep(1500 * time.Millisecond)
	_, err = d.client("skrun").Redeem(ctx, tok4, testkit.Digest("b"), "run-4", "")
	if e, ok := err.(*client.Error); !ok || e.Status != 503 || e.Reason != "revocation_state_unknown" {
		t.Fatalf("stale feed: %v", err)
	}
	d.feed.Configure(func(fd *testkit.Feed) { fd.Down = false })
	deadline = time.Now().Add(5 * time.Second)
	for {
		if _, err = d.client("skrun").Redeem(ctx, tok4, testkit.Digest("b"), "run-4", ""); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("redeem after the feed came back: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	d.stop()

	// the anchors verify against the audit log with the pinned Transit public key, as production anchors
	o, e, code := sh(t, "", nil, "audit", "verify", "--file", d.auditPath, "--anchors", d.sinkPath, "--anchor-key", d.p("anchor.pub"), "--vault-id", "vault-prod-1", "--require-production")
	if code != 0 {
		t.Fatalf("anchor verify: %s %s", o, e)
	}
	// truncating the tail of the audit log is detected by the anchors, and the server refuses to start on it
	raw2, _ := os.ReadFile(d.auditPath)
	ls := strings.SplitAfter(string(raw2), "\n")
	_ = os.WriteFile(d.auditPath, []byte(strings.Join(ls[:len(ls)-4], "")), 0o600)
	if _, _, code := sh(t, "", nil, "audit", "verify", "--file", d.auditPath); code != 0 {
		t.Fatal("the truncated chain should still be self-consistent")
	}
	if o, _, code := sh(t, "", nil, "audit", "verify", "--file", d.auditPath, "--anchors", d.sinkPath, "--anchor-key", d.p("anchor.pub")); code == 0 {
		t.Fatalf("truncation not detected: %s", o)
	}
	if _, e, code := sh(t, "", nil, d.args...); code == 0 || !strings.Contains(e, "anchor") {
		t.Fatalf("server started on a truncated audit log: %s", e)
	}
}

func TestProductionRefusesDevelopmentConfigurations(t *testing.T) {
	d := newProd(t)
	// the complete configuration is accepted (checked by starting it)
	d.start()
	d.stop()
	replace := func(flag, val string) []string {
		out := append([]string{}, d.args...)
		for i := range out {
			if out[i] == flag {
				out[i+1] = val
			}
		}
		return out
	}
	drop := func(flags ...string) []string {
		var out []string
		for i := 0; i < len(d.args); i++ {
			skip := false
			for _, f := range flags {
				if d.args[i] == f {
					skip = true
				}
			}
			if skip {
				i++
				continue
			}
			out = append(out, d.args[i])
		}
		return out
	}
	key := filepath.Join(d.dir, "master.key")
	if _, e, code := sh(t, "", nil, "keygen", "master", "--out", key); code != 0 {
		t.Fatal(e)
	}
	akey := filepath.Join(d.dir, "anchor.key")
	if _, e, code := sh(t, "", nil, "keygen", "anchor", "--out", akey); code != 0 {
		t.Fatal(e)
	}
	bearerPrincipals := filepath.Join(d.dir, "bearer.json")
	_, p := principalFor(t, "skrun", "runner")
	raw, _ := json.Marshal(map[string]any{"principals": []any{p}})
	_ = os.WriteFile(bearerPrincipals, raw, 0o600)
	cases := map[string][]string{
		"in-memory master key":           append(drop("--transit-key"), "--master-key-file", key),
		"in-memory master key, file":     append(drop("--transit-key", "--secret-backend"), "--secret-backend", "file", "--master-key-file", key),
		"file secret backend":            replace("--secret-backend", "file"),
		"no client CA":                   drop("--client-ca"),
		"no TLS":                         drop("--tls-cert", "--tls-key", "--client-ca"),
		"no revocation feed":             drop("--feed-url", "--feed-gate-id"),
		"no anchors":                     drop("--anchor-file", "--anchor-transit-key"),
		"file anchor key":                append(drop("--anchor-transit-key"), "--anchor-key-file", akey),
		"bearer-only principals":         replace("--principals", bearerPrincipals),
		"feed of another gate":           replace("--feed-gate-id", "gate-other"),
		"openbao over plain remote http": replace("--openbao-addr", "http://bao.example:8200"),
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(bin, args...)
			var stderr strings.Builder
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatalf("exited 0: %s", stderr.String())
				}
				if strings.HasPrefix(name, "in-memory master key") && !strings.Contains(stderr.String(), "no in-memory master key") {
					t.Fatalf("refused for another reason: %s", stderr.String())
				}
			case <-time.After(3 * time.Second):
				// it is serving: that is only acceptable if it fails closed (another gate never syncs)
				err := d.tryIssue()
				_ = cmd.Process.Signal(os.Interrupt)
				<-done
				if name != "feed of another gate" {
					t.Fatalf("started: %s", stderr.String())
				}
				if e, ok := err.(*client.Error); !ok || e.Status != 503 {
					t.Fatalf("a feed of another gate must leave the state unknown (503): %v", err)
				}
			}
		})
	}
	// a feed served by a non-production gate is refused at every sync: the vault serves but fails closed
	d.feed.Configure(func(fd *testkit.Feed) { fd.NonProduction = true })
	d.start()
	defer d.stop()
	if e, ok := d.tryIssue().(*client.Error); !ok || e.Status != 503 {
		t.Fatalf("non-production feed: %v", e)
	}
}

// tryIssue asks for a lease; with an unknown revocation state the answer is 503 before the secret is even looked up.
func (d *prodDeployment) tryIssue() error {
	raw, _ := json.Marshal(d.gate.SignAuth(d.gate.Auth()))
	_, _, err := d.client("orchestrator").CreateLease(context.Background(), client.IssueRequest{SignedAuthorization: raw, SecretName: "GITHUB_TOKEN"})
	return err
}

// TestProductionDeploymentAgainstRealOpenBao runs the production binary against a real OpenBao (opt-in: SKVAULT_TEST_OPENBAO_ADDR and
// SKVAULT_TEST_OPENBAO_TOKEN): KV v2 secret backend, Transit-wrapped data keys and Transit-signed audit anchors.
func TestProductionDeploymentAgainstRealOpenBao(t *testing.T) {
	r := obstub.RealFromEnv(t)
	d := newProd(t)
	oc, err := openbao.New(openbao.Config{Addr: r.Addr, Token: r.Token})
	if err != nil {
		t.Fatal(err)
	}
	sg, err := openbao.NewTransitSigner(context.Background(), oc, "transit", r.SignKey)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(d.p("anchor.pub"), []byte(hex.EncodeToString(sg.Public())+"\n"), 0o600)
	_ = os.WriteFile(d.p("bao.token"), []byte(r.Token), 0o600)
	for i := range d.args {
		switch d.args[i] {
		case "--openbao-addr":
			d.args[i+1] = r.Addr
		case "--transit-key":
			d.args[i+1] = r.WrapKey
		case "--anchor-transit-key":
			d.args[i+1] = r.SignKey
		}
	}
	d.args = append(d.args, "--kv-prefix", r.KVPrefix)
	d.start()
	defer d.stop()
	ctx := context.Background()
	if err := d.client("ops").PutSecret(ctx, "GITHUB_TOKEN", []byte("ghp_REAL_OPENBAO_PROD")); err != nil {
		t.Fatal(err)
	}
	stored, err := oc.KVGet(ctx, "secret", r.KVPrefix+"/GITHUB_TOKEN")
	if err != nil || !strings.HasPrefix(stored["wrapped_key"], "vault:v1:") || strings.Contains(fmt.Sprint(stored), "REAL_OPENBAO_PROD") {
		t.Fatalf("record in real KV: %v %v", stored, err)
	}
	a := d.gate.Auth()
	raw, _ := json.Marshal(d.gate.SignAuth(a))
	l, tok, err := d.client("orchestrator").CreateLease(ctx, client.IssueRequest{SignedAuthorization: raw, SecretName: "GITHUB_TOKEN"})
	if err != nil {
		t.Fatal(err)
	}
	prov := &client.Provider{Client: d.client("skrun"), SkillDigest: a.ArtifactDigest, RunID: a.RunID, Leases: map[string]string{"GITHUB_TOKEN": tok}}
	if v, err := prov.GetSecret(ctx, "GITHUB_TOKEN"); err != nil || v != "ghp_REAL_OPENBAO_PROD" {
		t.Fatalf("%q %v", v, err)
	}
	_ = l
	time.Sleep(300 * time.Millisecond)
	d.stop()
	if o, e, code := sh(t, "", nil, "audit", "verify", "--file", d.auditPath, "--anchors", d.sinkPath, "--anchor-key", d.p("anchor.pub"), "--require-production"); code != 0 {
		t.Fatalf("anchors signed by real Transit: %s %s", o, e)
	}
}
