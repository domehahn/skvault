package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skvault/internal/testkit"
	"github.com/domehahn/skvault/pkg/client"
)

var bin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "skvault-bin")
	if err != nil {
		panic(err)
	}
	bin = filepath.Join(dir, "skvault")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func sh(t *testing.T, stdin string, env []string, args ...string) (string, string, int) {
	t.Helper()
	c := exec.Command(bin, args...)
	c.Env = append(os.Environ(), env...)
	c.Stdin = strings.NewReader(stdin)
	var o, e bytes.Buffer
	c.Stdout, c.Stderr = &o, &e
	err := c.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return o.String(), e.String(), code
}

type deployment struct {
	t                *testing.T
	dir, addr        string
	gate             *testkit.Gate
	issuer, runner   string
	admin, revoker   string
	proc             *exec.Cmd
	principalsPath   string
	gateKeyPath, key string
}

func freeAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func principalFor(t *testing.T, name, role string) (string, map[string]any) {
	out, _, code := sh(t, "", nil, "principal", "new", "--name", name, "--role", role)
	if code != 0 {
		t.Fatal(out)
	}
	var v struct {
		Token     string
		Principal map[string]any
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatal(err)
	}
	return v.Token, v.Principal
}

func newDeployment(t *testing.T) *deployment {
	t.Helper()
	d := &deployment{t: t, dir: t.TempDir(), gate: testkit.NewGate(), addr: freeAddr(t)}
	var ps []map[string]any
	for _, r := range []struct {
		name, role string
		dst        *string
	}{{"orchestrator", "issuer", &d.issuer}, {"skrun", "runner", &d.runner}, {"ops", "admin", &d.admin}, {"skgate-hook", "revoker", &d.revoker}} {
		tok, p := principalFor(t, r.name, r.role)
		*r.dst = tok
		ps = append(ps, p)
	}
	raw, _ := json.Marshal(map[string]any{"principals": ps})
	d.principalsPath = filepath.Join(d.dir, "principals.json")
	if err := os.WriteFile(d.principalsPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	d.gateKeyPath = filepath.Join(d.dir, "gate.pub")
	_ = os.WriteFile(d.gateKeyPath, []byte(hex.EncodeToString(d.gate.Pub)), 0o600)
	d.key = filepath.Join(d.dir, "master.key")
	if _, e, code := sh(t, "", nil, "keygen", "master", "--out", d.key); code != 0 {
		t.Fatal(e)
	}
	return d
}

func (d *deployment) start() {
	d.t.Helper()
	d.proc = exec.Command(bin, "serve", "--dir", filepath.Join(d.dir, "data"), "--environment", "prod", "--principals", d.principalsPath,
		"--gate-keys", d.gateKeyPath, "--master-key-file", d.key, "--listen", d.addr)
	if err := d.proc.Start(); err != nil {
		d.t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if r, err := http.Get("http://" + d.addr + "/healthz"); err == nil {
			r.Body.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	d.t.Fatal("server did not come up")
}

func (d *deployment) stop() {
	_ = d.proc.Process.Signal(os.Interrupt)
	_ = d.proc.Wait()
}

func (d *deployment) url() string { return "http://" + d.addr }

func TestSeparateProcessesIssueAndRedeemAndSurviveRestart(t *testing.T) {
	d := newDeployment(t)
	d.start()
	defer func() { d.stop() }()
	adminEnv := []string{"SKV_ADMIN=" + d.admin}
	if _, e, code := sh(t, "ghp_SUPERSECRET_VALUE_42\n", adminEnv, "secret", "put", "--server", d.url(), "--token-env", "SKV_ADMIN", "--name", "GITHUB_TOKEN"); code != 0 {
		t.Fatal(e)
	}
	a := d.gate.Auth()
	env := d.gate.SignAuth(a)
	raw, _ := json.Marshal(map[string]any{"authorization_id": a.AuthorizationID, "signed_authorization": env})
	af := filepath.Join(d.dir, "authz.json")
	_ = os.WriteFile(af, raw, 0o600)

	// process A: the CLI creates the lease and exits
	out, e, code := sh(t, "", []string{"SKV_ISSUER=" + d.issuer}, "lease", "create", "--server", d.url(), "--token-env", "SKV_ISSUER", "--authorization", af, "--secret", "GITHUB_TOKEN")
	if code != 0 {
		t.Fatal(e)
	}
	var created struct {
		Lease struct {
			LeaseID string `json:"lease_id"`
		}
		Token string
	}
	if err := json.Unmarshal([]byte(out), &created); err != nil || !strings.HasPrefix(created.Token, "skv_") {
		t.Fatalf("%v %s", err, out)
	}

	// the server restarts (new process, same data dir)
	d.stop()
	d.start()

	// process B: the runner redeems the token the CLI printed, in a different process
	hc, _ := client.HTTPClient("", "", "")
	prov := &client.Provider{Client: &client.Client{BaseURL: d.url(), Token: d.runner, HTTP: hc}, SkillDigest: a.ArtifactDigest, RunID: a.RunID, Leases: map[string]string{"GITHUB_TOKEN": created.Token}}
	got, err := prov.GetSecret(context.Background(), "GITHUB_TOKEN")
	if err != nil || got != "ghp_SUPERSECRET_VALUE_42" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := prov.GetSecret(context.Background(), "GITHUB_TOKEN"); err == nil {
		t.Fatal("single-use lease usable twice across processes")
	}

	// the audit chain written by both server processes verifies offline
	d.stop()
	ap := filepath.Join(d.dir, "data", "audit.jsonl")
	o, e, code := sh(t, "", nil, "audit", "verify", "--file", ap)
	if code == 0 && !strings.Contains(o, "ok: 4 events") { // SECRET_PUT, ISSUE, ACCESS, DENIED
		t.Fatalf("unexpected audit content: %s", o)
	}
	if code != 0 {
		t.Fatalf("audit verify failed: %s", e)
	}
	// and a tampered one does not
	b, _ := os.ReadFile(ap)
	_ = os.WriteFile(ap, []byte(strings.Replace(string(b), "ACCESS", "DENIED", 1)), 0o600)
	if _, _, code := sh(t, "", nil, "audit", "verify", "--file", ap); code == 0 {
		t.Fatal("tampered audit log verified")
	}
	// the server refuses to start on a tampered log
	d.proc = exec.Command(bin, "serve", "--dir", filepath.Join(d.dir, "data"), "--environment", "prod", "--principals", d.principalsPath, "--gate-keys", d.gateKeyPath, "--master-key-file", d.key, "--listen", d.addr)
	if err := d.proc.Run(); err == nil {
		t.Fatal("server started on a tampered audit log")
	}
	d.proc = exec.Command("true")
	_ = d.proc.Run()
}

func TestServeRefusals(t *testing.T) {
	d := newDeployment(t)
	base := []string{"serve", "--dir", filepath.Join(d.dir, "data"), "--environment", "prod", "--principals", d.principalsPath, "--gate-keys", d.gateKeyPath}
	cases := map[string][]string{
		"plain http on a non-loopback address": append(append([]string{}, base...), "--master-key-file", d.key, "--listen", "0.0.0.0:0"),
		"no master key":                        append(append([]string{}, base...), "--listen", "127.0.0.1:0"),
		"both key sources":                     append(append([]string{}, base...), "--master-key-file", d.key, "--passphrase-env", "X", "--listen", "127.0.0.1:0"),
		"tls cert without key":                 append(append([]string{}, base...), "--master-key-file", d.key, "--tls-cert", "x"),
		"client ca without tls":                append(append([]string{}, base...), "--master-key-file", d.key, "--client-ca", "x"),
		"missing environment":                  {"serve", "--dir", d.dir, "--principals", d.principalsPath, "--gate-keys", d.gateKeyPath, "--master-key-file", d.key},
	}
	for name, args := range cases {
		if _, e, code := sh(t, "", nil, args...); code == 0 {
			t.Errorf("%s: started (%s)", name, e)
		}
	}
	// group-readable master key and principals are refused
	loose := filepath.Join(d.dir, "loose.key")
	_ = os.WriteFile(loose, []byte(strings.Repeat("ab", 32)), 0o644)
	if _, _, code := sh(t, "", nil, append(append([]string{}, base...), "--master-key-file", loose, "--listen", "127.0.0.1:0")...); code == 0 {
		t.Error("world-readable master key accepted")
	}
	_ = os.Chmod(d.principalsPath, 0o644)
	if _, _, code := sh(t, "", nil, append(append([]string{}, base...), "--master-key-file", d.key, "--listen", "127.0.0.1:0")...); code == 0 {
		t.Error("world-readable principals file accepted")
	}
}

func TestRemovedAndMisuse(t *testing.T) {
	if _, e, code := sh(t, "", nil, "encrypt", "--passphrase", "x", "--secret", "y"); code == 0 || !strings.Contains(e, "removed") {
		t.Errorf("encrypt must be refused: %s", e)
	}
	if _, _, code := sh(t, "", nil, "lease", "create", "--secret", "A", "--skill", "sha256:x"); code == 0 {
		t.Error("old in-process lease create must not work")
	}
	if _, _, code := sh(t, "", nil); code == 0 {
		t.Error("no args")
	}
	if _, _, code := sh(t, "", nil, "bogus"); code == 0 {
		t.Error("bogus")
	}
	if o, _, code := sh(t, "", nil, "version"); code != 0 || !strings.Contains(o, version) {
		t.Error("version")
	}
	if _, _, code := sh(t, "", nil, "principal", "new", "--name", "x", "--role", "root"); code == 0 {
		t.Error("unknown role accepted")
	}
	// client commands refuse to run without a token and never take it from a flag
	if _, _, code := sh(t, "", nil, "secret", "put", "--server", "http://127.0.0.1:1", "--token-env", "SKV_UNSET", "--name", "A"); code == 0 {
		t.Error("empty token accepted")
	}
	if _, _, code := sh(t, "", nil, "secret", "put", "--server", "http://127.0.0.1:1", "--token", "abc", "--name", "A"); code == 0 {
		t.Error("--token flag must not exist")
	}
	// keygen never overwrites
	k := filepath.Join(t.TempDir(), "k")
	if _, _, code := sh(t, "", nil, "keygen", "master", "--out", k); code != 0 {
		t.Fatal("keygen")
	}
	if fi, _ := os.Stat(k); fi.Mode().Perm() != 0o600 {
		t.Error("key mode")
	}
	if _, _, code := sh(t, "", nil, "keygen", "master", "--out", k); code == 0 {
		t.Error("keygen overwrote an existing key")
	}
}

func TestAuditVerifyHeadPin(t *testing.T) {
	d := newDeployment(t)
	d.start()
	defer d.stop()
	if _, e, code := sh(t, "v1", []string{"SKV_ADMIN=" + d.admin}, "secret", "put", "--server", d.url(), "--token-env", "SKV_ADMIN", "--name", "A"); code != 0 {
		t.Fatal(e)
	}
	d.stop()
	ap := filepath.Join(d.dir, "data", "audit.jsonl")
	o, _, _ := sh(t, "", nil, "audit", "verify", "--file", ap)
	fields := strings.Fields(o) // ok: 1 events, head <hash>
	head := fields[len(fields)-1]
	if _, _, code := sh(t, "", nil, "audit", "verify", "--file", ap, "--head-seq", "1", "--head-hash", head); code != 0 {
		t.Fatal("pinned head refused")
	}
	if _, _, code := sh(t, "", nil, "audit", "verify", "--file", ap, "--head-seq", "2", "--head-hash", head); code == 0 {
		t.Fatal("wrong pinned head accepted")
	}
	if _, _, code := sh(t, "", nil, "audit", "verify", "--file", ap, "--head-seq", "1"); code == 0 {
		t.Fatal("half a pin accepted")
	}
	d.proc = exec.Command("true")
	_ = d.proc.Run()
}
