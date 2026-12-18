package revocation_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"

	"github.com/domehahn/skvault/internal/testkit"
	"github.com/domehahn/skvault/pkg/audit"
	"github.com/domehahn/skvault/pkg/lease"
	"github.com/domehahn/skvault/pkg/revocation"
)

type fixture struct {
	t       *testing.T
	dir     string
	gate    *testkit.Gate
	feed    *testkit.Feed
	srv     *httptest.Server
	leases  *lease.Manager
	al      *audit.Log
	auditP  string
	w       *revocation.Watcher
	now     time.Time
	options revfeed.Options
}

func newFixture(t *testing.T, production bool) *fixture {
	t.Helper()
	f := &fixture{t: t, dir: t.TempDir(), gate: testkit.NewGate(), now: time.Now()}
	f.feed = f.gate.NewFeed("gate-a")
	f.srv = httptest.NewServer(f.feed)
	t.Cleanup(f.srv.Close)
	f.leases = lease.NewMemory()
	f.auditP = filepath.Join(f.dir, "audit.jsonl")
	var err error
	if f.al, err = audit.Open(f.auditP); err != nil {
		t.Fatal(err)
	}
	f.options = revfeed.Options{PublicKey: f.gate.Pub, GateID: "gate-a", RequireProduction: production}
	f.open()
	return f
}

func (f *fixture) open() {
	f.t.Helper()
	var err error
	f.w, err = revocation.New(revocation.Config{Feed: revfeed.Client{BaseURL: f.srv.URL, HTTPClient: f.srv.Client(), Options: f.options},
		StatePath: filepath.Join(f.dir, "state.json"), MaxAge: time.Minute, Leases: f.leases, Audit: f.al, Now: func() time.Time { return f.now }})
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) lease(digest, pkg, env, tenant, auth string) lease.Lease {
	f.t.Helper()
	l, _, err := f.leases.Issue(lease.IssueRequest{SecretName: "S", SkillDigest: digest, PackageDigest: pkg, SignerKeyID: f.gate.KeyID(), AuthorizationID: auth,
		RunID: "run-" + auth, Environment: env, Tenant: tenant, TTL: time.Hour, MaxUses: 1})
	if err != nil {
		f.t.Fatal(err)
	}
	return l
}

func (f *fixture) revoked(id string) bool {
	l, _ := f.leases.Get(id)
	return l.Revoked
}

func (f *fixture) actions() map[string]int {
	ev, err := audit.Read(f.auditP, 0, 10000)
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[string]int{}
	for _, e := range ev {
		out[e.Action]++
	}
	return out
}

func TestRevocationDuringALeaseRevokesItAndIsAudited(t *testing.T) {
	f := newFixture(t, true)
	a := f.lease(testkit.Digest("a"), "", "prod", "", "auth-a")
	b := f.lease(testkit.Digest("b"), "", "prod", "", "auth-b")
	if err := f.w.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := f.w.Check(a); err != nil {
		t.Fatalf("an unrevoked lease is blocked: %v", err)
	}
	f.feed.Revoke(testkit.Digest("a"), "", "")
	if err := f.w.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !f.revoked(a.LeaseID) || f.revoked(b.LeaseID) {
		t.Fatal("the sweep must revoke exactly the leases of the revoked digest")
	}
	if err := f.w.Check(a); !errors.Is(err, revocation.ErrBlocked) {
		t.Fatalf("check after revocation: %v", err)
	}
	if _, err := f.leases.Redeem("x", a.SkillDigest, a.RunID, ""); err == nil {
		t.Fatal("unknown token")
	}
	acts := f.actions()
	if acts[audit.ActionRevoke] != 1 || acts[audit.ActionFeed] != 1 {
		t.Fatalf("audit: %v", acts)
	}
	// the sweep is idempotent: a second sync revokes nothing new and audits nothing new
	if err := f.w.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if acts2 := f.actions(); acts2[audit.ActionRevoke] != 1 || acts2[audit.ActionFeed] != 1 {
		t.Fatalf("idempotence: %v", acts2)
	}
	// the state is persisted 0600 and survives a restart, but a restarted watcher is not current until it syncs again
	if fi, err := os.Stat(filepath.Join(f.dir, "state.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v", err)
	}
	f.open()
	if err := f.w.Check(b); !errors.Is(err, revocation.ErrUnknown) {
		t.Fatalf("restarted watcher must be unknown until it syncs: %v", err)
	}
	if st := f.w.Status(); st.Head != 1 {
		t.Fatalf("restarted state: %+v", st)
	}
}

func TestPackageDigestQuarantineAndSigningKeyRevocation(t *testing.T) {
	f := newFixture(t, true)
	pkg := testkit.Digest("e")
	a := f.lease(testkit.Digest("a"), pkg, "prod", "", "auth-a")
	b := f.lease(testkit.Digest("b"), "", "prod", "", "auth-b")
	rec := f.feed.Quarantine(pkg, "prod", "")
	if err := f.w.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !f.revoked(a.LeaseID) || f.revoked(b.LeaseID) {
		t.Fatal("a quarantine of the package digest revokes the leases of its tree")
	}
	// lifting the quarantine does not un-revoke a lease, but new checks pass again
	f.feed.Unquarantine(pkg, rec)
	if err := f.w.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := f.w.CheckIdentifiers(testkit.Digest("a"), pkg, "", "prod", ""); err != nil {
		t.Fatalf("after unquarantine: %v", err)
	}
	if !f.revoked(a.LeaseID) {
		t.Fatal("a revoked lease stays revoked")
	}
	// a revoked decision key blocks every lease whose authorization it signed
	f.feed.Revoke("key:"+f.gate.KeyID(), "", "")
	if err := f.w.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !f.revoked(b.LeaseID) {
		t.Fatal("key revocation did not revoke the lease")
	}
}

func TestTenantAndEnvironmentScoping(t *testing.T) {
	f := newFixture(t, true)
	d := testkit.Digest("a")
	t1 := f.lease(d, "", "prod", "t1", "auth-1")
	t2 := f.lease(d, "", "prod", "t2", "auth-2")
	untenanted := f.lease(d, "", "prod", "", "auth-3")
	staging := f.lease(d, "", "staging", "t1", "auth-4")
	f.feed.Revoke(d, "prod", "t2")
	if err := f.w.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	// skgate's rule: a tenant record applies to that tenant only; an untenanted question is answered by every record (fail closed)
	if f.revoked(t1.LeaseID) || !f.revoked(t2.LeaseID) || !f.revoked(untenanted.LeaseID) || f.revoked(staging.LeaseID) {
		t.Fatalf("scoping: t1=%v t2=%v untenanted=%v staging=%v", f.revoked(t1.LeaseID), f.revoked(t2.LeaseID), f.revoked(untenanted.LeaseID), f.revoked(staging.LeaseID))
	}
	// a global record applies to every tenant and environment
	f.feed.Revoke(d, "", "")
	if err := f.w.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !f.revoked(t1.LeaseID) || !f.revoked(staging.LeaseID) {
		t.Fatal("a global revocation must reach every tenant and environment")
	}
}

func TestHostileFeedPagesAreRefusedAndTheStateIsUnchanged(t *testing.T) {
	for name, set := range map[string]func(*testkit.Feed){
		"rollback (replayed page from 0)": func(fd *testkit.Feed) { fd.ReplayFromZero = true },
		"rollback (gate behind, 409)":     func(fd *testkit.Feed) { fd.Behind = true },
		"gap":                             func(fd *testkit.Feed) { fd.SkipFirst = true },
		"fork":                            func(fd *testkit.Feed) { fd.Fork = true },
		"forged signature":                func(fd *testkit.Feed) { fd.ForgeKey = true },
		"another gate":                    func(fd *testkit.Feed) { fd.OtherGate = true },
		"non-production gate":             func(fd *testkit.Feed) { fd.NonProduction = true },
		"unavailable":                     func(fd *testkit.Feed) { fd.Down = true },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, true)
			f.feed.Revoke(testkit.Digest("1"), "", "")
			f.feed.Revoke(testkit.Digest("2"), "", "")
			if err := f.w.Sync(context.Background()); err != nil {
				t.Fatal(err)
			}
			before := f.w.Status()
			stateBefore, _ := os.ReadFile(filepath.Join(f.dir, "state.json"))
			l := f.lease(testkit.Digest("3"), "", "prod", "", "auth-3")
			f.feed.Revoke(testkit.Digest("3"), "", "")
			f.feed.Configure(set)
			if err := f.w.Sync(context.Background()); err == nil {
				t.Fatal("hostile page accepted")
			}
			after := f.w.Status()
			stateAfter, _ := os.ReadFile(filepath.Join(f.dir, "state.json"))
			if after.Head != before.Head || after.HeadHash != before.HeadHash || after.Records != before.Records || string(stateAfter) != string(stateBefore) {
				t.Fatalf("state changed: %+v -> %+v", before, after)
			}
			if f.revoked(l.LeaseID) {
				t.Fatal("a lease was revoked from an unverified page")
			}
			if after.LastError == "" || f.actions()[audit.ActionFeedRefused] != 1 {
				t.Fatalf("refusal not recorded: %+v %v", after, f.actions())
			}
			// a second identical refusal is not audited again
			_ = f.w.Sync(context.Background())
			if f.actions()[audit.ActionFeedRefused] != 1 {
				t.Fatal("refusal audited twice")
			}
			// once the state goes stale every check fails closed
			f.now = f.now.Add(2 * time.Minute)
			if err := f.w.Check(l); !errors.Is(err, revocation.ErrUnknown) {
				t.Fatalf("stale state: %v", err)
			}
		})
	}
}

func TestStaleStateFailsClosed(t *testing.T) {
	f := newFixture(t, true)
	l := f.lease(testkit.Digest("a"), "", "prod", "", "auth-a")
	if err := f.w.Check(l); !errors.Is(err, revocation.ErrUnknown) {
		t.Fatalf("never synced: %v", err)
	}
	if err := f.w.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := f.w.Check(l); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(59 * time.Second)
	if err := f.w.Check(l); err != nil {
		t.Fatalf("within max age: %v", err)
	}
	f.now = f.now.Add(2 * time.Second)
	if err := f.w.Check(l); !errors.Is(err, revocation.ErrUnknown) {
		t.Fatalf("beyond max age: %v", err)
	}
	if err := f.w.CheckIdentifiers(l.SkillDigest, "", "", "prod", ""); !errors.Is(err, revocation.ErrUnknown) {
		t.Fatalf("issue-time check beyond max age: %v", err)
	}
	if st := f.w.Status(); st.Current {
		t.Fatal("status reports a stale state as current")
	}
}

func TestConfigRefusals(t *testing.T) {
	f := newFixture(t, true)
	if _, err := revocation.New(revocation.Config{}); err == nil {
		t.Fatal("empty config")
	}
	if _, err := revocation.New(revocation.Config{Feed: revfeed.Client{}, StatePath: "x", Leases: f.leases, Audit: f.al, MaxAge: 2 * time.Hour}); err == nil {
		t.Fatal("max age above the bound accepted")
	}
	p := filepath.Join(f.dir, "loose.json")
	_ = os.WriteFile(p, []byte(`{}`), 0o644)
	if _, err := revocation.New(revocation.Config{Feed: revfeed.Client{}, StatePath: p, Leases: f.leases, Audit: f.al}); err == nil || !strings.Contains(err.Error(), "group or others") {
		t.Fatalf("world-readable state accepted: %v", err)
	}
}
