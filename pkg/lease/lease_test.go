package lease_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/domehahn/skvault/pkg/lease"
)

var (
	dg  = "sha256:" + strings.Repeat("a", 64)
	dg2 = "sha256:" + strings.Repeat("b", 64)
)

func req() lease.IssueRequest {
	return lease.IssueRequest{SecretName: "GITHUB_TOKEN", SkillDigest: dg, AllowedDomain: "api.github.com", AuthorizationID: "auth-1", DecisionID: "dec-1",
		RunID: "run-1", Environment: "prod", IssuedBy: "issuer", TTL: 10 * time.Minute, MaxUses: 2}
}

func TestIssueRedeemAndUseCount(t *testing.T) {
	m := lease.NewMemory()
	l, tok, err := m.Issue(req())
	if err != nil || !strings.HasPrefix(tok, "skv_") || len(tok) != 4+64 || l.TokenHash != "" {
		t.Fatalf("%+v %q %v", l, tok, err)
	}
	for i := 1; i <= 2; i++ {
		got, err := m.Redeem(tok, dg, "run-1", "api.github.com")
		if err != nil || got.UseCount != i {
			t.Fatalf("use %d: %+v %v", i, got, err)
		}
	}
	if _, err := m.Redeem(tok, dg, "run-1", "api.github.com"); !errors.Is(err, lease.ErrExhausted) {
		t.Fatalf("third use: %v", err)
	}
}

func TestEveryBindingIsEnforcedAndNeverAWildcard(t *testing.T) {
	cases := map[string]struct {
		digest, run, domain string
		want                error
	}{
		"other digest":         {dg2, "run-1", "api.github.com", lease.ErrDigestMismatch},
		"empty digest":         {"", "run-1", "api.github.com", lease.ErrDigestMismatch},
		"other run":            {dg, "run-2", "api.github.com", lease.ErrRunMismatch},
		"empty run":            {dg, "", "api.github.com", lease.ErrRunMismatch},
		"other domain":         {dg, "run-1", "evil.example", lease.ErrDomain},
		"empty domain omitted": {dg, "run-1", "", lease.ErrDomain},
	}
	for name, c := range cases {
		m := lease.NewMemory()
		_, tok, _ := m.Issue(req())
		if _, err := m.Redeem(tok, c.digest, c.run, c.domain); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		// a denied attempt must not consume a use
		if l, _ := m.Redeem(tok, dg, "run-1", "api.github.com"); l.UseCount != 1 {
			t.Errorf("%s: denied attempt consumed a use (count %d)", name, l.UseCount)
		}
	}
}

func TestLeaseWithoutDomainAcceptsAnyDomainArgument(t *testing.T) {
	m := lease.NewMemory()
	r := req()
	r.AllowedDomain = ""
	_, tok, _ := m.Issue(r)
	if _, err := m.Redeem(tok, dg, "run-1", ""); err != nil {
		t.Fatal(err)
	}
}

func TestUnknownTokenAndPrefixes(t *testing.T) {
	m := lease.NewMemory()
	_, tok, _ := m.Issue(req())
	for _, bad := range []string{"", "skv_", tok[:len(tok)-1], tok + "0", strings.ToUpper(tok)} {
		if _, err := m.Redeem(bad, dg, "run-1", "api.github.com"); !errors.Is(err, lease.ErrNotFound) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestExpiryAndNotAfterCap(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	m := lease.NewMemory()
	m.Now = func() time.Time { return now }
	r := req()
	r.NotAfter = now.Add(2 * time.Minute) // authorization ends before the requested ttl
	l, tok, err := m.Issue(r)
	if err != nil || !l.ExpiresAt.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("lease outlives its authorization: %+v %v", l, err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := m.Redeem(tok, dg, "run-1", "api.github.com"); !errors.Is(err, lease.ErrExpired) {
		t.Fatalf("%v", err)
	}
	r2 := req()
	r2.AuthorizationID = "auth-2"
	r2.NotAfter = now.Add(-time.Second)
	if _, _, err := m.Issue(r2); !errors.Is(err, lease.ErrInvalid) {
		t.Fatalf("lease for an expired authorization issued: %v", err)
	}
}

func TestIssueValidation(t *testing.T) {
	m := lease.NewMemory()
	for name, mut := range map[string]func(*lease.IssueRequest){
		"no secret":       func(r *lease.IssueRequest) { r.SecretName = "" },
		"no authz":        func(r *lease.IssueRequest) { r.AuthorizationID = "" },
		"no run":          func(r *lease.IssueRequest) { r.RunID = "" },
		"empty digest":    func(r *lease.IssueRequest) { r.SkillDigest = "" },
		"short digest":    func(r *lease.IssueRequest) { r.SkillDigest = "sha256:abc" },
		"upper digest":    func(r *lease.IssueRequest) { r.SkillDigest = "sha256:" + strings.Repeat("A", 64) },
		"zero ttl":        func(r *lease.IssueRequest) { r.TTL = 0 },
		"ttl over cap":    func(r *lease.IssueRequest) { r.TTL = 2 * time.Hour },
		"zero uses":       func(r *lease.IssueRequest) { r.MaxUses = 0 },
		"unlimited uses":  func(r *lease.IssueRequest) { r.MaxUses = -1 },
		"uses over limit": func(r *lease.IssueRequest) { r.MaxUses = 11 },
	} {
		r := req()
		mut(&r)
		if _, _, err := m.Issue(r); !errors.Is(err, lease.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOneLeasePerAuthorizationAndSecret(t *testing.T) {
	m := lease.NewMemory()
	if _, _, err := m.Issue(req()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Issue(req()); !errors.Is(err, lease.ErrDuplicate) {
		t.Fatalf("a second token for the same authorization+secret: %v", err)
	}
	r := req()
	r.SecretName = "OTHER"
	if _, _, err := m.Issue(r); err != nil {
		t.Fatal(err)
	}
}

func TestRevoke(t *testing.T) {
	m := lease.NewMemory()
	l, tok, _ := m.Issue(req())
	if _, err := m.Revoke(l.LeaseID, "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Redeem(tok, dg, "run-1", "api.github.com"); !errors.Is(err, lease.ErrRevoked) {
		t.Fatal(err)
	}
	if _, err := m.Revoke(l.LeaseID, "again"); err != nil {
		t.Fatal("revoking twice must be idempotent")
	}
	if _, err := m.Revoke("lease_nope", ""); !errors.Is(err, lease.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestRevokeByFilter(t *testing.T) {
	m := lease.NewMemory()
	mk := func(authz, run, digest string) string {
		r := req()
		r.AuthorizationID, r.RunID, r.SkillDigest = authz, run, digest
		_, tok, err := m.Issue(r)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	t1 := mk("a1", "r1", dg)
	t2 := mk("a2", "r2", dg)
	t3 := mk("a3", "r3", dg2)
	if _, err := m.RevokeBy(lease.Filter{}, "x"); !errors.Is(err, lease.ErrInvalid) {
		t.Fatal("empty filter must be refused")
	}
	hit, err := m.RevokeBy(lease.Filter{ArtifactDigest: dg}, "skgate revoked artifact")
	if err != nil || len(hit) != 2 {
		t.Fatalf("%v %v", hit, err)
	}
	if _, err := m.Redeem(t1, dg, "r1", "api.github.com"); !errors.Is(err, lease.ErrRevoked) {
		t.Fatal(err)
	}
	if _, err := m.Redeem(t2, dg, "r2", "api.github.com"); !errors.Is(err, lease.ErrRevoked) {
		t.Fatal(err)
	}
	if _, err := m.Redeem(t3, dg2, "r3", "api.github.com"); err != nil {
		t.Fatalf("lease of another artifact revoked: %v", err)
	}
	hit, _ = m.RevokeBy(lease.Filter{ArtifactDigest: dg}, "again")
	if len(hit) != 0 {
		t.Fatal("already revoked leases reported again")
	}
	hit, _ = m.RevokeBy(lease.Filter{AuthorizationID: "a3", RunID: "r-other"}, "x")
	if len(hit) != 0 {
		t.Fatal("filter fields must all match")
	}
}

func TestPersistenceAcrossReopenAndProcessLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "leases.json")
	m1, err := lease.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	// a second opener (another process) must be refused while the first is alive
	if _, err := lease.Open(p); err == nil {
		t.Fatal("two writers on one lease store")
	}
	l, tok, err := m1.Issue(req())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m1.Redeem(tok, dg, "run-1", "api.github.com"); err != nil {
		t.Fatal(err)
	}
	m1.Close()

	m2, err := lease.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	got, ok := m2.Get(l.LeaseID)
	if !ok || got.UseCount != 1 {
		t.Fatalf("state lost across restart: %+v", got)
	}
	// the token printed by the first process validates in the second one (the original defect)
	if _, err := m2.Redeem(tok, dg, "run-1", "api.github.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := m2.Redeem(tok, dg, "run-1", "api.github.com"); !errors.Is(err, lease.ErrExhausted) {
		t.Fatalf("use count must survive restarts: %v", err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), tok) || strings.Contains(string(raw), tok[4:]) {
		t.Fatal("bearer token stored in clear")
	}
}

func TestRevocationSurvivesRestart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l.json")
	m1, _ := lease.Open(p)
	l, tok, _ := m1.Issue(req())
	_, _ = m1.Revoke(l.LeaseID, "x")
	m1.Close()
	m2, _ := lease.Open(p)
	defer m2.Close()
	if _, err := m2.Redeem(tok, dg, "run-1", "api.github.com"); !errors.Is(err, lease.ErrRevoked) {
		t.Fatal(err)
	}
}

func TestOpenRefusesLooseModeAndCorruption(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.json")
	_ = os.WriteFile(p, []byte(`{"version":1,"leases":{}}`), 0o644)
	if _, err := lease.Open(p); err == nil {
		t.Fatal("world-readable lease store accepted")
	}
	p2 := filepath.Join(dir, "b.json")
	_ = os.WriteFile(p2, []byte(`not json`), 0o600)
	if _, err := lease.Open(p2); err == nil {
		t.Fatal("corrupt store accepted")
	}
	p3 := filepath.Join(dir, "c.json")
	_ = os.WriteFile(p3, []byte(`{"version":1,"leases":{"x":{"lease_id":"y","token_hash":"00"}}}`), 0o600)
	if _, err := lease.Open(p3); err == nil {
		t.Fatal("inconsistent record accepted")
	}
}

func TestConcurrentRedeemNeverExceedsMaxUses(t *testing.T) {
	m := lease.NewMemory()
	r := req()
	r.MaxUses = 3
	_, tok, _ := m.Issue(r)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := m.Redeem(tok, dg, "run-1", "api.github.com"); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 3 {
		t.Fatalf("%d successful redemptions for max_uses 3", ok.Load())
	}
}

func TestRefundAndLookupAndList(t *testing.T) {
	m := lease.NewMemory()
	l, tok, _ := m.Issue(req())
	if _, err := m.Redeem(tok, dg, "run-1", "api.github.com"); err != nil {
		t.Fatal(err)
	}
	if err := m.Refund(l.LeaseID); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.Get(l.LeaseID); got.UseCount != 0 {
		t.Fatal("refund")
	}
	if err := m.Refund(l.LeaseID); err == nil {
		t.Fatal("refund below zero")
	}
	if _, ok := m.Lookup(tok); !ok {
		t.Fatal("lookup")
	}
	if _, ok := m.Lookup("skv_x"); ok {
		t.Fatal("lookup of unknown token")
	}
	if len(m.List()) != 1 {
		t.Fatal("list")
	}
}

func TestRedeemCheckedGuardRunsAfterBindingsAndConsumesNothing(t *testing.T) {
	m := lease.NewMemory()
	r := req()
	r.PackageDigest, r.SignerKeyID = dg2, "sha256:"+strings.Repeat("c", 64)
	l, tok, err := m.Issue(r)
	if err != nil || l.PackageDigest != dg2 || l.SignerKeyID == "" {
		t.Fatalf("%+v %v", l, err)
	}
	calls := 0
	block := errors.New("blocked")
	guard := func(got lease.Lease) error { calls++; return block }
	// a binding failure is reported before the guard runs
	if _, err := m.RedeemChecked(tok, dg2, "run-1", "api.github.com", guard); !errors.Is(err, lease.ErrDigestMismatch) || calls != 0 {
		t.Fatalf("%v calls=%d", err, calls)
	}
	if _, err := m.RedeemChecked(tok, dg, "run-1", "api.github.com", guard); !errors.Is(err, block) || calls != 1 {
		t.Fatalf("%v calls=%d", err, calls)
	}
	if got, _ := m.Get(l.LeaseID); got.UseCount != 0 {
		t.Fatal("a guarded refusal consumed a use")
	}
	if _, err := m.RedeemChecked(tok, dg, "run-1", "api.github.com", func(lease.Lease) error { return nil }); err != nil {
		t.Fatal(err)
	}
	// a malformed package digest is refused at issue
	bad := req()
	bad.AuthorizationID, bad.PackageDigest = "auth-x", "sha256:"+strings.Repeat("A", 64)
	if _, _, err := m.Issue(bad); !errors.Is(err, lease.ErrInvalid) {
		t.Fatalf("upper-case package digest: %v", err)
	}
}

func TestRevokeMatching(t *testing.T) {
	p := filepath.Join(t.TempDir(), "leases.json")
	m, err := lease.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	a, _, _ := m.Issue(req())
	r2 := req()
	r2.AuthorizationID, r2.SkillDigest = "auth-2", dg2
	b, _, _ := m.Issue(r2)
	hit, err := m.RevokeMatching(func(l lease.Lease) bool { return l.SkillDigest == dg }, func(l lease.Lease) string { return "feed: " + l.LeaseID })
	if err != nil || len(hit) != 1 || hit[0].LeaseID != a.LeaseID || hit[0].RevokedReason != "feed: "+a.LeaseID {
		t.Fatalf("%+v %v", hit, err)
	}
	if got, _ := m.Get(b.LeaseID); got.Revoked {
		t.Fatal("unmatched lease revoked")
	}
	// idempotent, and persisted
	if hit, _ := m.RevokeMatching(func(lease.Lease) bool { return true }, func(lease.Lease) string { return "all" }); len(hit) != 1 || hit[0].LeaseID != b.LeaseID {
		t.Fatalf("second sweep: %+v", hit)
	}
	m.Close()
	m2, err := lease.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	if got, _ := m2.Get(a.LeaseID); !got.Revoked {
		t.Fatal("revocation not persisted")
	}
}
