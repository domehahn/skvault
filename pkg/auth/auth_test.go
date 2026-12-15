package auth_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skvault/pkg/auth"
)

func reg(t *testing.T, ps ...auth.Principal) *auth.Registry {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"principals": ps})
	r, err := auth.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func req(h string) *http.Request {
	r, _ := http.NewRequest("GET", "http://x", nil)
	if h != "" {
		r.Header.Set("Authorization", h)
	}
	return r
}

func TestAuthenticateAndRoles(t *testing.T) {
	ta, pa, _ := auth.NewToken("a", auth.Issuer)
	tb, pb, _ := auth.NewToken("b", auth.Runner)
	r := reg(t, pa, pb)
	if p := r.Authenticate(req("Bearer " + ta)); p == nil || p.Name != "a" || !p.Has(auth.CanIssue) || p.Has(auth.CanRedeem) {
		t.Fatalf("%+v", p)
	}
	if p := r.Authenticate(req("Bearer " + tb)); p == nil || p.Name != "b" || !p.Has(auth.CanRedeem) {
		t.Fatalf("%+v", p)
	}
	for _, bad := range []string{"", "Bearer ", "Bearer nope", "bearer " + ta, ta, "Basic " + ta, "Bearer " + ta + "x", "Bearer  " + ta} {
		if r.Authenticate(req(bad)) != nil {
			t.Errorf("%q authenticated", bad)
		}
	}
}

func TestAdminCannotRedeem(t *testing.T) {
	_, p, _ := auth.NewToken("root", auth.Admin)
	r := reg(t, p)
	_ = r
	adm := &auth.Principal{Role: auth.Admin}
	if adm.Has(auth.CanRedeem) || adm.Has(auth.CanIssue) {
		t.Fatal("admin must not be able to redeem or issue")
	}
	if !adm.Has(auth.CanStore) || !adm.Has(auth.CanRevoke) || !adm.Has(auth.CanAudit) {
		t.Fatal("admin rights")
	}
}

func TestParseRejections(t *testing.T) {
	_, p1, _ := auth.NewToken("a", auth.Issuer)
	_, p2, _ := auth.NewToken("b", auth.Runner)
	dupName, dupTok := p2, p2
	dupName.Name = p1.Name
	dupTok.Name = "c"
	dupTok.TokenSHA256 = p1.TokenSHA256
	bad := p1
	bad.Role = "root"
	short := p1
	short.TokenSHA256 = "abcd"
	noName := p1
	noName.Name = ""
	for name, ps := range map[string][]auth.Principal{
		"duplicate name":           {p1, dupName},
		"one token two principals": {p1, dupTok},
		"unknown role":             {bad},
		"short hash":               {short},
		"no name":                  {noName},
		"none":                     {},
	} {
		raw, _ := json.Marshal(map[string]any{"principals": ps})
		if _, err := auth.Parse(raw); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := auth.Parse([]byte("nope")); err == nil {
		t.Error("garbage accepted")
	}
}

func TestLoadRequiresPrivateFile(t *testing.T) {
	_, p, _ := auth.NewToken("a", auth.Issuer)
	raw, _ := json.Marshal(map[string]any{"principals": []auth.Principal{p}})
	f := filepath.Join(t.TempDir(), "p.json")
	_ = os.WriteFile(f, raw, 0o644)
	if _, err := auth.Load(f); err == nil {
		t.Fatal("group/world readable principals accepted")
	}
	_ = os.Chmod(f, 0o600)
	if _, err := auth.Load(f); err != nil {
		t.Fatal(err)
	}
}

func TestNewToken(t *testing.T) {
	t1, p, err := auth.NewToken("n", auth.Auditor)
	t2, _, _ := auth.NewToken("n", auth.Auditor)
	if err != nil || t1 == t2 || !strings.HasPrefix(t1, "skvp_") || len(p.TokenSHA256) != 64 || strings.Contains(p.TokenSHA256, t1) {
		t.Fatal("token generation")
	}
	if _, _, err := auth.NewToken("", auth.Admin); err == nil {
		t.Fatal("empty name")
	}
	if _, _, err := auth.NewToken("x", "root"); err == nil {
		t.Fatal("bad role")
	}
}
