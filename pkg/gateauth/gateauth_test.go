package gateauth_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skvault/internal/testkit"
	"github.com/domehahn/skvault/pkg/gateauth"
)

func TestValidAuthorizationVerifies(t *testing.T) {
	g := testkit.NewGate()
	a := g.Auth()
	got, err := g.KeySet().Verify(g.SignAuth(a), time.Now())
	if err != nil || got.AuthorizationID != "auth-1" || !got.AllowsSecret("GITHUB_TOKEN") || got.AllowsSecret("OTHER") {
		t.Fatalf("%+v %v", got, err)
	}
	if got.Expires().IsZero() {
		t.Fatal("expiry not parsed")
	}
}

func TestSignatureFailures(t *testing.T) {
	g, other := testkit.NewGate(), testkit.NewGate()
	ks := g.KeySet()
	now := time.Now()
	env := g.SignAuth(g.Auth())

	// signed by a key that is not pinned
	if _, err := ks.Verify(other.SignAuth(other.Auth()), now); err == nil {
		t.Error("untrusted signer accepted")
	}
	// payload swapped after signing
	swapped := env
	a2 := g.Auth()
	a2.RunID = "run-evil"
	raw, _ := json.Marshal(a2)
	swapped.Payload = base64.StdEncoding.EncodeToString(raw)
	if _, err := ks.Verify(swapped, now); err == nil {
		t.Error("modified payload accepted")
	}
	// payload type is part of the signature
	wt := g.Sign("application/vnd.skgate.consumption.v1+json", g.Auth())
	wt.PayloadType = gateauth.PayloadType
	if _, err := ks.Verify(wt, now); err == nil {
		t.Error("signature for another payload type accepted")
	}
	// correctly signed for the authorization type, then relabelled in the envelope
	rl := env
	rl.PayloadType = "application/vnd.skgate.consumption.v1+json"
	if _, err := ks.Verify(rl, now); err == nil {
		t.Error("relabelled envelope payloadType accepted")
	}
	if _, err := ks.Verify(g.Sign("application/vnd.skgate.consumption.v1+json", g.Auth()), now); err == nil {
		t.Error("wrong payload type accepted")
	}
	// no signature / garbage signature / non-canonical base64
	none := env
	none.Signatures = nil
	if _, err := ks.Verify(none, now); err == nil {
		t.Error("unsigned accepted")
	}
	bad := env
	bad.Signatures = []gateauth.Signature{{Sig: "AAAA"}}
	if _, err := ks.Verify(bad, now); err == nil {
		t.Error("garbage signature accepted")
	}
	nc := env
	nc.Payload = env.Payload + "\n"
	if _, err := ks.Verify(nc, now); err == nil {
		t.Error("non-canonical base64 accepted")
	}
}

func TestPayloadStrictness(t *testing.T) {
	g := testkit.NewGate()
	ks := g.KeySet()
	raw, _ := json.Marshal(g.Auth())

	dup := strings.Replace(string(raw), `"run_id":"run-1"`, `"run_id":"run-1","run_id":"run-2"`, 1)
	if _, err := ks.Verify(g.SignRaw(gateauth.PayloadType, []byte(dup)), time.Now()); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate member accepted: %v", err)
	}
	unk := strings.Replace(string(raw), `{`, `{"extra":1,`, 1)
	if _, err := ks.Verify(g.SignRaw(gateauth.PayloadType, []byte(unk)), time.Now()); err == nil {
		t.Error("unknown member accepted")
	}
	if _, err := ks.Verify(g.SignRaw(gateauth.PayloadType, append(raw, []byte(` {}`)...)), time.Now()); err == nil {
		t.Error("trailing data accepted")
	}
}

func TestSemanticChecks(t *testing.T) {
	g := testkit.NewGate()
	ks := g.KeySet()
	now := time.Now().UTC()
	for name, mut := range map[string]func(*gateauth.Authorization){
		"expired": func(a *gateauth.Authorization) {
			a.IssuedAt = now.Add(-10 * time.Minute).Format(time.RFC3339)
			a.ExpiresAt = now.Add(-time.Minute).Format(time.RFC3339)
		},
		"issued in future": func(a *gateauth.Authorization) {
			a.IssuedAt = now.Add(10 * time.Minute).Format(time.RFC3339)
			a.ExpiresAt = now.Add(15 * time.Minute).Format(time.RFC3339)
		},
		"lifetime over 1h": func(a *gateauth.Authorization) { a.ExpiresAt = now.Add(2 * time.Hour).Format(time.RFC3339) },
		"expiry before issue": func(a *gateauth.Authorization) {
			a.ExpiresAt = now.Add(-time.Hour).Format(time.RFC3339)
			a.IssuedAt = now.Format(time.RFC3339)
		},
		"wrong audience":        func(a *gateauth.Authorization) { a.Audience = "skgate" },
		"wrong schema":          func(a *gateauth.Authorization) { a.SchemaVersion = "skgate.execution-authorization/v2" },
		"bad digest":            func(a *gateauth.Authorization) { a.ArtifactDigest = "sha256:abc" },
		"policy digest differs": func(a *gateauth.Authorization) { a.RuntimePolicy.ArtifactDigest = testkit.Digest("c") },
		"no run id":             func(a *gateauth.Authorization) { a.RunID = "" },
		"no environment":        func(a *gateauth.Authorization) { a.Environment = "" },
		"uses 0":                func(a *gateauth.Authorization) { a.MaxUses = 0 },
		"uses 11":               func(a *gateauth.Authorization) { a.MaxUses = 11 },
		"key id of another key": func(a *gateauth.Authorization) { a.KeyID = testkit.Digest("d") },
		"bad issued_at":         func(a *gateauth.Authorization) { a.IssuedAt = "yesterday" },
	} {
		a := g.Auth()
		mut(&a)
		if _, err := ks.Verify(g.SignAuth(a), now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKeySetWindowsAndRevocation(t *testing.T) {
	g := testkit.NewGate()
	id := g.KeyID()
	pub := hex.EncodeToString(g.Pub)
	mk := func(extra string) *gateauth.KeySet {
		ks, err := gateauth.ParseKeySet([]byte(`{"keys":[{"key_id":"` + id + `","public_key_hex":"` + pub + `"` + extra + `}]}`))
		if err != nil {
			t.Fatal(err)
		}
		return ks
	}
	env := g.SignAuth(g.Auth())
	now := time.Now()
	if _, err := mk("").Verify(env, now); err != nil {
		t.Fatal(err)
	}
	if _, err := mk(`,"revoked":true`).Verify(env, now); err == nil {
		t.Error("revoked key accepted")
	}
	if _, err := mk(`,"not_after":"`+now.Add(-time.Hour).Format(time.RFC3339)+`"`).Verify(env, now); err == nil {
		t.Error("expired key accepted")
	}
	if _, err := mk(`,"not_before":"`+now.Add(time.Hour).Format(time.RFC3339)+`"`).Verify(env, now); err == nil {
		t.Error("not yet valid key accepted")
	}
	// key must also have been valid at issued_at: window opens after issuance
	if _, err := mk(`,"not_before":"`+now.Add(time.Second).Format(time.RFC3339)+`"`).Verify(env, now.Add(2*time.Second)); err == nil {
		t.Error("key not valid at issued_at accepted")
	}
}

func TestKeySetParsing(t *testing.T) {
	g := testkit.NewGate()
	if _, err := gateauth.ParseKeySet([]byte(hex.EncodeToString(g.Pub) + "\n")); err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]string{
		"empty":        ``,
		"bad hex":      `zz`,
		"short":        `abcd`,
		"empty set":    `{"keys":[]}`,
		"wrong key id": `{"keys":[{"key_id":"sha256:` + strings.Repeat("0", 64) + `","public_key_hex":"` + hex.EncodeToString(g.Pub) + `"}]}`,
		"unknown":      `{"keys":[{"public_key_hex":"` + hex.EncodeToString(g.Pub) + `","x":1}]}`,
		"bad window":   `{"keys":[{"public_key_hex":"` + hex.EncodeToString(g.Pub) + `","not_after":"x"}]}`,
	} {
		if _, err := gateauth.ParseKeySet([]byte(in)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestPAEMatchesTheProtocolExample(t *testing.T) {
	// DSSE spec example: "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if got := string(gateauth.PAE("http://example.com/HelloWorld", []byte("hello world"))); got != "DSSEv1 29 http://example.com/HelloWorld 11 hello world" {
		t.Fatal(got)
	}
	_ = ed25519.PublicKeySize
}

func TestValidDigest(t *testing.T) {
	if !gateauth.ValidDigest(testkit.Digest("a")) {
		t.Fatal()
	}
	for _, bad := range []string{"", "sha256:", testkit.Digest("A"), "md5:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("a", 63)} {
		if gateauth.ValidDigest(bad) {
			t.Errorf("%q", bad)
		}
	}
}

func TestPackageDigestFormatAndFeedKey(t *testing.T) {
	g := testkit.NewGate()
	a := g.Auth()
	a.PackageDigest = "sha256:" + strings.Repeat("F", 64)
	if _, err := g.KeySet().Verify(g.SignAuth(a), time.Now()); err == nil {
		t.Fatal("upper-case package digest accepted")
	}
	a.PackageDigest = testkit.Digest("e")
	if got, err := g.KeySet().Verify(g.SignAuth(a), time.Now()); err != nil || got.PackageDigest != a.PackageDigest {
		t.Fatalf("%v", err)
	}
	// the feed key: the only valid key, or the named one; never a revoked one, never a guess among several
	pub, kid, err := g.KeySet().FeedKey("", time.Now())
	if err != nil || !pub.Equal(g.Pub) || kid != g.KeyID() {
		t.Fatalf("%v", err)
	}
	g2 := testkit.NewGate()
	ks, _ := gateauth.ParseKeySet([]byte(`{"keys":[{"public_key_hex":"` + hex.EncodeToString(g.Pub) + `"},{"public_key_hex":"` + hex.EncodeToString(g2.Pub) + `","revoked":true}]}`))
	if _, kid, err := ks.FeedKey("", time.Now()); err != nil || kid != g.KeyID() {
		t.Fatalf("revoked second key must not count: %v", err)
	}
	if _, _, err := ks.FeedKey(g2.KeyID(), time.Now()); err == nil {
		t.Fatal("revoked feed key accepted")
	}
	ks2, _ := gateauth.ParseKeySet([]byte(`{"keys":[{"public_key_hex":"` + hex.EncodeToString(g.Pub) + `"},{"public_key_hex":"` + hex.EncodeToString(g2.Pub) + `"}]}`))
	if _, _, err := ks2.FeedKey("", time.Now()); err == nil {
		t.Fatal("ambiguous feed key accepted")
	}
	if _, kid, err := ks2.FeedKey(g2.KeyID(), time.Now()); err != nil || kid != g2.KeyID() {
		t.Fatalf("named feed key: %v", err)
	}
	if _, _, err := ks2.FeedKey("sha256:"+strings.Repeat("0", 64), time.Now()); err == nil {
		t.Fatal("unknown feed key accepted")
	}
}
