package openbao_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/domehahn/skvault/internal/obstub"
	"github.com/domehahn/skvault/pkg/openbao"
)

func client(t *testing.T, s *obstub.Server) *openbao.Client {
	t.Helper()
	c, err := openbao.New(openbao.Config{Addr: s.URL, Token: s.Token})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAddressAndTokenRules(t *testing.T) {
	for _, bad := range []string{"http://example.com:8200", "ftp://127.0.0.1", "https://user:pw@bao.example", "https://bao.example/v1", "https://bao.example?x=1", ""} {
		if _, err := openbao.New(openbao.Config{Addr: bad, Token: "t"}); err == nil {
			t.Errorf("address %q accepted", bad)
		}
	}
	if _, err := openbao.New(openbao.Config{Addr: "https://bao.example", Token: "  "}); err == nil {
		t.Error("empty token accepted")
	}
	for _, ok := range []string{"https://bao.example:8200", "http://127.0.0.1:8200", "http://localhost:8200", "http://[::1]:8200"} {
		if _, err := openbao.New(openbao.Config{Addr: ok, Token: "t"}); err != nil {
			t.Errorf("address %q refused: %v", ok, err)
		}
	}
}

func TestKVRoundTripAndErrors(t *testing.T) {
	s := obstub.New()
	defer s.Close()
	c := client(t, s)
	ctx := context.Background()
	if _, err := c.KVGet(ctx, "secret", "skvault/prod/A"); !errors.Is(err, openbao.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if err := c.KVPut(ctx, "secret", "skvault/prod/A", map[string]string{"k": "v"}); err != nil {
		t.Fatal(err)
	}
	d, err := c.KVGet(ctx, "secret", "skvault/prod/A")
	if err != nil || d["k"] != "v" {
		t.Fatalf("%v %v", d, err)
	}
	keys, err := c.KVList(ctx, "secret", "skvault/prod")
	if err != nil || len(keys) != 1 || keys[0] != "A" {
		t.Fatalf("%v %v", keys, err)
	}
	if keys, err := c.KVList(ctx, "secret", "nothing/here"); err != nil || len(keys) != 0 {
		t.Fatalf("empty list: %v %v", keys, err)
	}
	for _, bad := range []string{"../x", "a//b", "a/./b", "a b", "a?b", "a%2fb", ""} {
		if err := c.KVPut(ctx, "secret", bad, map[string]string{}); err == nil {
			t.Errorf("path %q accepted", bad)
		}
	}
	// a wrong token is a refusal, and the server's error body is not echoed
	wrong, _ := openbao.New(openbao.Config{Addr: s.URL, Token: "wrong"})
	if _, err := wrong.KVGet(ctx, "secret", "skvault/prod/A"); err == nil || errors.Is(err, openbao.ErrNotFound) {
		t.Fatalf("wrong token: %v", err)
	}
	s.Fail["kv-get"] = true
	if _, err := c.KVGet(ctx, "secret", "skvault/prod/A"); err == nil || errors.Is(err, openbao.ErrNotFound) {
		t.Fatalf("server error must not look like not-found: %v", err)
	}
}

func TestTransitWrapAndSign(t *testing.T) {
	s := obstub.New()
	defer s.Close()
	s.AddAESKey("transit", "wrap")
	pub := s.AddEd25519Key("transit", "anchor")
	c := client(t, s)
	ctx := context.Background()
	ct, err := c.TransitEncrypt(ctx, "transit", "wrap", []byte("data key"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := c.TransitDecrypt(ctx, "transit", "wrap", ct)
	if err != nil || string(pt) != "data key" {
		t.Fatalf("%q %v", pt, err)
	}
	if _, err := c.TransitDecrypt(ctx, "transit", "wrap", "not-a-ciphertext"); err == nil {
		t.Fatal("bad ciphertext accepted")
	}
	sg, err := openbao.NewTransitSigner(ctx, c, "transit", "anchor")
	if err != nil {
		t.Fatal(err)
	}
	if !sg.Public().Equal(pub) || sg.Version() != 1 || sg.Custody() != "openbao-transit" {
		t.Fatal("signer pinned the wrong key")
	}
	sig, err := sg.Sign([]byte("m"))
	if err != nil || !ed25519.Verify(pub, []byte("m"), sig) {
		t.Fatalf("sign: %v", err)
	}
	// an answer labelled with another version is refused
	s.SignVersionOverride = 2
	if _, err := sg.Sign([]byte("m")); err == nil {
		t.Fatal("signature of another key version accepted")
	}
	s.SignVersionOverride = 0
	// a rotation after start: the pinned version keeps signing, the new key is not silently adopted
	s.AddEd25519Key("transit", "anchor")
	if sig, err := sg.Sign([]byte("m")); err != nil || !ed25519.Verify(pub, []byte("m"), sig) {
		t.Fatalf("after rotation: %v", err)
	}
	// a symmetric key is not a signing key
	if _, err := openbao.NewTransitSigner(ctx, c, "transit", "wrap"); err == nil {
		t.Fatal("aes key accepted as signer")
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	hits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"data":{"data":{"k":"v"}}}`))
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	c, _ := openbao.New(openbao.Config{Addr: redir.URL, Token: "tok"})
	if _, err := c.KVGet(context.Background(), "secret", "a"); err == nil || hits != 0 {
		t.Fatalf("redirect followed (hits=%d, err=%v)", hits, err)
	}
}
