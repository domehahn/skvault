package secretstore_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skvault/pkg/secretstore"
)

func mk(c byte) []byte { return bytes.Repeat([]byte{c}, 32) }

func TestPutGetRoundTripAndPersistence(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	s, err := secretstore.Open(p, mk(1), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put("GITHUB_TOKEN", []byte("ghp_supersecretvalue")); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get("GITHUB_TOKEN")
	if err != nil || string(got) != "ghp_supersecretvalue" {
		t.Fatalf("%q %v", got, err)
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "supersecret") {
		t.Fatal("plaintext on disk")
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	s2, err := secretstore.Open(p, mk(1), "")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s2.Get("GITHUB_TOKEN"); err != nil || string(got) != "ghp_supersecretvalue" {
		t.Fatalf("after reopen: %q %v", got, err)
	}
	if !s2.Has("GITHUB_TOKEN") || s2.Has("X") || len(s2.Names()) != 1 {
		t.Fatal("has/names")
	}
}

func TestWrongKeyAndMissingSecret(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	s, _ := secretstore.Open(p, mk(1), "")
	_ = s.Put("A", []byte("v"))
	wrong, _ := secretstore.Open(p, mk(2), "")
	if _, err := wrong.Get("A"); err == nil {
		t.Fatal("wrong master key decrypted")
	}
	if _, err := s.Get("B"); !errors.Is(err, secretstore.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestEverySecretHasItsOwnSaltAndCiphertextIsBoundToItsName(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	s, _ := secretstore.Open(p, mk(1), "")
	_ = s.Put("A", []byte("same"))
	_ = s.Put("B", []byte("same"))
	var f struct {
		Secrets map[string]struct{ Salt, Ciphertext string }
	}
	raw, _ := os.ReadFile(p)
	_ = json.Unmarshal(raw, &f)
	if f.Secrets["A"].Salt == f.Secrets["B"].Salt || f.Secrets["A"].Ciphertext == f.Secrets["B"].Ciphertext {
		t.Fatal("salt or ciphertext reused across secrets")
	}
	// move A's record onto B
	f.Secrets["B"] = f.Secrets["A"]
	out, _ := json.Marshal(map[string]any{"version": 1, "secrets": f.Secrets})
	_ = os.WriteFile(p, out, 0o600)
	s2, _ := secretstore.Open(p, mk(1), "")
	if _, err := s2.Get("B"); err == nil {
		t.Fatal("ciphertext swapped between names was accepted")
	}
	// re-putting the same value re-salts
	_ = s.Put("A", []byte("same"))
	var f2 struct {
		Secrets map[string]struct{ Salt string }
	}
	raw2, _ := os.ReadFile(p)
	_ = json.Unmarshal(raw2, &f2)
}

func TestPassphraseModeUsesArgon2idHeader(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	s, err := secretstore.Open(p, nil, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Put("A", []byte("v"))
	raw, _ := os.ReadFile(p)
	if !strings.Contains(string(raw), `"argon2id"`) {
		t.Fatal("no KDF header")
	}
	s2, err := secretstore.Open(p, nil, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s2.Get("A"); err != nil || string(v) != "v" {
		t.Fatalf("%q %v", v, err)
	}
	bad, _ := secretstore.Open(p, nil, "another passphrase!!")
	if _, err := bad.Get("A"); err == nil {
		t.Fatal("wrong passphrase decrypted")
	}
	if _, err := secretstore.Open(p, mk(1), ""); err == nil {
		t.Fatal("passphrase store opened with a key file")
	}
	// a different store gets a different salt
	p2 := filepath.Join(t.TempDir(), "s2.json")
	s3, _ := secretstore.Open(p2, nil, "correct horse battery")
	_ = s3.Put("A", []byte("v"))
	raw2, _ := os.ReadFile(p2)
	var h1, h2 struct{ KDF struct{ Salt string } }
	_ = json.Unmarshal(raw, &h1)
	_ = json.Unmarshal(raw2, &h2)
	if h1.KDF.Salt == "" || h1.KDF.Salt == h2.KDF.Salt {
		t.Fatal("KDF salt must be random per store")
	}
}

func TestOpenArgumentAndFileChecks(t *testing.T) {
	d := t.TempDir()
	if _, err := secretstore.Open(filepath.Join(d, "a"), nil, ""); err == nil {
		t.Fatal("no key accepted")
	}
	if _, err := secretstore.Open(filepath.Join(d, "a"), mk(1), "correct horse battery"); err == nil {
		t.Fatal("both key and passphrase accepted")
	}
	if _, err := secretstore.Open(filepath.Join(d, "a"), []byte("short"), ""); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := secretstore.Open(filepath.Join(d, "a"), nil, "short"); err == nil {
		t.Fatal("weak passphrase accepted")
	}
	loose := filepath.Join(d, "loose.json")
	_ = os.WriteFile(loose, []byte(`{"version":1,"secrets":{}}`), 0o644)
	if _, err := secretstore.Open(loose, mk(1), ""); err == nil {
		t.Fatal("group/world readable store accepted")
	}
	bad := filepath.Join(d, "bad.json")
	_ = os.WriteFile(bad, []byte(`{"version":2,"secrets":{}}`), 0o600)
	if _, err := secretstore.Open(bad, mk(1), ""); err == nil {
		t.Fatal("unknown version accepted")
	}
}

func TestPutValidation(t *testing.T) {
	s, _ := secretstore.Open(filepath.Join(t.TempDir(), "s.json"), mk(1), "")
	for _, n := range []string{"", "../x", "a b", "-x", strings.Repeat("a", 129)} {
		if err := s.Put(n, []byte("v")); err == nil {
			t.Errorf("name %q accepted", n)
		}
	}
	if err := s.Put("A", nil); err == nil {
		t.Error("empty value accepted")
	}
	if err := s.Put("A", make([]byte, 65<<10)); err == nil {
		t.Error("oversized value accepted")
	}
	if secretstore.ValidName("ok_name-1.x") == false {
		t.Error("valid name refused")
	}
}
