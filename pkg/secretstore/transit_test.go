package secretstore_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skvault/internal/obstub"
	"github.com/domehahn/skvault/pkg/openbao"
	"github.com/domehahn/skvault/pkg/secretstore"
)

func stubBackend(t *testing.T) (*obstub.Server, *openbao.Client, *secretstore.TransitSealer) {
	t.Helper()
	s := obstub.New()
	t.Cleanup(s.Close)
	s.AddAESKey("transit", "skvault")
	c, err := openbao.New(openbao.Config{Addr: s.URL, Token: s.Token})
	if err != nil {
		t.Fatal(err)
	}
	ts, err := secretstore.NewTransitSealer(context.Background(), c, "transit", "skvault")
	if err != nil {
		t.Fatal(err)
	}
	return s, c, ts
}

func TestKVStoreWithTransitEnvelope(t *testing.T) {
	s, c, ts := stubBackend(t)
	kv, err := secretstore.NewKVStore(c, "secret", "skvault/prod", ts)
	if err != nil {
		t.Fatal(err)
	}
	if d := kv.Describe(); d.Backend != "openbao-kv" || d.KeyProtection != "openbao-transit" {
		t.Fatalf("%+v", d)
	}
	if err := kv.Put("GITHUB_TOKEN", []byte("ghp_supersecretvalue")); err != nil {
		t.Fatal(err)
	}
	if err := kv.Put("OTHER", []byte("other-value")); err != nil {
		t.Fatal(err)
	}
	got, err := kv.Get("GITHUB_TOKEN")
	if err != nil || string(got) != "ghp_supersecretvalue" {
		t.Fatalf("%q %v", got, err)
	}
	if ok, err := kv.Exists("GITHUB_TOKEN"); !ok || err != nil {
		t.Fatal("exists")
	}
	if ok, err := kv.Exists("NOPE"); ok || err != nil {
		t.Fatal("not exists")
	}
	if names, err := kv.List(); err != nil || strings.Join(names, ",") != "GITHUB_TOKEN,OTHER" {
		t.Fatalf("%v %v", names, err)
	}
	// OpenBao stores only the sealed record: no plaintext, no plaintext data key
	raw := s.RawKV("secret", "skvault/prod/GITHUB_TOKEN")
	for _, v := range raw {
		if strings.Contains(v, "supersecret") {
			t.Fatal("plaintext in KV")
		}
	}
	if !strings.HasPrefix(raw["wrapped_key"], "vault:v1:") || raw["salt"] != "" {
		t.Fatalf("record is not a transit envelope: %v", raw)
	}
	// a record copied onto another name does not open (the name is authenticated)
	s.SetRawKV("secret", "skvault/prod/OTHER", raw)
	if _, err := kv.Get("OTHER"); err == nil {
		t.Fatal("record moved to another name decrypted")
	}
	// a wrapped data key swapped into another record does not open it
	other := s.RawKV("secret", "skvault/prod/GITHUB_TOKEN")
	_ = kv.Put("OTHER", []byte("other-value"))
	o := s.RawKV("secret", "skvault/prod/OTHER")
	o["wrapped_key"] = other["wrapped_key"]
	s.SetRawKV("secret", "skvault/prod/OTHER", o)
	if _, err := kv.Get("OTHER"); err == nil {
		t.Fatal("record opened with another record's data key")
	}
	// a KV entry not written by skvault is refused, even when it would open
	s.SetRawKV("secret", "skvault/prod/FOREIGN", map[string]string{"value": "x"})
	if _, err := kv.Get("FOREIGN"); err == nil {
		t.Fatal("foreign kv entry accepted")
	}
	_ = kv.Put("UNMARKED", []byte("v"))
	um := s.RawKV("secret", "skvault/prod/UNMARKED")
	delete(um, "schema")
	s.SetRawKV("secret", "skvault/prod/UNMARKED", um)
	if _, err := kv.Get("UNMARKED"); err == nil {
		t.Fatal("kv entry without the skvault schema marker accepted")
	}
	// every read needs Transit: with decrypt failing nothing is returned
	s.Fail["decrypt"] = true
	if _, err := kv.Get("GITHUB_TOKEN"); err == nil {
		t.Fatal("decrypted without transit")
	}
	s.Fail["decrypt"] = false
	// an unreachable OpenBao is an error, never "absent"
	s.Fail["kv-get"] = true
	if ok, err := kv.Exists("GITHUB_TOKEN"); err == nil || ok {
		t.Fatal("kv failure reported as absent")
	}
	if err := kv.Put("bad/name", []byte("x")); err == nil {
		t.Fatal("invalid name accepted")
	}
}

func TestTransitSealerRefusesWrongKeysAndStores(t *testing.T) {
	s, c, ts := stubBackend(t)
	s.AddEd25519Key("transit", "signing")
	if _, err := secretstore.NewTransitSealer(context.Background(), c, "transit", "signing"); err == nil {
		t.Fatal("ed25519 key accepted for wrapping")
	}
	if _, err := secretstore.NewTransitSealer(context.Background(), c, "transit", "missing"); err == nil {
		t.Fatal("missing key accepted")
	}
	dir := t.TempDir()
	// a file store sealed by transit holds no key material and refuses to be opened with a master key
	p := filepath.Join(dir, "s.json")
	fsx, err := secretstore.OpenTransit(p, ts)
	if err != nil {
		t.Fatal(err)
	}
	if err := fsx.Put("A", []byte("value-a")); err != nil {
		t.Fatal(err)
	}
	if got, err := fsx.Get("A"); err != nil || string(got) != "value-a" {
		t.Fatalf("%q %v", got, err)
	}
	if d := fsx.Describe(); d.Backend != "file" || d.KeyProtection != "openbao-transit" {
		t.Fatalf("%+v", d)
	}
	if _, err := secretstore.Open(p, mk(1), ""); err == nil {
		t.Fatal("transit store opened with a master key")
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "value-a") || !strings.Contains(string(raw), `"scheme": "openbao-transit"`) {
		t.Fatalf("file content: %s", raw)
	}
	// another transit key is refused
	s.AddAESKey("transit", "other")
	ts2, _ := secretstore.NewTransitSealer(context.Background(), c, "transit", "other")
	if _, err := secretstore.OpenTransit(p, ts2); err == nil {
		t.Fatal("store opened with another transit key")
	}
	// a master-key store is not silently converted
	pm := filepath.Join(dir, "m.json")
	ms, _ := secretstore.Open(pm, mk(1), "")
	_ = ms.Put("B", []byte("b"))
	if _, err := secretstore.OpenTransit(pm, ts); err == nil {
		t.Fatal("master-key store opened with transit")
	}
	if d := ms.Describe(); d.KeyProtection != "master-key" {
		t.Fatalf("%+v", d)
	}
}

// TestRealOpenBaoKVAndTransit runs only against a real OpenBao (SKVAULT_TEST_OPENBAO_ADDR / SKVAULT_TEST_OPENBAO_TOKEN).
func TestRealOpenBaoKVAndTransit(t *testing.T) {
	r := obstub.RealFromEnv(t)
	c, err := openbao.New(openbao.Config{Addr: r.Addr, Token: r.Token})
	if err != nil {
		t.Fatal(err)
	}
	ts, err := secretstore.NewTransitSealer(context.Background(), c, "transit", r.WrapKey)
	if err != nil {
		t.Fatal(err)
	}
	kv, err := secretstore.NewKVStore(c, "secret", r.KVPrefix, ts)
	if err != nil {
		t.Fatal(err)
	}
	if err := kv.Put("GITHUB_TOKEN", []byte("ghp_real_openbao_value")); err != nil {
		t.Fatal(err)
	}
	got, err := kv.Get("GITHUB_TOKEN")
	if err != nil || string(got) != "ghp_real_openbao_value" {
		t.Fatalf("%q %v", got, err)
	}
	d, err := c.KVGet(context.Background(), "secret", r.KVPrefix+"/GITHUB_TOKEN")
	if err != nil || !strings.HasPrefix(d["wrapped_key"], "vault:v1:") || strings.Contains(d["ciphertext"], "real_openbao") {
		t.Fatalf("stored record: %v %v", d, err)
	}
	if names, err := kv.List(); err != nil || len(names) != 1 || names[0] != "GITHUB_TOKEN" {
		t.Fatalf("list: %v %v", names, err)
	}
	if ok, err := kv.Exists("MISSING"); ok || err != nil {
		t.Fatalf("missing: %v %v", ok, err)
	}
	// name binding holds with real Transit too
	if err := c.KVPut(context.Background(), "secret", r.KVPrefix+"/MOVED", d); err != nil {
		t.Fatal(err)
	}
	if _, err := kv.Get("MOVED"); err == nil {
		t.Fatal("record moved to another name decrypted")
	}
	// Transit signing key: pinned version, locally verified signature
	sg, err := openbao.NewTransitSigner(context.Background(), c, "transit", r.SignKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sg.Sign([]byte("anchor")); err != nil {
		t.Fatal(err)
	}
}
