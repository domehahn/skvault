package crypto_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/domehahn/skvault/pkg/crypto"
)

func master(t *testing.T) []byte {
	t.Helper()
	m, err := crypto.ParseMasterKey(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRoundTripWithPerSecretKey(t *testing.T) {
	salt, _ := crypto.NewSalt()
	k, err := crypto.DeriveSecretKey(master(t), salt, "GITHUB_TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	ct, err := crypto.Encrypt([]byte("top_secret"), k, []byte("GITHUB_TOKEN"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := crypto.Decrypt(ct, k, []byte("GITHUB_TOKEN"))
	if err != nil || !bytes.Equal(pt, []byte("top_secret")) {
		t.Fatalf("%q %v", pt, err)
	}
}

func TestCiphertextIsBoundToItsNameAndKey(t *testing.T) {
	salt, _ := crypto.NewSalt()
	k, _ := crypto.DeriveSecretKey(master(t), salt, "A")
	ct, _ := crypto.Encrypt([]byte("v"), k, []byte("A"))
	if _, err := crypto.Decrypt(ct, k, []byte("B")); err == nil {
		t.Fatal("ciphertext moved to another secret name must not open")
	}
	other, _ := crypto.DeriveSecretKey(master(t), salt, "B")
	if _, err := crypto.Decrypt(ct, other, []byte("A")); err == nil {
		t.Fatal("key of another name must not open it")
	}
	bad := []byte(ct)
	bad[len(bad)-1] ^= 1
	if _, err := crypto.Decrypt(string(bad), k, []byte("A")); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	if _, err := crypto.Decrypt("00", k, nil); err == nil {
		t.Fatal("short ciphertext accepted")
	}
}

func TestPerSecretSaltChangesTheKey(t *testing.T) {
	m := master(t)
	s1, _ := crypto.NewSalt()
	s2, _ := crypto.NewSalt()
	if bytes.Equal(s1, s2) {
		t.Fatal("salts repeat")
	}
	k1, _ := crypto.DeriveSecretKey(m, s1, "A")
	k2, _ := crypto.DeriveSecretKey(m, s2, "A")
	k3, _ := crypto.DeriveSecretKey(m, s1, "A")
	if bytes.Equal(k1, k2) || !bytes.Equal(k1, k3) {
		t.Fatal("derivation must depend on the salt and be deterministic for the same inputs")
	}
	if _, err := crypto.DeriveSecretKey(m, []byte("short"), "A"); err == nil {
		t.Fatal("short salt accepted")
	}
}

func TestEncryptionIsRandomised(t *testing.T) {
	salt, _ := crypto.NewSalt()
	k, _ := crypto.DeriveSecretKey(master(t), salt, "A")
	a, _ := crypto.Encrypt([]byte("v"), k, nil)
	b, _ := crypto.Encrypt([]byte("v"), k, nil)
	if a == b {
		t.Fatal("nonce reuse")
	}
}

func TestArgon2idMasterKey(t *testing.T) {
	salt, _ := crypto.NewSalt()
	k1, err := crypto.MasterKeyFromPassphrase("correct horse battery", salt)
	if err != nil || len(k1) != 32 {
		t.Fatal(err)
	}
	k2, _ := crypto.MasterKeyFromPassphrase("correct horse battery", salt)
	salt2, _ := crypto.NewSalt()
	k3, _ := crypto.MasterKeyFromPassphrase("correct horse battery", salt2)
	if !bytes.Equal(k1, k2) || bytes.Equal(k1, k3) {
		t.Fatal("Argon2id must be deterministic per salt and salt dependent")
	}
	if _, err := crypto.MasterKeyFromPassphrase("short", salt); err == nil {
		t.Fatal("weak passphrase accepted")
	}
	if _, err := crypto.MasterKeyFromPassphrase("correct horse battery", []byte("x")); err == nil {
		t.Fatal("short salt accepted")
	}
}

func TestParseMasterKeyRefusesBadKeys(t *testing.T) {
	for _, bad := range []string{"", "zz", strings.Repeat("00", 32), strings.Repeat("ab", 31)} {
		if _, err := crypto.ParseMasterKey(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestKeySizeIsEnforced(t *testing.T) {
	if _, err := crypto.Encrypt([]byte("x"), []byte("short"), nil); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := crypto.DeriveSecretKey([]byte("short"), make([]byte, 16), "A"); err == nil {
		t.Fatal("short master accepted")
	}
}
