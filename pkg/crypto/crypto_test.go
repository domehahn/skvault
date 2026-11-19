package crypto_test

import (
	"bytes"
	"testing"

	"github.com/domehahn/skvault/pkg/crypto"
)

func TestCrypto(t *testing.T) {
	key := crypto.DeriveKey("mysecretpassphrase", "somesalt")
	plaintext := []byte("top_secret_api_key_12345")

	ciphertext, err := crypto.Encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("encryption failed: %v", err)
	}

	decrypted, err := crypto.Decrypt(ciphertext, key)
	if err != nil {
		t.Fatalf("decryption failed: %v", err)
	}

	if !bytes.Equal(plaintext, decrypted) {
		t.Fatalf("decrypted %s does not match plaintext %s", decrypted, plaintext)
	}
}
