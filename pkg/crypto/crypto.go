// Package crypto holds the key derivation and authenticated encryption used by the secret store.
//
// Key hierarchy:
//
//	passphrase --Argon2id(random salt, stored in the store header)--> master key (32 bytes)
//	            or a 32-byte master key supplied from a file / KMS
//	master key --HKDF-SHA256(salt = random per-secret salt, info = "skvault/secret/v1\x00" + name)--> per-secret key
//	per-secret key --AES-256-GCM(random nonce, AAD = name)--> ciphertext
//
// There is no fixed salt and no single-round hash of a passphrase anywhere.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	KeySize  = 32
	SaltSize = 16

	// Argon2id parameters (RFC 9106 second recommended option: 64 MiB, t=3, p=4 scaled down to p=2 for servers).
	Argon2Time    = 3
	Argon2MemKiB  = 64 * 1024
	Argon2Threads = 2
)

// NewSalt returns SaltSize random bytes.
func NewSalt() ([]byte, error) {
	s := make([]byte, SaltSize)
	if _, err := io.ReadFull(rand.Reader, s); err != nil {
		return nil, err
	}
	return s, nil
}

// MasterKeyFromPassphrase derives the master key with Argon2id. The salt must be random and stored next to the data.
func MasterKeyFromPassphrase(passphrase string, salt []byte) ([]byte, error) {
	if len(passphrase) < 12 {
		return nil, errors.New("passphrase must be at least 12 characters")
	}
	if len(salt) < SaltSize {
		return nil, fmt.Errorf("salt must be at least %d bytes", SaltSize)
	}
	return argon2.IDKey([]byte(passphrase), salt, Argon2Time, Argon2MemKiB, Argon2Threads, KeySize), nil
}

// ParseMasterKey decodes a hex master key of exactly 32 bytes and refuses all-zero keys.
func ParseMasterKey(h string) ([]byte, error) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != KeySize {
		return nil, errors.New("master key must be 64 hex characters (32 bytes)")
	}
	var or byte
	for _, x := range b {
		or |= x
	}
	if or == 0 {
		return nil, errors.New("master key must not be all zero")
	}
	return b, nil
}

// DeriveSecretKey derives the per-secret key from the master key with HKDF-SHA256, a random per-secret salt and the secret name.
func DeriveSecretKey(master, salt []byte, name string) ([]byte, error) {
	if len(master) != KeySize {
		return nil, errors.New("master key must be 32 bytes")
	}
	if len(salt) < SaltSize {
		return nil, fmt.Errorf("salt must be at least %d bytes", SaltSize)
	}
	r := hkdf.New(sha256.New, master, salt, []byte("skvault/secret/v1\x00"+name))
	k := make([]byte, KeySize)
	if _, err := io.ReadFull(r, k); err != nil {
		return nil, err
	}
	return k, nil
}

// Encrypt seals plaintext with AES-256-GCM; aad is authenticated but not stored (bind the secret name).
func Encrypt(plaintext, key, aad []byte) (string, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	return hex.EncodeToString(gcm.Seal(nonce, nonce, plaintext, aad)), nil
}

// Decrypt opens what Encrypt produced; the same aad must be given.
func Decrypt(ciphertextHex string, key, aad []byte) ([]byte, error) {
	data, err := hex.DecodeString(ciphertextHex)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(data) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ct := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("decryption failed")
	}
	return pt, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
