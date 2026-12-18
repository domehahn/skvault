package secretstore

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/domehahn/skvault/pkg/crypto"
	"github.com/domehahn/skvault/pkg/openbao"
)

// envelopeAAD is the associated data of a Transit envelope record: a version label and the secret name, so a ciphertext moved to another
// name (or replayed under another scheme) does not open.
func envelopeAAD(name string) []byte { return []byte("skvault/secret/envelope/v1\x00" + name) }

// TransitSealer is envelope encryption with OpenBao Transit: every Seal draws a fresh random 32-byte data key, encrypts the value with
// AES-256-GCM under it (the secret name in the associated data), asks Transit to wrap the data key, and keeps only the wrapped key. Open asks
// Transit to unwrap the data key, decrypts, and overwrites the data key. skvault therefore holds no long-lived key: reading a secret needs both
// the record and a Transit decrypt permission, and revoking skvault's Transit token stops every read at once.
type TransitSealer struct {
	c          *openbao.Client
	mount, key string
	timeout    time.Duration
}

// NewTransitSealer checks that the Transit key exists and is a symmetric (aes256-gcm96 or chacha20-poly1305) key.
func NewTransitSealer(ctx context.Context, c *openbao.Client, mount, key string) (*TransitSealer, error) {
	if c == nil {
		return nil, errors.New("an OpenBao client is required")
	}
	if !openbao.ValidName(mount) || !openbao.ValidName(key) {
		return nil, errors.New("invalid transit mount or key name")
	}
	tk, err := c.TransitReadKey(ctx, mount, key)
	if err != nil {
		return nil, fmt.Errorf("transit key %s/%s: %w", mount, key, err)
	}
	if tk.Type != "aes256-gcm96" && tk.Type != "chacha20-poly1305" && tk.Type != "aes128-gcm96" {
		return nil, fmt.Errorf("transit key %s/%s has type %q; a symmetric encryption key is required", mount, key, tk.Type)
	}
	return &TransitSealer{c: c, mount: mount, key: key, timeout: 15 * time.Second}, nil
}

func (t *TransitSealer) Protection() string { return "openbao-transit" }

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (t *TransitSealer) Seal(name string, value []byte) (Record, error) {
	dek := make([]byte, crypto.KeySize)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return Record{}, err
	}
	defer wipe(dek)
	ct, err := crypto.Encrypt(value, dek, envelopeAAD(name))
	if err != nil {
		return Record{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), t.timeout)
	defer cancel()
	wrapped, err := t.c.TransitEncrypt(ctx, t.mount, t.key, dek)
	if err != nil {
		return Record{}, err
	}
	return Record{WrappedKey: wrapped, Ciphertext: ct}, nil
}

func (t *TransitSealer) Open(name string, rec Record) ([]byte, error) {
	if rec.WrappedKey == "" || rec.Salt != "" {
		return nil, errors.New("secret record was not sealed by transit envelope encryption")
	}
	ctx, cancel := context.WithTimeout(context.Background(), t.timeout)
	defer cancel()
	dek, err := t.c.TransitDecrypt(ctx, t.mount, t.key, rec.WrappedKey)
	if err != nil {
		return nil, err
	}
	defer wipe(dek)
	if len(dek) != crypto.KeySize {
		return nil, errors.New("transit returned a data key of the wrong size")
	}
	return crypto.Decrypt(rec.Ciphertext, dek, envelopeAAD(name))
}
