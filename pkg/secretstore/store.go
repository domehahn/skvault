// Package secretstore is a small encrypted, file-backed secret store (mode 0600, atomic replace).
//
// Each secret is sealed with its own key: HKDF-SHA256(master key, random 16-byte per-secret salt, info = name), AES-256-GCM with the
// secret name as AAD, so a ciphertext copied onto another name does not open. The master key comes from a key file / KMS (32 bytes)
// or from a passphrase through Argon2id with a random salt kept in the store header.
//
// This is a stand-in for an external secret backend (OpenBao KV v2 is the planned source); it is not an HSM and the master key
// lives in the process memory of the server.
package secretstore

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"

	"github.com/domehahn/skvault/pkg/crypto"
)

var ErrNotFound = errors.New("secret not found")

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}$`)

// ValidName reports whether name is an acceptable secret name.
func ValidName(name string) bool { return nameRE.MatchString(name) }

type record struct {
	Salt       string `json:"salt"`
	Ciphertext string `json:"ciphertext"`
}

type file struct {
	Version int               `json:"version"`
	KDF     *kdfHeader        `json:"kdf,omitempty"`
	Secrets map[string]record `json:"secrets"`
}

type kdfHeader struct {
	Algorithm string `json:"algorithm"`
	Salt      string `json:"salt"`
	Time      uint32 `json:"time"`
	MemKiB    uint32 `json:"mem_kib"`
	Threads   uint8  `json:"threads"`
}

// Store is safe for concurrent use.
type Store struct {
	mu     sync.Mutex
	path   string
	master []byte
	data   file
}

// Open opens or creates the store. Exactly one of masterKey or passphrase must be given. A passphrase store records its Argon2id
// salt in the header; opening it with a different passphrase fails on the first secret that is read, never silently.
func Open(path string, masterKey []byte, passphrase string) (*Store, error) {
	if (masterKey == nil) == (passphrase == "") {
		return nil, errors.New("provide exactly one of a master key or a passphrase")
	}
	s := &Store{path: path, data: file{Version: 1, Secrets: map[string]record{}}}
	created := false
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("secret store %s must not be accessible to group or others", path)
		}
		if err := json.Unmarshal(raw, &s.data); err != nil {
			return nil, fmt.Errorf("secret store: %w", err)
		}
		if s.data.Version != 1 {
			return nil, fmt.Errorf("secret store version %d unsupported", s.data.Version)
		}
		if s.data.Secrets == nil {
			s.data.Secrets = map[string]record{}
		}
	case errors.Is(err, os.ErrNotExist):
		created = true
	default:
		return nil, err
	}
	if passphrase != "" {
		if s.data.KDF == nil {
			if len(s.data.Secrets) != 0 {
				return nil, errors.New("store holds secrets under a key file; it cannot be opened with a passphrase")
			}
			salt, err := crypto.NewSalt()
			if err != nil {
				return nil, err
			}
			s.data.KDF = &kdfHeader{Algorithm: "argon2id", Salt: hex.EncodeToString(salt), Time: crypto.Argon2Time, MemKiB: crypto.Argon2MemKiB, Threads: crypto.Argon2Threads}
		}
		if s.data.KDF.Algorithm != "argon2id" || s.data.KDF.Time != crypto.Argon2Time || s.data.KDF.MemKiB != crypto.Argon2MemKiB || s.data.KDF.Threads != crypto.Argon2Threads {
			return nil, errors.New("unsupported KDF parameters in secret store header")
		}
		salt, err := hex.DecodeString(s.data.KDF.Salt)
		if err != nil {
			return nil, errors.New("bad KDF salt in secret store header")
		}
		if s.master, err = crypto.MasterKeyFromPassphrase(passphrase, salt); err != nil {
			return nil, err
		}
	} else {
		if s.data.KDF != nil {
			return nil, errors.New("store was created from a passphrase; it cannot be opened with a key file")
		}
		if len(masterKey) != crypto.KeySize {
			return nil, errors.New("master key must be 32 bytes")
		}
		s.master = append([]byte(nil), masterKey...)
	}
	if created {
		if err := s.persist(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Put stores or replaces a secret (a fresh salt and nonce every time).
func (s *Store) Put(name string, value []byte) error {
	if !ValidName(name) {
		return errors.New("invalid secret name")
	}
	if len(value) == 0 || len(value) > 64<<10 {
		return errors.New("secret value must be 1 byte to 64 KiB")
	}
	salt, err := crypto.NewSalt()
	if err != nil {
		return err
	}
	key, err := crypto.DeriveSecretKey(s.master, salt, name)
	if err != nil {
		return err
	}
	ct, err := crypto.Encrypt(value, key, []byte(name))
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, had := s.data.Secrets[name]
	s.data.Secrets[name] = record{Salt: hex.EncodeToString(salt), Ciphertext: ct}
	if err := s.persist(); err != nil {
		if had {
			s.data.Secrets[name] = old
		} else {
			delete(s.data.Secrets, name)
		}
		return err
	}
	return nil
}

// Has reports whether a secret exists without decrypting it.
func (s *Store) Has(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.data.Secrets[name]
	return ok
}

// Get decrypts a secret.
func (s *Store) Get(name string) ([]byte, error) {
	s.mu.Lock()
	rec, ok := s.data.Secrets[name]
	s.mu.Unlock()
	if !ok {
		return nil, ErrNotFound
	}
	salt, err := hex.DecodeString(rec.Salt)
	if err != nil {
		return nil, errors.New("corrupt secret record")
	}
	key, err := crypto.DeriveSecretKey(s.master, salt, name)
	if err != nil {
		return nil, err
	}
	return crypto.Decrypt(rec.Ciphertext, key, []byte(name))
}

// Names lists stored secret names (never values).
func (s *Store) Names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.data.Secrets))
	for n := range s.data.Secrets {
		out = append(out, n)
	}
	return out
}

func (s *Store) persist() error {
	raw, err := json.MarshalIndent(s.data, "", " ")
	if err != nil {
		return err
	}
	return atomicWrite(s.path, raw)
}

// atomicWrite writes to a 0600 temp file in the same directory, fsyncs and renames over path.
func atomicWrite(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".skvault-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
