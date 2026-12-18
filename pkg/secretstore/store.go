// Package secretstore is a small encrypted, file-backed secret store (mode 0600, atomic replace).
//
// Each secret is sealed with its own key: HKDF-SHA256(master key, random 16-byte per-secret salt, info = name), AES-256-GCM with the
// secret name as AAD, so a ciphertext copied onto another name does not open. The master key comes from a key file / KMS (32 bytes)
// or from a passphrase through Argon2id with a random salt kept in the store header.
//
// With a master key or passphrase the master key lives in the process memory of the server: that is the development path, and a
// --production server refuses it. The production path is OpenBao: KVStore keeps the records in a KV v2 mount and TransitSealer wraps a fresh
// data key per write with an OpenBao Transit key (envelope encryption), so no long-lived key exists in skvault (see kv.go and transit.go).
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

// Record is one sealed secret. A master-key record has Salt; a Transit envelope record has WrappedKey (the data key wrapped by Transit).
type Record struct {
	Salt       string `json:"salt,omitempty"`
	WrappedKey string `json:"wrapped_key,omitempty"`
	Ciphertext string `json:"ciphertext"`
}

type record = Record

// Sealer seals and opens one secret value bound to its name.
type Sealer interface {
	Seal(name string, value []byte) (Record, error)
	Open(name string, rec Record) ([]byte, error)
	// Protection names the key custody: "master-key" (key file), "passphrase" (Argon2id) or "openbao-transit".
	Protection() string
}

// Description says where secrets live and how their keys are protected; a production server requires openbao-kv + openbao-transit.
type Description struct {
	Backend       string `json:"backend"`        // "file" or "openbao-kv"
	KeyProtection string `json:"key_protection"` // "master-key", "passphrase" or "openbao-transit"
}

// Backend is what the API needs from a secret store.
type Backend interface {
	Put(name string, value []byte) error
	Get(name string) ([]byte, error)
	Exists(name string) (bool, error)
	List() ([]string, error)
	Describe() Description
}

type file struct {
	Version int               `json:"version"`
	KDF     *kdfHeader        `json:"kdf,omitempty"`
	KeyWrap *keyWrapHeader    `json:"key_wrap,omitempty"`
	Secrets map[string]record `json:"secrets"`
}

type keyWrapHeader struct {
	Scheme string `json:"scheme"`
	Mount  string `json:"mount"`
	Key    string `json:"key"`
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
	sealer Sealer
	data   file
}

// masterSealer is the in-memory master key path (development only).
type masterSealer struct {
	master     []byte
	protection string
}

func (m masterSealer) Protection() string { return m.protection }

func (m masterSealer) Seal(name string, value []byte) (Record, error) {
	salt, err := crypto.NewSalt()
	if err != nil {
		return Record{}, err
	}
	key, err := crypto.DeriveSecretKey(m.master, salt, name)
	if err != nil {
		return Record{}, err
	}
	ct, err := crypto.Encrypt(value, key, []byte(name))
	if err != nil {
		return Record{}, err
	}
	return Record{Salt: hex.EncodeToString(salt), Ciphertext: ct}, nil
}

func (m masterSealer) Open(name string, rec Record) ([]byte, error) {
	if rec.WrappedKey != "" || rec.Salt == "" {
		return nil, errors.New("secret record was not sealed with a master key")
	}
	salt, err := hex.DecodeString(rec.Salt)
	if err != nil {
		return nil, errors.New("corrupt secret record")
	}
	key, err := crypto.DeriveSecretKey(m.master, salt, name)
	if err != nil {
		return nil, err
	}
	return crypto.Decrypt(rec.Ciphertext, key, []byte(name))
}

// Open opens or creates the store. Exactly one of masterKey or passphrase must be given. A passphrase store records its Argon2id
// salt in the header; opening it with a different passphrase fails on the first secret that is read, never silently.
func Open(path string, masterKey []byte, passphrase string) (*Store, error) {
	if (masterKey == nil) == (passphrase == "") {
		return nil, errors.New("provide exactly one of a master key or a passphrase")
	}
	s, created, err := load(path)
	if err != nil {
		return nil, err
	}
	if s.data.KeyWrap != nil {
		return nil, errors.New("store holds secrets wrapped by OpenBao Transit; it cannot be opened with a master key or passphrase")
	}
	var master []byte
	protection := "master-key"
	if passphrase != "" {
		protection = "passphrase"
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
		if master, err = crypto.MasterKeyFromPassphrase(passphrase, salt); err != nil {
			return nil, err
		}
	} else {
		if s.data.KDF != nil {
			return nil, errors.New("store was created from a passphrase; it cannot be opened with a key file")
		}
		if len(masterKey) != crypto.KeySize {
			return nil, errors.New("master key must be 32 bytes")
		}
		master = append([]byte(nil), masterKey...)
	}
	s.sealer = masterSealer{master: master, protection: protection}
	if created {
		if err := s.persist(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func load(path string) (*Store, bool, error) {
	s := &Store{path: path, data: file{Version: 1, Secrets: map[string]record{}}}
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm()&0o077 != 0 {
			return nil, false, fmt.Errorf("secret store %s must not be accessible to group or others", path)
		}
		if err := json.Unmarshal(raw, &s.data); err != nil {
			return nil, false, fmt.Errorf("secret store: %w", err)
		}
		if s.data.Version != 1 {
			return nil, false, fmt.Errorf("secret store version %d unsupported", s.data.Version)
		}
		if s.data.Secrets == nil {
			s.data.Secrets = map[string]record{}
		}
		return s, false, nil
	case errors.Is(err, os.ErrNotExist):
		return s, true, nil
	default:
		return nil, false, err
	}
}

// OpenTransit opens or creates a file store whose records are sealed by a TransitSealer (envelope encryption; no master key in memory). A store
// created with a master key or passphrase, or with another Transit key, is refused.
func OpenTransit(path string, ts *TransitSealer) (*Store, error) {
	if ts == nil {
		return nil, errors.New("a transit sealer is required")
	}
	s, created, err := load(path)
	if err != nil {
		return nil, err
	}
	want := keyWrapHeader{Scheme: "openbao-transit", Mount: ts.mount, Key: ts.key}
	switch {
	case s.data.KDF != nil:
		return nil, errors.New("store was created from a passphrase; it cannot be opened with a transit key")
	case s.data.KeyWrap == nil && len(s.data.Secrets) != 0:
		return nil, errors.New("store holds secrets under a master key; it cannot be opened with a transit key")
	case s.data.KeyWrap != nil && *s.data.KeyWrap != want:
		return nil, fmt.Errorf("store is wrapped by transit key %s/%s, not %s/%s", s.data.KeyWrap.Mount, s.data.KeyWrap.Key, ts.mount, ts.key)
	}
	s.data.KeyWrap = &want
	s.sealer = ts
	if created || len(s.data.Secrets) == 0 {
		if err := s.persist(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Describe reports the file backend and its key protection.
func (s *Store) Describe() Description {
	return Description{Backend: "file", KeyProtection: s.sealer.Protection()}
}

// Exists is Has for the Backend interface (a file store cannot fail to answer).
func (s *Store) Exists(name string) (bool, error) { return s.Has(name), nil }

// List is Names for the Backend interface.
func (s *Store) List() ([]string, error) { return s.Names(), nil }

// Put stores or replaces a secret (a fresh salt and nonce every time).
func (s *Store) Put(name string, value []byte) error {
	if err := checkPut(name, value); err != nil {
		return err
	}
	rec, err := s.sealer.Seal(name, value)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, had := s.data.Secrets[name]
	s.data.Secrets[name] = rec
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

// checkPut validates a name and value for every backend.
func checkPut(name string, value []byte) error {
	if !ValidName(name) {
		return errors.New("invalid secret name")
	}
	if len(value) == 0 || len(value) > 64<<10 {
		return errors.New("secret value must be 1 byte to 64 KiB")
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
	return s.sealer.Open(name, rec)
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
