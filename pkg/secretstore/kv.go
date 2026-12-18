package secretstore

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/domehahn/skvault/pkg/openbao"
)

// kvSchema marks a skvault record in KV; a KV entry without it (written by something else) is refused.
const kvSchema = "skvault.secret/v1"

// KVStore keeps sealed records in an OpenBao KV version 2 mount under <prefix>/<name>. The record (never the plaintext) is what OpenBao stores:
// with a TransitSealer, a reader needs both KV read and Transit decrypt permission to obtain a value.
type KVStore struct {
	c             *openbao.Client
	mount, prefix string
	sealer        Sealer
	timeout       time.Duration
}

// NewKVStore returns a KV v2 backend. prefix is one or more path segments (for example "skvault/prod").
func NewKVStore(c *openbao.Client, mount, prefix string, sealer Sealer) (*KVStore, error) {
	if c == nil || sealer == nil {
		return nil, errors.New("an OpenBao client and a sealer are required")
	}
	if !openbao.ValidName(mount) {
		return nil, errors.New("invalid kv mount name")
	}
	for _, seg := range splitPath(prefix) {
		if !openbao.ValidName(seg) {
			return nil, errors.New("invalid kv prefix")
		}
	}
	if len(splitPath(prefix)) == 0 {
		return nil, errors.New("a kv prefix is required")
	}
	return &KVStore{c: c, mount: mount, prefix: prefix, sealer: sealer, timeout: 15 * time.Second}, nil
}

func splitPath(p string) []string {
	var out []string
	cur := ""
	for i := 0; i < len(p); i++ {
		if p[i] == '/' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(p[i])
	}
	if p != "" {
		out = append(out, cur)
	}
	return out
}

func (k *KVStore) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), k.timeout)
}

func (k *KVStore) Describe() Description {
	return Description{Backend: "openbao-kv", KeyProtection: k.sealer.Protection()}
}

func (k *KVStore) Put(name string, value []byte) error {
	if err := checkPut(name, value); err != nil {
		return err
	}
	rec, err := k.sealer.Seal(name, value)
	if err != nil {
		return err
	}
	ctx, cancel := k.ctx()
	defer cancel()
	return k.c.KVPut(ctx, k.mount, k.prefix+"/"+name, map[string]string{
		"schema": kvSchema, "protection": k.sealer.Protection(), "salt": rec.Salt, "wrapped_key": rec.WrappedKey, "ciphertext": rec.Ciphertext,
	})
}

func (k *KVStore) read(name string) (Record, error) {
	if !ValidName(name) {
		return Record{}, ErrNotFound
	}
	ctx, cancel := k.ctx()
	defer cancel()
	d, err := k.c.KVGet(ctx, k.mount, k.prefix+"/"+name)
	if errors.Is(err, openbao.ErrNotFound) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, err
	}
	if d["schema"] != kvSchema || d["protection"] != k.sealer.Protection() || d["ciphertext"] == "" {
		return Record{}, fmt.Errorf("kv entry for %q is not a skvault record of this key protection", name)
	}
	return Record{Salt: d["salt"], WrappedKey: d["wrapped_key"], Ciphertext: d["ciphertext"]}, nil
}

func (k *KVStore) Get(name string) ([]byte, error) {
	rec, err := k.read(name)
	if err != nil {
		return nil, err
	}
	return k.sealer.Open(name, rec)
}

// Exists reports whether a record exists; an unreachable OpenBao is an error, never "absent".
func (k *KVStore) Exists(name string) (bool, error) {
	_, err := k.read(name)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func (k *KVStore) List() ([]string, error) {
	ctx, cancel := k.ctx()
	defer cancel()
	keys, err := k.c.KVList(ctx, k.mount, k.prefix)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(keys))
	for _, n := range keys {
		if ValidName(n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}
