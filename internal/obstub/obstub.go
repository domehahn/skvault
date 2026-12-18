// Package obstub is a loopback stand-in for the parts of OpenBao skvault uses (KV v2 and Transit encrypt/decrypt/keys/sign), for unit tests. It
// checks the token on every request and keeps keys in memory. It is not OpenBao: the opt-in integration test runs the same code against a real
// server (SKVAULT_TEST_OPENBAO_ADDR / SKVAULT_TEST_OPENBAO_TOKEN).
package obstub

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type Server struct {
	*httptest.Server
	Token string

	mu      sync.Mutex
	kv      map[string]map[string]string // "<mount>/<path>" -> data
	aesKeys map[string][][]byte          // "<mount>/<key>" -> versions (index 0 = v1)
	edKeys  map[string][]ed25519.PrivateKey
	// Calls counts requests per operation ("kv-get", "decrypt", ...).
	Calls map[string]int
	// Fail makes every request of that operation answer 500.
	Fail map[string]bool
	// SignVersionOverride, when > 0, makes sign answer with that version label (a misbehaving server).
	SignVersionOverride int
}

// New starts the stub on loopback with a random token.
func New() *Server {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	s := &Server{Token: "stub-" + base64.RawURLEncoding.EncodeToString(b), kv: map[string]map[string]string{}, aesKeys: map[string][][]byte{},
		edKeys: map[string][]ed25519.PrivateKey{}, Calls: map[string]int{}, Fail: map[string]bool{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// AddAESKey creates (or rotates) a symmetric Transit key.
func (s *Server) AddAESKey(mount, name string) {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.aesKeys[mount+"/"+name] = append(s.aesKeys[mount+"/"+name], k)
}

// AddEd25519Key creates (or rotates) a signing Transit key and returns the latest public key.
func (s *Server) AddEd25519Key(mount, name string) ed25519.PublicKey {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.edKeys[mount+"/"+name] = append(s.edKeys[mount+"/"+name], priv)
	return pub
}

// RawKV returns a copy of a stored KV record (to inspect or tamper with it in tests).
func (s *Server) RawKV(mount, path string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]string{}
	for k, v := range s.kv[mount+"/"+path] {
		out[k] = v
	}
	return out
}

// SetRawKV overwrites a KV record.
func (s *Server) SetRawKV(mount, path string, data map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kv[mount+"/"+path] = data
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Token") != s.Token {
		writeJSON(w, 403, map[string]any{"errors": []string{"permission denied"}})
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/v1/")
	parts := strings.SplitN(p, "/", 3)
	if len(parts) < 3 {
		writeJSON(w, 404, map[string]any{"errors": []string{}})
		return
	}
	mount, op, rest := parts[0], parts[1], strings.TrimSuffix(parts[2], "/")
	opName := op
	if op == "data" {
		opName = "kv-" + strings.ToLower(r.Method)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls[opName]++
	if s.Fail[opName] {
		writeJSON(w, 500, map[string]any{"errors": []string{"injected failure"}})
		return
	}
	var in map[string]any
	if r.Method == http.MethodPost {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeJSON(w, 400, nil)
			return
		}
	}
	switch {
	case op == "data" && r.Method == http.MethodPost:
		d, _ := in["data"].(map[string]any)
		rec := map[string]string{}
		for k, v := range d {
			rec[k], _ = v.(string)
		}
		s.kv[mount+"/"+rest] = rec
		writeJSON(w, 200, map[string]any{"data": map[string]any{"version": 1}})
	case op == "data" && r.Method == http.MethodGet:
		rec, ok := s.kv[mount+"/"+rest]
		if !ok {
			writeJSON(w, 404, map[string]any{"errors": []string{}})
			return
		}
		writeJSON(w, 200, map[string]any{"data": map[string]any{"data": rec}})
	case op == "metadata" && r.URL.Query().Get("list") == "true":
		var keys []string
		pre := mount + "/" + rest + "/"
		for k := range s.kv {
			if n, ok := strings.CutPrefix(k, pre); ok && !strings.Contains(n, "/") {
				keys = append(keys, n)
			}
		}
		if len(keys) == 0 {
			writeJSON(w, 404, map[string]any{"errors": []string{}})
			return
		}
		sort.Strings(keys)
		writeJSON(w, 200, map[string]any{"data": map[string]any{"keys": keys}})
	case op == "encrypt":
		vs := s.aesKeys[mount+"/"+rest]
		pt, err := base64.StdEncoding.DecodeString(fmt.Sprint(in["plaintext"]))
		if len(vs) == 0 || err != nil {
			writeJSON(w, 400, nil)
			return
		}
		g := gcm(vs[len(vs)-1])
		n := make([]byte, g.NonceSize())
		_, _ = rand.Read(n)
		ct := g.Seal(n, n, pt, nil)
		writeJSON(w, 200, map[string]any{"data": map[string]any{"ciphertext": fmt.Sprintf("vault:v%d:%s", len(vs), base64.StdEncoding.EncodeToString(ct))}})
	case op == "decrypt":
		vs := s.aesKeys[mount+"/"+rest]
		f := strings.SplitN(fmt.Sprint(in["ciphertext"]), ":", 3)
		if len(f) != 3 || f[0] != "vault" || len(vs) == 0 {
			writeJSON(w, 400, nil)
			return
		}
		v, err := strconv.Atoi(strings.TrimPrefix(f[1], "v"))
		raw, err2 := base64.StdEncoding.DecodeString(f[2])
		if err != nil || err2 != nil || v < 1 || v > len(vs) {
			writeJSON(w, 400, nil)
			return
		}
		g := gcm(vs[v-1])
		if len(raw) < g.NonceSize() {
			writeJSON(w, 400, nil)
			return
		}
		pt, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], nil)
		if err != nil {
			writeJSON(w, 400, map[string]any{"errors": []string{"cipher: message authentication failed"}})
			return
		}
		writeJSON(w, 200, map[string]any{"data": map[string]any{"plaintext": base64.StdEncoding.EncodeToString(pt)}})
	case op == "keys" && r.Method == http.MethodGet:
		if vs, ok := s.edKeys[mount+"/"+rest]; ok {
			keys := map[string]any{}
			for i, k := range vs {
				keys[strconv.Itoa(i+1)] = map[string]any{"public_key": base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))}
			}
			writeJSON(w, 200, map[string]any{"data": map[string]any{"type": "ed25519", "latest_version": len(vs), "keys": keys}})
			return
		}
		if vs, ok := s.aesKeys[mount+"/"+rest]; ok {
			keys := map[string]any{}
			for i := range vs {
				keys[strconv.Itoa(i+1)] = 1
			}
			writeJSON(w, 200, map[string]any{"data": map[string]any{"type": "aes256-gcm96", "latest_version": len(vs), "keys": keys}})
			return
		}
		writeJSON(w, 404, map[string]any{"errors": []string{}})
	case op == "sign":
		vs := s.edKeys[mount+"/"+rest]
		msg, err := base64.StdEncoding.DecodeString(fmt.Sprint(in["input"]))
		kv, _ := in["key_version"].(float64)
		if len(vs) == 0 || err != nil || int(kv) < 1 || int(kv) > len(vs) {
			writeJSON(w, 400, nil)
			return
		}
		label := int(kv)
		if s.SignVersionOverride > 0 {
			label = s.SignVersionOverride
		}
		sig := ed25519.Sign(vs[int(kv)-1], msg)
		writeJSON(w, 200, map[string]any{"data": map[string]any{"signature": fmt.Sprintf("vault:v%d:%s", label, base64.StdEncoding.EncodeToString(sig))}})
	default:
		writeJSON(w, 404, map[string]any{"errors": []string{}})
	}
}

func gcm(k []byte) cipher.AEAD {
	b, _ := aes.NewCipher(k)
	g, _ := cipher.NewGCM(b)
	return g
}
