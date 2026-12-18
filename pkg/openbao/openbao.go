// Package openbao is skvault's client for the two OpenBao (or Vault) secrets engines it uses:
//
//   - KV version 2, the production secret backend: GET/POST {addr}/v1/{mount}/data/{path}, GET {addr}/v1/{mount}/metadata/{path}?list=true;
//   - Transit, the key custody: POST {addr}/v1/{mount}/encrypt|decrypt/{key} wraps and unwraps the per-secret data keys (envelope encryption),
//     GET {addr}/v1/{mount}/keys/{key} and POST {addr}/v1/{mount}/sign/{key} sign the audit-head anchors (the same contract as skgate's
//     TransitKeySigner and skil's TransitSigner).
//
// Every request carries the token in X-Vault-Token. The address must be https; plain http is accepted only to a loopback address (a local agent,
// tests). Redirects are never followed (the token must not travel to another origin), answers are bounded, and the body of an error answer is never
// echoed (it is not ours to log). The package imports only the standard library.
package openbao

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// maxAnswer bounds every answer read from OpenBao.
const maxAnswer = 4 << 20

// ErrNotFound is a 404 from OpenBao (a KV path without a live version).
var ErrNotFound = errors.New("openbao: not found")

// Client talks to one OpenBao server.
type Client struct {
	addr  string
	token string
	http  *http.Client
}

// Config configures a Client. Token comes from a 0600 file or the environment, never from a command-line argument.
type Config struct {
	Addr   string
	Token  string
	CAFile string       // optional CA bundle (PEM) to verify the server
	HTTP   *http.Client // optional; redirects are disabled on a copy
}

// New validates the address and returns a client.
func New(c Config) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(c.Addr, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && IsLoopbackHost(u.Hostname()))) {
		return nil, errors.New("openbao: the server must be reached over https (plain http only to a loopback address)")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("openbao: the address must not carry credentials, a path, a query or a fragment")
	}
	tok := strings.TrimSpace(c.Token)
	if tok == "" {
		return nil, errors.New("openbao: a token is required")
	}
	hc := c.HTTP
	if hc == nil {
		tcfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if c.CAFile != "" {
			pem, err := os.ReadFile(c.CAFile)
			if err != nil {
				return nil, err
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("openbao: no certificates in the CA file")
			}
			tcfg.RootCAs = pool
		}
		hc = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tcfg, Proxy: http.ProxyFromEnvironment}}
	}
	cc := *hc
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{addr: u.Scheme + "://" + u.Host, token: tok, http: &cc}, nil
}

// IsLoopbackHost reports whether h is localhost or a loopback IP.
func IsLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Loopback reports whether the client talks to a loopback address.
func (c *Client) Loopback() bool {
	u, _ := url.Parse(c.addr)
	return u != nil && IsLoopbackHost(u.Hostname())
}

// ValidName checks a mount, key or path segment: no separators, escapes, dot segments or whitespace.
func ValidName(v string) bool {
	return v != "" && v != "." && v != ".." && len(v) <= 256 && !strings.ContainsAny(v, "/?#%\\ \t\r\n\x00")
}

func validPath(p string) bool {
	if p == "" {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if !ValidName(seg) {
			return false
		}
	}
	return true
}

func escapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.addr+"/v1/"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", c.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("openbao: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return fmt.Errorf("openbao: %w", err)
	}
	if len(b) > maxAnswer {
		return errors.New("openbao: answer too large")
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return ErrNotFound
	case resp.StatusCode == http.StatusNoContent && out == nil:
		return nil
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return fmt.Errorf("openbao: server answered %s", resp.Status)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return errors.New("openbao: malformed answer")
	}
	return nil
}

// ---- KV version 2 ----

// KVPut writes data as the new version of path in the KV v2 mount.
func (c *Client) KVPut(ctx context.Context, mount, path string, data map[string]string) error {
	if !ValidName(mount) || !validPath(path) {
		return errors.New("openbao: invalid kv mount or path")
	}
	return c.do(ctx, http.MethodPost, url.PathEscape(mount)+"/data/"+escapePath(path), map[string]any{"data": data}, &struct{}{})
}

// KVGet reads the latest version of path. A missing or deleted path is ErrNotFound.
func (c *Client) KVGet(ctx context.Context, mount, path string) (map[string]string, error) {
	if !ValidName(mount) || !validPath(path) {
		return nil, errors.New("openbao: invalid kv mount or path")
	}
	var out struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, url.PathEscape(mount)+"/data/"+escapePath(path), nil, &out); err != nil {
		return nil, err
	}
	if out.Data.Data == nil {
		return nil, ErrNotFound
	}
	return out.Data.Data, nil
}

// KVList lists the keys directly under path (a missing path is an empty list).
func (c *Client) KVList(ctx context.Context, mount, path string) ([]string, error) {
	if !ValidName(mount) || !validPath(path) {
		return nil, errors.New("openbao: invalid kv mount or path")
	}
	var out struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	err := c.do(ctx, http.MethodGet, url.PathEscape(mount)+"/metadata/"+escapePath(path)+"/?list=true", nil, &out)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return out.Data.Keys, err
}

// ---- Transit ----

// TransitKey is what GET /v1/{mount}/keys/{key} reports.
type TransitKey struct {
	Type          string
	LatestVersion int
	// PublicKeys by version (asymmetric keys only).
	PublicKeys map[int][]byte
}

// TransitReadKey reads the metadata of a Transit key.
func (c *Client) TransitReadKey(ctx context.Context, mount, key string) (TransitKey, error) {
	if !ValidName(mount) || !ValidName(key) {
		return TransitKey{}, errors.New("openbao: invalid transit mount or key name")
	}
	var out struct {
		Data struct {
			Type          string                     `json:"type"`
			Keys          map[string]json.RawMessage `json:"keys"`
			LatestVersion int                        `json:"latest_version"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, url.PathEscape(mount)+"/keys/"+url.PathEscape(key), nil, &out); err != nil {
		return TransitKey{}, err
	}
	tk := TransitKey{Type: out.Data.Type, LatestVersion: out.Data.LatestVersion, PublicKeys: map[int][]byte{}}
	for v, raw := range out.Data.Keys {
		n, err := strconv.Atoi(v)
		if err != nil {
			continue
		}
		var k struct {
			PublicKey string `json:"public_key"`
		}
		if json.Unmarshal(raw, &k) == nil && k.PublicKey != "" {
			if pub, err := base64.StdEncoding.DecodeString(k.PublicKey); err == nil {
				tk.PublicKeys[n] = pub
			}
		}
	}
	return tk, nil
}

// TransitEncrypt wraps plaintext with the Transit key and returns the "vault:v<N>:..." ciphertext.
func (c *Client) TransitEncrypt(ctx context.Context, mount, key string, plaintext []byte) (string, error) {
	if !ValidName(mount) || !ValidName(key) {
		return "", errors.New("openbao: invalid transit mount or key name")
	}
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodPost, url.PathEscape(mount)+"/encrypt/"+url.PathEscape(key), map[string]string{"plaintext": base64.StdEncoding.EncodeToString(plaintext)}, &out); err != nil {
		return "", err
	}
	if !strings.HasPrefix(out.Data.Ciphertext, "vault:v") {
		return "", errors.New("openbao: malformed transit ciphertext")
	}
	return out.Data.Ciphertext, nil
}

// TransitDecrypt unwraps a "vault:v<N>:..." ciphertext.
func (c *Client) TransitDecrypt(ctx context.Context, mount, key, ciphertext string) ([]byte, error) {
	if !ValidName(mount) || !ValidName(key) {
		return nil, errors.New("openbao: invalid transit mount or key name")
	}
	if !strings.HasPrefix(ciphertext, "vault:v") {
		return nil, errors.New("openbao: not a transit ciphertext")
	}
	var out struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodPost, url.PathEscape(mount)+"/decrypt/"+url.PathEscape(key), map[string]string{"ciphertext": ciphertext}, &out); err != nil {
		return nil, err
	}
	pt, err := base64.StdEncoding.DecodeString(out.Data.Plaintext)
	if err != nil {
		return nil, errors.New("openbao: malformed transit plaintext")
	}
	return pt, nil
}

// TransitSigner signs with an ed25519 Transit key. The latest version is pinned at creation; every signature is verified locally under the pinned
// public key before it is returned, and an answer made with another version is refused (a rotation needs a restart and a new verifier key).
type TransitSigner struct {
	c          *Client
	mount, key string
	version    int
	pub        ed25519.PublicKey
}

// NewTransitSigner reads the key, requires ed25519 and pins its latest version.
func NewTransitSigner(ctx context.Context, c *Client, mount, key string) (*TransitSigner, error) {
	tk, err := c.TransitReadKey(ctx, mount, key)
	if err != nil {
		return nil, err
	}
	if tk.Type != "ed25519" {
		return nil, fmt.Errorf("openbao: transit key %q has type %q; the signing key must be ed25519", key, tk.Type)
	}
	pub, ok := tk.PublicKeys[tk.LatestVersion]
	if tk.LatestVersion < 1 || !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("openbao: transit reported no usable public key for its latest version")
	}
	return &TransitSigner{c: c, mount: mount, key: key, version: tk.LatestVersion, pub: ed25519.PublicKey(pub)}, nil
}

func (t *TransitSigner) Public() ed25519.PublicKey { return t.pub }
func (t *TransitSigner) Custody() string           { return "openbao-transit" }
func (t *TransitSigner) Version() int              { return t.version }

// Sign asks Transit to sign msg with the pinned version and verifies the answer locally.
func (t *TransitSigner) Sign(msg []byte) ([]byte, error) {
	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	in := map[string]any{"input": base64.StdEncoding.EncodeToString(msg), "key_version": t.version}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := t.c.do(ctx, http.MethodPost, url.PathEscape(t.mount)+"/sign/"+url.PathEscape(t.key), in, &out); err != nil {
		return nil, err
	}
	parts := strings.SplitN(out.Data.Signature, ":", 3)
	if len(parts) != 3 || parts[0] != "vault" {
		return nil, errors.New("openbao: malformed transit signature")
	}
	if parts[1] != "v"+strconv.Itoa(t.version) {
		return nil, fmt.Errorf("openbao: signature made with key version %s, the pinned version is v%d", parts[1], t.version)
	}
	sig, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(t.pub, msg, sig) {
		return nil, errors.New("openbao: the transit signature does not verify under the pinned public key")
	}
	return sig, nil
}
