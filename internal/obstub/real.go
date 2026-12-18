package obstub

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"
)

// Real is an opt-in real OpenBao server for integration tests: SKVAULT_TEST_OPENBAO_ADDR and SKVAULT_TEST_OPENBAO_TOKEN (for example a dev-mode
// container on loopback). Without them the calling test is skipped with the reason.
type Real struct {
	Addr, Token string
	// WrapKey is a fresh aes256-gcm96 Transit key and SignKey a fresh ed25519 Transit key, both in mount "transit"; KVPrefix is a fresh path
	// in the KV v2 mount "secret".
	WrapKey, SignKey, KVPrefix string
}

// RealFromEnv prepares a Real or skips t.
func RealFromEnv(t *testing.T) *Real {
	t.Helper()
	addr, tok := os.Getenv("SKVAULT_TEST_OPENBAO_ADDR"), os.Getenv("SKVAULT_TEST_OPENBAO_TOKEN")
	if addr == "" || tok == "" {
		t.Skip("real OpenBao integration test: set SKVAULT_TEST_OPENBAO_ADDR and SKVAULT_TEST_OPENBAO_TOKEN (e.g. a dev-mode container on loopback) to run it")
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	sfx := hex.EncodeToString(b)
	r := &Real{Addr: addr, Token: tok, WrapKey: "skvault-test-wrap-" + sfx, SignKey: "skvault-test-anchor-" + sfx, KVPrefix: "skvault-test/" + sfx}
	hc := &http.Client{Timeout: 10 * time.Second}
	call := func(method, path string, body any, okCodes ...int) int {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, addr+"/v1/"+path, bytes.NewReader(raw))
		req.Header.Set("X-Vault-Token", tok)
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("openbao %s %s: %v", method, path, err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// enable transit (400 when it is already mounted)
	if c := call("POST", "sys/mounts/transit", map[string]any{"type": "transit"}); c != 204 && c != 200 && c != 400 {
		t.Fatalf("enable transit: HTTP %d", c)
	}
	if c := call("POST", "transit/keys/"+r.WrapKey, map[string]any{"type": "aes256-gcm96"}); c/100 != 2 {
		t.Fatalf("create wrap key: HTTP %d", c)
	}
	if c := call("POST", "transit/keys/"+r.SignKey, map[string]any{"type": "ed25519"}); c/100 != 2 {
		t.Fatalf("create sign key: HTTP %d", c)
	}
	return r
}
