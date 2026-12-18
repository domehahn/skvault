package auth_test

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"testing"

	"github.com/domehahn/skvault/internal/testkit"
	"github.com/domehahn/skvault/pkg/auth"
)

func withCert(r *http.Request, c *x509.Certificate) *http.Request {
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}, VerifiedChains: [][]*x509.Certificate{{c}}}
	return r
}

func TestParseCertIdentities(t *testing.T) {
	for name, raw := range map[string]string{
		"neither token nor cert":   `{"principals":[{"name":"a","role":"runner"}]}`,
		"bad identity kind":        `{"principals":[{"name":"a","role":"runner","cert_identity":"email:a@b"}]}`,
		"identity with whitespace": `{"principals":[{"name":"a","role":"runner","cert_identity":"cn:a b"}]}`,
		"duplicate identity":       `{"principals":[{"name":"a","role":"runner","cert_identity":"cn:x"},{"name":"b","role":"issuer","cert_identity":"cn:x"}]}`,
		"pin without identity":     `{"principals":[{"name":"a","role":"runner","token_sha256":"` + hex.EncodeToString(make([]byte, 32)) + `","cert_sha256":"` + hex.EncodeToString(make([]byte, 32)) + `"}]}`,
		"upper-case pin":           `{"principals":[{"name":"a","role":"runner","cert_identity":"cn:a","cert_sha256":"` + "AB" + hex.EncodeToString(make([]byte, 31)) + `"}]}`,
	} {
		if _, err := auth.Parse([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r, err := auth.Parse([]byte(`{"principals":[{"name":"a","role":"runner","cert_identity":"cn:a"},{"name":"b","role":"issuer","cert_identity":"uri:spiffe://x/b"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.BearerOnly()) != 0 {
		t.Fatal("cert principals reported as bearer-only")
	}
}

func TestCertMatching(t *testing.T) {
	ca := testkit.NewCA("ca")
	leaf := ca.Leaf("worker-7", []string{"spiffe://chain/skrun"}, false)
	c := leaf.Leaf
	sum := sha256.Sum256(c.Raw)
	pin := hex.EncodeToString(sum[:])
	for _, tc := range []struct {
		p    auth.Principal
		want bool
	}{
		{auth.Principal{CertIdentity: "uri:spiffe://chain/skrun"}, true},
		{auth.Principal{CertIdentity: "uri:spiffe://chain/skrun2"}, false},
		{auth.Principal{CertIdentity: "cn:worker-7"}, true},
		{auth.Principal{CertIdentity: "cn:spiffe://chain/skrun"}, false}, // the kind is part of the identity
		{auth.Principal{CertIdentity: "dns:worker-7"}, false},
		{auth.Principal{CertIdentity: "uri:spiffe://chain/skrun", CertSHA256: pin}, true},
		{auth.Principal{CertIdentity: "uri:spiffe://chain/skrun", CertSHA256: hex.EncodeToString(make([]byte, 32))}, false},
		{auth.Principal{}, false},
	} {
		if got := tc.p.CertMatches(c); got != tc.want {
			t.Errorf("%+v: %v", tc.p, got)
		}
	}
	// an unverified certificate (no verified chain) is never used
	r, _ := auth.Parse([]byte(`{"principals":[{"name":"a","role":"runner","cert_identity":"cn:worker-7"}]}`))
	req, _ := http.NewRequest("GET", "https://x", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}}
	if _, err := r.AuthenticateRequest(req, true); !errors.Is(err, auth.ErrCertRequired) {
		t.Fatalf("unverified certificate: %v", err)
	}
	req, _ = http.NewRequest("GET", "https://x", nil)
	if p, err := r.AuthenticateRequest(withCert(req, c), true); err != nil || p.Name != "a" {
		t.Fatalf("%v %v", p, err)
	}
	// a malformed Authorization header is refused even with a good certificate
	req, _ = http.NewRequest("GET", "https://x", nil)
	req.Header.Set("Authorization", "Basic abc")
	if _, err := r.AuthenticateRequest(withCert(req, c), true); err == nil {
		t.Fatal("Basic header accepted")
	}
}
