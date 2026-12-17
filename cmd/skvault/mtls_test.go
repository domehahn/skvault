package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/domehahn/skvault/pkg/client"
)

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func issue(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, usage x509.ExtKeyUsage, isCA bool) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, IsCA: isCA, BasicConstraintsValid: true, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	if isCA {
		tpl.KeyUsage |= x509.KeyUsageCertSign
		tpl.ExtKeyUsage = nil
	}
	parent, signer := tpl, k
	if ca != nil {
		parent, signer = ca, caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k, der
}

func TestMutualTLSIsEnforcedWhenAClientCAIsConfigured(t *testing.T) {
	d := newDeployment(t)
	dir := d.dir
	ca, caKey, caDER := issue(t, nil, nil, "test-ca", 0, true)
	_, sk, sDER := issue(t, ca, caKey, "skvault", x509.ExtKeyUsageServerAuth, false)
	_, ck, cDER := issue(t, ca, caKey, "skrun", x509.ExtKeyUsageClientAuth, false)
	// a client certificate from an unrelated CA
	ca2, ca2Key, _ := issue(t, nil, nil, "evil-ca", 0, true)
	_, ek, eDER := issue(t, ca2, ca2Key, "skrun", x509.ExtKeyUsageClientAuth, false)

	p := func(n string) string { return filepath.Join(dir, n) }
	writePEM(t, p("ca.pem"), "CERTIFICATE", caDER)
	writePEM(t, p("srv.pem"), "CERTIFICATE", sDER)
	skb, _ := x509.MarshalECPrivateKey(sk)
	writePEM(t, p("srv.key"), "EC PRIVATE KEY", skb)
	writePEM(t, p("cli.pem"), "CERTIFICATE", cDER)
	ckb, _ := x509.MarshalECPrivateKey(ck)
	writePEM(t, p("cli.key"), "EC PRIVATE KEY", ckb)
	writePEM(t, p("evil.pem"), "CERTIFICATE", eDER)
	ekb, _ := x509.MarshalECPrivateKey(ek)
	writePEM(t, p("evil.key"), "EC PRIVATE KEY", ekb)

	proc := exec.Command(bin, "serve", "--dir", p("data"), "--environment", "prod", "--principals", d.principalsPath, "--gate-keys", d.gateKeyPath,
		"--master-key-file", d.key, "--listen", d.addr, "--tls-cert", p("srv.pem"), "--tls-key", p("srv.key"), "--client-ca", p("ca.pem"))
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proc.Process.Signal(os.Interrupt); _ = proc.Wait() }()

	good, err := client.HTTPClient(p("ca.pem"), p("cli.pem"), p("cli.key"))
	if err != nil {
		t.Fatal(err)
	}
	var lastErr error
	up := false
	for i := 0; i < 100; i++ {
		var r *http.Response
		if r, lastErr = good.Get("https://" + d.addr + "/healthz"); lastErr == nil {
			r.Body.Close()
			up = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !up {
		t.Fatalf("mTLS server not reachable with a valid client certificate: %v", lastErr)
	}
	// no client certificate
	noCert, _ := client.HTTPClient(p("ca.pem"), "", "")
	if r, err := noCert.Get("https://" + d.addr + "/healthz"); err == nil {
		r.Body.Close()
		t.Fatal("connection without a client certificate accepted")
	}
	// certificate from another CA
	evil, _ := client.HTTPClient(p("ca.pem"), p("evil.pem"), p("evil.key"))
	if r, err := evil.Get("https://" + d.addr + "/healthz"); err == nil {
		r.Body.Close()
		t.Fatal("client certificate from an untrusted CA accepted")
	}
	// the client does not trust a server it has no CA for
	untrusting, _ := client.HTTPClient("", p("cli.pem"), p("cli.key"))
	if r, err := untrusting.Get("https://" + d.addr + "/healthz"); err == nil {
		r.Body.Close()
		t.Fatal("server certificate accepted without pinned CA")
	}
	// mTLS is in addition to the bearer token, not instead of it
	c := &client.Client{BaseURL: "https://" + d.addr, Token: "skvp_wrong", HTTP: good}
	if _, err := c.Redeem(context.Background(), "skv_x", "y", "z", ""); err == nil {
		t.Fatal("a valid client certificate alone must not authenticate")
	}
	// with the token the request is authenticated (denied only because the lease does not exist)
	c.Token = d.runner
	if _, err := c.Redeem(context.Background(), "skv_x", "sha256:y", "z", ""); err == nil {
		t.Fatal("unknown lease redeemed")
	} else if e, ok := err.(*client.Error); !ok || e.Status != 403 {
		t.Fatalf("expected an authenticated 403 denial, got %v", err)
	}
}
