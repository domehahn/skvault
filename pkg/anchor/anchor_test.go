package anchor_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skvault/internal/obstub"
	"github.com/domehahn/skvault/pkg/anchor"
	"github.com/domehahn/skvault/pkg/audit"
	"github.com/domehahn/skvault/pkg/openbao"
)

type fx struct {
	t      *testing.T
	dir    string
	auditP string
	sink   string
	al     *audit.Log
	signer anchor.Signer
	a      *anchor.Anchorer
}

func newFx(t *testing.T, signer anchor.Signer) *fx {
	t.Helper()
	f := &fx{t: t, dir: t.TempDir()}
	f.auditP, f.sink = filepath.Join(f.dir, "audit.jsonl"), filepath.Join(f.dir, "anchors.jsonl")
	var err error
	if f.al, err = audit.Open(f.auditP); err != nil {
		t.Fatal(err)
	}
	if signer == nil {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		signer = anchor.NewFileSigner(priv)
	}
	f.signer = signer
	f.reopen()
	return f
}

func (f *fx) reopen() {
	f.t.Helper()
	var err error
	if f.a, err = anchor.New(anchor.Config{Log: f.al, AuditPath: f.auditP, Sink: f.sink, Signer: f.signer, VaultID: "vault-1", Environment: "prod"}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fx) events(n int) {
	for i := 0; i < n; i++ {
		if _, err := f.al.Append(audit.Event{Action: audit.ActionSecret, Principal: "ops", SecretName: "S"}); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *fx) emit() {
	f.t.Helper()
	if _, err := f.a.Emit(false); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fx) verify(o anchor.VerifyOptions) (anchor.Report, error) {
	if o.PublicKeys == nil {
		o.PublicKeys = []ed25519.PublicKey{f.signer.Public()}
	}
	return anchor.Verify(f.sink, f.auditP, o)
}

func lines(t *testing.T, p string) []string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	out := strings.SplitAfter(string(b), "\n")
	if len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return out
}

func TestAnchorsVerifyAndTheLogMayGrow(t *testing.T) {
	f := newFx(t, nil)
	f.emit() // empty log: anchors genesis
	f.events(3)
	f.emit()
	f.emit() // unchanged head: no new anchor
	f.events(2)
	f.emit()
	f.events(4) // the log grew after the last anchor: still valid
	rep, err := f.verify(anchor.VerifyOptions{VaultID: "vault-1", MinAnchors: 3})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Anchors != 3 || rep.LastAuditSeq != 5 || rep.AuditEvents != 9 {
		t.Fatalf("%+v", rep)
	}
	// the envelope is DSSE of the registered type, signed under PAE
	var env anchor.Envelope
	_ = json.Unmarshal([]byte(lines(t, f.sink)[1]), &env)
	raw, _ := base64.StdEncoding.DecodeString(env.Payload)
	sig, _ := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if env.PayloadType != anchor.PayloadType || !ed25519.Verify(f.signer.Public(), anchor.PAE(anchor.PayloadType, raw), sig) || !bytes.Contains(raw, []byte(`"schema_version":"skvault.audit-head/v1"`)) {
		t.Fatalf("envelope: %+v", env)
	}
	// a restarted anchorer continues the anchor chain
	f.reopen()
	f.events(1)
	f.emit()
	if rep, err := f.verify(anchor.VerifyOptions{}); err != nil || rep.Anchors != 4 {
		t.Fatalf("after restart: %+v %v", rep, err)
	}
	// wrong expectations
	if _, err := f.verify(anchor.VerifyOptions{VaultID: "vault-2"}); err == nil {
		t.Fatal("another vault id accepted")
	}
	if _, err := f.verify(anchor.VerifyOptions{RequireProduction: true}); err == nil {
		t.Fatal("non-production file-key anchors accepted as production")
	}
	if _, err := f.verify(anchor.VerifyOptions{MinAnchors: 5}); err == nil {
		t.Fatal("pinned anchor count not enforced")
	}
}

func TestTruncatedAuditTailIsDetected(t *testing.T) {
	f := newFx(t, nil)
	f.events(5)
	f.emit()
	// drop the last two events: the remaining chain is internally consistent, only the anchor shows the truncation
	l := lines(t, f.auditP)
	_ = os.WriteFile(f.auditP, []byte(strings.Join(l[:3], "")), 0o600)
	if _, _, err := audit.Verify(f.auditP); err != nil {
		t.Fatalf("the truncated chain is self-consistent, so plain verify passes: %v", err)
	}
	if _, err := f.verify(anchor.VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("truncation not detected: %v", err)
	}
	// and a server restarted on the truncated log refuses to start
	al, err := audit.Open(f.auditP)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := anchor.New(anchor.Config{Log: al, AuditPath: f.auditP, Sink: f.sink, Signer: f.signer, VaultID: "vault-1", Environment: "prod"}); err == nil {
		t.Fatal("anchorer opened on a truncated log")
	}
}

func TestConsistentRewriteIsDetected(t *testing.T) {
	f := newFx(t, nil)
	f.events(3)
	f.emit()
	// rewrite the whole log consistently with different content (a valid chain of the same length)
	_ = os.Remove(f.auditP)
	al, err := audit.Open(f.auditP)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_, _ = al.Append(audit.Event{Action: audit.ActionSecret, Principal: "attacker", SecretName: "S"})
	}
	if _, _, err := audit.Verify(f.auditP); err != nil {
		t.Fatalf("rewritten chain is self-consistent: %v", err)
	}
	if _, err := f.verify(anchor.VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Fatalf("rewrite not detected: %v", err)
	}
}

func TestTamperedSinkIsRefused(t *testing.T) {
	f := newFx(t, nil)
	for i := 0; i < 3; i++ {
		f.events(1)
		f.emit()
	}
	orig := lines(t, f.sink)
	write := func(ls []string) { _ = os.WriteFile(f.sink, []byte(strings.Join(ls, "")), 0o644) }
	// a dropped anchor in the middle
	write([]string{orig[0], orig[2]})
	if _, err := f.verify(anchor.VerifyOptions{}); err == nil {
		t.Fatal("dropped anchor not detected")
	}
	// re-ordered anchors
	write([]string{orig[1], orig[0], orig[2]})
	if _, err := f.verify(anchor.VerifyOptions{}); err == nil {
		t.Fatal("re-ordered anchors accepted")
	}
	// an anchor forged with another key over a rewritten head
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	f2 := &fx{t: t, dir: f.dir, auditP: f.auditP, sink: filepath.Join(f.dir, "forged.jsonl"), al: f.al, signer: anchor.NewFileSigner(other)}
	f2.reopen()
	f2.emit()
	forged := lines(t, f2.sink)
	write(append(append([]string{}, orig...), forged[0]))
	if _, err := f.verify(anchor.VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("forged anchor accepted: %v", err)
	}
	// a modified payload under the original signature
	var env anchor.Envelope
	_ = json.Unmarshal([]byte(orig[2]), &env)
	raw, _ := base64.StdEncoding.DecodeString(env.Payload)
	env.Payload = base64.StdEncoding.EncodeToString(bytes.Replace(raw, []byte(`"audit_seq":3`), []byte(`"audit_seq":2`), 1))
	b, _ := json.Marshal(env)
	write([]string{orig[0], orig[1], string(b) + "\n"})
	if _, err := f.verify(anchor.VerifyOptions{}); err == nil {
		t.Fatal("modified anchor payload accepted")
	}
	// a truncated last line
	write([]string{orig[0], orig[1], orig[2][:len(orig[2])-5]})
	if _, err := f.verify(anchor.VerifyOptions{}); err == nil {
		t.Fatal("truncated anchor line accepted")
	}
	// the original verifies
	write(orig)
	if _, err := f.verify(anchor.VerifyOptions{MinAnchors: 3}); err != nil {
		t.Fatal(err)
	}
}

func TestTransitSignedAnchors(t *testing.T) {
	s := obstub.New()
	defer s.Close()
	pub := s.AddEd25519Key("transit", "anchor")
	c, _ := openbao.New(openbao.Config{Addr: s.URL, Token: s.Token})
	sg, err := openbao.NewTransitSigner(context.Background(), c, "transit", "anchor")
	if err != nil {
		t.Fatal(err)
	}
	f := newFx(t, sg)
	f.events(2)
	f.emit()
	rep, err := anchor.Verify(f.sink, f.auditP, anchor.VerifyOptions{PublicKeys: []ed25519.PublicKey{pub}})
	if err != nil || rep.Anchors != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	// a Transit outage stops anchoring with an error; nothing unsigned is written
	s.Fail["sign"] = true
	f.events(1)
	if _, err := f.a.Emit(false); err == nil {
		t.Fatal("anchor emitted without a signature")
	}
	if len(lines(t, f.sink)) != 1 {
		t.Fatal("a line was written for a failed anchor")
	}
}

func TestFileSignerAndKeyParsing(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k")
	_ = os.WriteFile(p, []byte(strings.Repeat("ab", 32)), 0o644)
	if _, err := anchor.LoadFileSigner(p); err == nil {
		t.Fatal("world-readable key accepted")
	}
	_ = os.Chmod(p, 0o600)
	s, err := anchor.LoadFileSigner(p)
	if err != nil || s.Custody() != "file" {
		t.Fatal(err)
	}
	if ks, err := anchor.ParsePublicKeys([]byte(strings.Repeat("cd", 32) + "\n")); err != nil || len(ks) != 1 {
		t.Fatal(err)
	}
	if _, err := anchor.ParsePublicKeys([]byte("zz")); err == nil {
		t.Fatal("bad key accepted")
	}
}

// TestRealOpenBaoTransitAnchors signs anchors through a real OpenBao Transit key (opt-in, see obstub.RealFromEnv).
func TestRealOpenBaoTransitAnchors(t *testing.T) {
	r := obstub.RealFromEnv(t)
	c, err := openbao.New(openbao.Config{Addr: r.Addr, Token: r.Token})
	if err != nil {
		t.Fatal(err)
	}
	sg, err := openbao.NewTransitSigner(context.Background(), c, "transit", r.SignKey)
	if err != nil {
		t.Fatal(err)
	}
	f := newFx(t, sg)
	f.events(3)
	f.emit()
	f.events(1)
	f.emit()
	if rep, err := f.verify(anchor.VerifyOptions{}); err != nil || rep.Anchors != 2 {
		t.Fatalf("%+v %v", rep, err)
	}
	l := lines(t, f.auditP)
	_ = os.WriteFile(f.auditP, []byte(strings.Join(l[:2], "")), 0o600)
	if _, err := f.verify(anchor.VerifyOptions{}); err == nil {
		t.Fatal("truncation not detected")
	}
}

// signHead appends a custom head signed with priv (a hostile or buggy signer that holds the real key).
func signHead(t *testing.T, sink string, priv ed25519.PrivateKey, h anchor.Head) {
	t.Helper()
	raw, _ := json.Marshal(h)
	env := anchor.Envelope{PayloadType: anchor.PayloadType, Payload: base64.StdEncoding.EncodeToString(raw),
		Signatures: []anchor.Signature{{KeyID: anchor.KeyID(priv.Public().(ed25519.PublicKey)), Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, anchor.PAE(anchor.PayloadType, raw)))}}}
	b, _ := json.Marshal(env)
	fh, _ := os.OpenFile(sink, os.O_WRONLY|os.O_APPEND, 0o644)
	_, _ = fh.Write(append(b, '\n'))
	fh.Close()
}

func payloadDigest(t *testing.T, line string) (anchor.Head, string) {
	var env anchor.Envelope
	if err := json.Unmarshal([]byte(line), &env); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(env.Payload)
	var h anchor.Head
	_ = json.Unmarshal(raw, &h)
	s := sha256.Sum256(raw)
	return h, "sha256:" + hex.EncodeToString(s[:])
}

func TestAnchorSignatureChainAndSequenceAreEachEnforced(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	base := func() *fx {
		f := newFx(t, anchor.NewFileSigner(priv))
		f.events(1)
		f.emit()
		f.events(1)
		f.emit()
		return f
	}
	// a payload changed after signing (even one that is otherwise consistent) fails on the signature
	f := base()
	ls := lines(t, f.sink)
	var env anchor.Envelope
	_ = json.Unmarshal([]byte(ls[1]), &env)
	raw, _ := base64.StdEncoding.DecodeString(env.Payload)
	var h anchor.Head
	_ = json.Unmarshal(raw, &h)
	h.IssuedAt = "2099-01-01T00:00:00Z"
	raw2, _ := json.Marshal(h)
	env.Payload = base64.StdEncoding.EncodeToString(raw2)
	b, _ := json.Marshal(env)
	_ = os.WriteFile(f.sink, []byte(ls[0]+string(b)+"\n"), 0o644)
	if _, err := f.verify(anchor.VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("re-dated anchor accepted: %v", err)
	}
	// a correctly signed anchor that continues another anchor history (prev_anchor) is refused
	f = base()
	ls = lines(t, f.sink)
	last, _ := payloadDigest(t, ls[1])
	h3 := last
	h3.AnchorSeq, h3.PrevAnchor = 3, "sha256:"+strings.Repeat("0", 64)
	signHead(t, f.sink, priv, h3)
	if _, err := f.verify(anchor.VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "prev_anchor") {
		t.Fatalf("anchor of another history accepted: %v", err)
	}
	// a correctly chained anchor that skips sequence numbers is refused
	f = base()
	ls = lines(t, f.sink)
	last, d := payloadDigest(t, ls[1])
	h4 := last
	h4.AnchorSeq, h4.PrevAnchor = 7, d
	signHead(t, f.sink, priv, h4)
	if _, err := f.verify(anchor.VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "anchor_seq") {
		t.Fatalf("skipped anchor sequence accepted: %v", err)
	}
	// and the correct continuation is accepted
	f = base()
	ls = lines(t, f.sink)
	last, d = payloadDigest(t, ls[1])
	h5 := last
	h5.AnchorSeq, h5.PrevAnchor = 3, d
	signHead(t, f.sink, priv, h5)
	if _, err := f.verify(anchor.VerifyOptions{}); err != nil {
		t.Fatal(err)
	}
}
