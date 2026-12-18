// Package anchor emits and verifies signed audit-head anchors: external evidence of how far skvault's audit chain reached at a point in time.
//
// The audit chain (pkg/audit) detects any edit, insertion or re-ordering inside the log, but a writer with file access can truncate the tail or
// rewrite the whole file consistently. An anchor closes that gap: periodically the server signs its current head (sequence and hash) as a DSSE
// envelope of payload type PayloadType and appends it to a sink file that the operator ships off the host and pins (WORM storage, the ADP evidence
// store, a ticket). Anchors chain to each other (anchor_seq is gap-free and prev_anchor is the SHA-256 of the previous anchor's payload), so an
// anchor cannot be dropped from the sink unnoticed either.
//
// Verify checks a sink against a public key and an audit log: every signature, the anchor chain, and that the log still contains, at every
// anchored sequence, exactly the anchored hash. A log shorter than an anchored sequence was truncated; another hash at an anchored sequence means
// the log was rewritten. Both are errors.
//
// In production the anchor key is an OpenBao Transit ed25519 key (openbao.TransitSigner): the private key never exists in skvault, so an attacker
// who controls the host can stop new anchors but cannot forge anchors over a rewritten log.
package anchor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/domehahn/skvault/pkg/audit"
)

const (
	// PayloadType is the DSSE payloadType of an audit-head anchor, signer purpose "audit-anchor" (a new type, documented in docs/AUDIT_ANCHOR.md;
	// it still has to be added to the skillspec registry docs/payload-types.md).
	PayloadType = "application/vnd.skvault.audit-head.v1+json"
	// SchemaVersion is the schema_version of the payload.
	SchemaVersion = "skvault.audit-head/v1"
	// maxLine bounds one anchor line.
	maxLine = 64 << 10
)

// Head is the signed payload.
type Head struct {
	SchemaVersion string `json:"schema_version"`
	VaultID       string `json:"vault_id"`
	Environment   string `json:"environment"`
	Production    bool   `json:"production"`
	AnchorSeq     uint64 `json:"anchor_seq"`
	PrevAnchor    string `json:"prev_anchor"`
	AuditSeq      uint64 `json:"audit_seq"`
	AuditHead     string `json:"audit_head"`
	IssuedAt      string `json:"issued_at"`
	KeyID         string `json:"key_id"`
	KeyCustody    string `json:"key_custody"`
}

// Signature and Envelope are a DSSE envelope.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type Envelope struct {
	Payload     string      `json:"payload"`
	PayloadType string      `json:"payloadType"`
	Signatures  []Signature `json:"signatures"`
}

// PAE is the DSSE pre-authentication encoding.
func PAE(payloadType string, payload []byte) []byte {
	return append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))), payload...)
}

// KeyID is sha256:<hex of the raw public key>.
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(s[:])
}

// Signer signs anchors. openbao.TransitSigner and FileSigner implement it.
type Signer interface {
	Public() ed25519.PublicKey
	Sign(msg []byte) ([]byte, error)
	Custody() string
}

// FileSigner is an Ed25519 key from a file (development only; a production server refuses it).
type FileSigner struct{ priv ed25519.PrivateKey }

// LoadFileSigner reads a 32-byte seed in hex from a file only its owner can read.
func LoadFileSigner(path string) (*FileSigner, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("anchor key file %s must not be accessible to group or others (chmod 600)", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("anchor key file must hold a 32-byte Ed25519 seed in hex")
	}
	return &FileSigner{priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// NewFileSigner wraps a private key (tests).
func NewFileSigner(priv ed25519.PrivateKey) *FileSigner { return &FileSigner{priv: priv} }

func (f *FileSigner) Public() ed25519.PublicKey { return f.priv.Public().(ed25519.PublicKey) }
func (f *FileSigner) Sign(msg []byte) ([]byte, error) {
	return ed25519.Sign(f.priv, msg), nil
}
func (f *FileSigner) Custody() string { return "file" }

// Config wires an Anchorer.
type Config struct {
	Log         *audit.Log
	AuditPath   string
	Sink        string
	Signer      Signer
	VaultID     string
	Environment string
	Production  bool
	Now         func() time.Time
}

// Anchorer appends anchors to the sink. It is safe for concurrent use.
type Anchorer struct {
	cfg       Config
	mu        sync.Mutex
	anchorSeq uint64
	prev      string
	lastSeq   uint64
	lastHead  string
	emitted   bool
}

// New opens the sink. An existing sink is verified first, against the signer's key and the audit log: a server whose audit log no longer
// contains an anchored head (truncated or rewritten while it was down) refuses to start.
func New(c Config) (*Anchorer, error) {
	if c.Log == nil || c.AuditPath == "" || c.Sink == "" || c.Signer == nil || c.VaultID == "" || c.Environment == "" {
		return nil, errors.New("anchor: log, audit path, sink, signer, vault id and environment are required")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	a := &Anchorer{cfg: c, prev: ""}
	if fi, err := os.Stat(c.Sink); err == nil {
		if fi.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("anchor: sink %s must not be writable by group or others", c.Sink)
		}
		rep, err := Verify(c.Sink, c.AuditPath, VerifyOptions{PublicKeys: []ed25519.PublicKey{c.Signer.Public()}, VaultID: c.VaultID})
		if err != nil {
			return nil, fmt.Errorf("anchor: existing sink does not verify against this key and audit log: %w", err)
		}
		a.anchorSeq, a.prev, a.lastSeq, a.lastHead, a.emitted = rep.Anchors, rep.LastPayloadDigest, rep.LastAuditSeq, rep.LastAuditHead, rep.Anchors > 0
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(c.Sink, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	return a, f.Close()
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// Emit signs the current audit head and appends it to the sink, unless the head is unchanged since the last anchor and force is false. It
// returns the anchored head.
func (a *Anchorer) Emit(force bool) (*Head, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	seq, head := a.cfg.Log.Head()
	if a.emitted && !force && seq == a.lastSeq && head == a.lastHead {
		return nil, nil
	}
	pub := a.cfg.Signer.Public()
	h := Head{SchemaVersion: SchemaVersion, VaultID: a.cfg.VaultID, Environment: a.cfg.Environment, Production: a.cfg.Production,
		AnchorSeq: a.anchorSeq + 1, PrevAnchor: a.prev, AuditSeq: seq, AuditHead: head, IssuedAt: a.cfg.Now().UTC().Format(time.RFC3339Nano),
		KeyID: KeyID(pub), KeyCustody: a.cfg.Signer.Custody()}
	raw, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	sig, err := a.cfg.Signer.Sign(PAE(PayloadType, raw))
	if err != nil {
		return nil, fmt.Errorf("anchor: signing failed: %w", err)
	}
	if !ed25519.Verify(pub, PAE(PayloadType, raw), sig) {
		return nil, errors.New("anchor: the signer returned a signature that does not verify")
	}
	line, err := json.Marshal(Envelope{Payload: base64.StdEncoding.EncodeToString(raw), PayloadType: PayloadType,
		Signatures: []Signature{{KeyID: h.KeyID, Sig: base64.StdEncoding.EncodeToString(sig)}}})
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(a.cfg.Sink, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	a.anchorSeq, a.prev, a.lastSeq, a.lastHead, a.emitted = h.AnchorSeq, digest(raw), seq, head, true
	return &h, nil
}

// Run emits an anchor every interval (when the head moved) until ctx ends, and a final one on the way out. errf receives failures.
func (a *Anchorer) Run(ctx context.Context, interval time.Duration, errf func(error)) {
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if _, err := a.Emit(false); err != nil && errf != nil {
			errf(err)
		}
		select {
		case <-ctx.Done():
			if _, err := a.Emit(false); err != nil && errf != nil {
				errf(err)
			}
			return
		case <-t.C:
		}
	}
}

// VerifyOptions are the verifier's expectations.
type VerifyOptions struct {
	// PublicKeys are the accepted anchor keys (several during a rotation overlap). Required.
	PublicKeys []ed25519.PublicKey
	// VaultID, when set, must be the vault_id of every anchor.
	VaultID string
	// RequireProduction refuses anchors of a non-production server or a key outside OpenBao Transit.
	RequireProduction bool
	// MinAnchors refuses a sink with fewer anchors (a pinned count: detects a truncated sink).
	MinAnchors uint64
}

// Report is what Verify established.
type Report struct {
	Anchors           uint64 `json:"anchors"`
	LastAuditSeq      uint64 `json:"last_audit_seq"`
	LastAuditHead     string `json:"last_audit_head"`
	LastPayloadDigest string `json:"last_anchor_digest"`
	AuditEvents       uint64 `json:"audit_events"`
	AuditHead         string `json:"audit_head"`
}

func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

// VerifyEnvelope checks one anchor envelope against the keys and returns its payload and payload bytes.
func VerifyEnvelope(env Envelope, keys []ed25519.PublicKey) (Head, []byte, error) {
	if env.PayloadType != PayloadType {
		return Head{}, nil, fmt.Errorf("payloadType %q is not an audit-head anchor", env.PayloadType)
	}
	if strings.ContainsAny(env.Payload, "\r\n") {
		return Head{}, nil, errors.New("payload is not canonical base64")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return Head{}, nil, errors.New("payload is not canonical base64")
	}
	var signer ed25519.PublicKey
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		for _, k := range keys {
			if s.KeyID == KeyID(k) && ed25519.Verify(k, PAE(env.PayloadType, raw), sig) {
				signer = k
			}
		}
		if signer != nil {
			break
		}
	}
	if signer == nil {
		return Head{}, nil, errors.New("no valid signature from a pinned anchor key")
	}
	var h Head
	if err := decodeStrict(raw, &h); err != nil {
		return Head{}, nil, fmt.Errorf("payload: %w", err)
	}
	switch {
	case h.SchemaVersion != SchemaVersion:
		return Head{}, nil, fmt.Errorf("schema_version %q", h.SchemaVersion)
	case h.KeyID != KeyID(signer):
		return Head{}, nil, errors.New("payload key_id does not name the signing key")
	case h.AuditHead == "" || h.VaultID == "":
		return Head{}, nil, errors.New("anchor without audit head or vault id")
	}
	if _, err := time.Parse(time.RFC3339Nano, h.IssuedAt); err != nil {
		return Head{}, nil, errors.New("issued_at is not RFC 3339")
	}
	return h, raw, nil
}

// Verify checks the anchor sink and the audit log together (see the package comment).
func Verify(sinkPath, auditPath string, o VerifyOptions) (Report, error) {
	var rep Report
	if len(o.PublicKeys) == 0 {
		return rep, errors.New("anchor: at least one pinned public key is required")
	}
	f, err := os.Open(sinkPath)
	if err != nil {
		return rep, err
	}
	defer f.Close()
	want := map[uint64]string{}
	br := bufio.NewReader(f)
	var lastIssued time.Time
	for {
		line, rerr := br.ReadBytes('\n')
		if len(line) > maxLine {
			return rep, fmt.Errorf("anchor %d: line too long", rep.Anchors+1)
		}
		if len(line) > 0 {
			if line[len(line)-1] != '\n' {
				return rep, fmt.Errorf("anchor %d: truncated (no newline)", rep.Anchors+1)
			}
			var env Envelope
			if err := decodeStrict(line, &env); err != nil {
				return rep, fmt.Errorf("anchor %d: %w", rep.Anchors+1, err)
			}
			h, raw, err := VerifyEnvelope(env, o.PublicKeys)
			if err != nil {
				return rep, fmt.Errorf("anchor %d: %w", rep.Anchors+1, err)
			}
			issued, _ := time.Parse(time.RFC3339Nano, h.IssuedAt)
			switch {
			case h.AnchorSeq != rep.Anchors+1:
				return rep, fmt.Errorf("anchor %d: anchor_seq %d (missing, duplicated or re-ordered anchor)", rep.Anchors+1, h.AnchorSeq)
			case h.PrevAnchor != rep.LastPayloadDigest:
				return rep, fmt.Errorf("anchor %d: prev_anchor does not match the preceding anchor", h.AnchorSeq)
			case o.VaultID != "" && h.VaultID != o.VaultID:
				return rep, fmt.Errorf("anchor %d: vault_id %q", h.AnchorSeq, h.VaultID)
			case o.RequireProduction && (!h.Production || h.KeyCustody != "openbao-transit"):
				return rep, fmt.Errorf("anchor %d: not a production anchor signed through OpenBao Transit", h.AnchorSeq)
			case rep.Anchors > 0 && h.AuditSeq < rep.LastAuditSeq:
				return rep, fmt.Errorf("anchor %d: audit_seq %d goes backwards from %d", h.AnchorSeq, h.AuditSeq, rep.LastAuditSeq)
			case rep.Anchors > 0 && issued.Before(lastIssued):
				return rep, fmt.Errorf("anchor %d: issued_at goes backwards", h.AnchorSeq)
			}
			if prev, ok := want[h.AuditSeq]; ok && prev != h.AuditHead {
				return rep, fmt.Errorf("anchor %d: two anchors pin different hashes for audit seq %d", h.AnchorSeq, h.AuditSeq)
			}
			want[h.AuditSeq] = h.AuditHead
			rep.Anchors, rep.LastPayloadDigest, rep.LastAuditSeq, rep.LastAuditHead, lastIssued = h.AnchorSeq, digest(raw), h.AuditSeq, h.AuditHead, issued
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rep, rerr
		}
	}
	if rep.Anchors < o.MinAnchors {
		return rep, fmt.Errorf("the sink holds %d anchors, at least %d are pinned: anchors were removed", rep.Anchors, o.MinAnchors)
	}
	n, head, err := audit.VerifyAnchored(auditPath, want)
	rep.AuditEvents, rep.AuditHead = n, head
	if err != nil {
		return rep, fmt.Errorf("audit log against the anchors: %w", err)
	}
	return rep, nil
}

// ParsePublicKeys reads anchor public keys: a hex key per line, or a JSON {"keys":[{"public_key_hex": "..."}]}.
func ParsePublicKeys(raw []byte) ([]ed25519.PublicKey, error) {
	trim := bytes.TrimSpace(raw)
	var hexes []string
	if len(trim) > 0 && trim[0] == '{' {
		var ks struct {
			Keys []struct {
				PublicKeyHex string `json:"public_key_hex"`
			} `json:"keys"`
		}
		if err := json.Unmarshal(trim, &ks); err != nil {
			return nil, err
		}
		for _, k := range ks.Keys {
			hexes = append(hexes, k.PublicKeyHex)
		}
	} else {
		hexes = strings.Fields(string(trim))
	}
	var out []ed25519.PublicKey
	for _, h := range hexes {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, errors.New("anchor key: a 32-byte Ed25519 public key in hex is required")
		}
		out = append(out, ed25519.PublicKey(b))
	}
	if len(out) == 0 {
		return nil, errors.New("anchor key: none given")
	}
	return out, nil
}
