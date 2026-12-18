// Package gateauth verifies a skgate execution authorization (DSSE, payload type
// application/vnd.skgate.execution-authorization.v1+json, schema skgate.execution-authorization/v1) the same strict way skrun does:
//
//   - Ed25519 over PAE(payloadType, payload), canonical base64, the payload type is part of the signed bytes
//   - the signing key must be in the operator-pinned key set, not revoked, inside its window now and at issued_at, and its key_id
//     must be sha256:<hex of the public key>; the payload's key_id must name that same key
//   - no unknown and no duplicate JSON members
//   - audience skrun, bounded lifetime (<= 1h), not expired, not issued in the future, runtime_policy bound to the artifact digest
//
// A valid authorization says: this run, of this admitted artifact, may execute, until expiry, with these allowed secrets. skvault
// issues a lease only for a secret named in runtime_policy.allowed_secrets.
package gateauth

import (
	"bytes"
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
	"time"

	"github.com/domehahn/skvault/pkg/treedigest"
)

const (
	PayloadType   = "application/vnd.skgate.execution-authorization.v1+json"
	SchemaVersion = "skgate.execution-authorization/v1"
	Audience      = "skrun"

	MaxLifetime = time.Hour
	MaxUses     = 10
	clockSkew   = 60 * time.Second
	maxPayload  = 1 << 20
)

type Envelope struct {
	Payload     string      `json:"payload"`
	PayloadType string      `json:"payloadType"`
	Signatures  []Signature `json:"signatures"`
}

type Signature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

type RuntimePolicy struct {
	SchemaVersion       string   `json:"schema_version"`
	ArtifactDigest      string   `json:"artifact_digest"`
	AllowedCommands     []string `json:"allowed_commands"`
	AllowedSecrets      []string `json:"allowed_secrets"`
	AllowWorkspaceWrite bool     `json:"allow_workspace_write"`
	AllowNetwork        bool     `json:"allow_network"`
	TimeoutSeconds      int      `json:"timeout_seconds"`
	MaxOutputBytes      int64    `json:"max_output_bytes"`
}

type ExecutablePin struct {
	Command string `json:"command"`
	Path    string `json:"path"`
	SHA256  string `json:"sha256,omitempty"`
}

// Authorization is the verified payload.
type Authorization struct {
	SchemaVersion   string          `json:"schema_version"`
	AuthorizationID string          `json:"authorization_id"`
	DecisionID      string          `json:"decision_id"`
	Audience        string          `json:"audience"`
	Environment     string          `json:"environment"`
	Tenant          string          `json:"tenant,omitempty"`
	ArtifactDigest  string          `json:"artifact_digest"`
	PackageDigest   string          `json:"package_digest,omitempty"`
	PolicyDigest    string          `json:"policy_digest"`
	RunID           string          `json:"run_id"`
	TaskID          string          `json:"task_id,omitempty"`
	Commands        []string        `json:"commands"`
	MaxUses         int             `json:"max_uses"`
	IssuedAt        string          `json:"issued_at"`
	ExpiresAt       string          `json:"expires_at"`
	IssuedBy        string          `json:"issued_by"`
	KeyID           string          `json:"key_id"`
	RuntimePolicy   RuntimePolicy   `json:"runtime_policy"`
	Executables     []ExecutablePin `json:"executables,omitempty"`
}

// Expires returns the parsed expiry (valid after Verify).
func (a *Authorization) Expires() time.Time { t, _ := time.Parse(time.RFC3339, a.ExpiresAt); return t }

// AllowsSecret reports whether name is in the authorization's runtime policy.
func (a *Authorization) AllowsSecret(name string) bool {
	for _, s := range a.RuntimePolicy.AllowedSecrets {
		if s == name {
			return true
		}
	}
	return false
}

// Key is one trusted skgate decision public key.
type Key struct {
	KeyID        string `json:"key_id"`
	PublicKeyHex string `json:"public_key_hex"`
	NotBefore    string `json:"not_before,omitempty"`
	NotAfter     string `json:"not_after,omitempty"`
	Revoked      bool   `json:"revoked,omitempty"`

	pub ed25519.PublicKey
	nb  time.Time
	na  time.Time
}

// KeySet is the set of trusted keys (same JSON shape as skrun's --skgate-key-file key set).
type KeySet struct {
	Keys []*Key `json:"keys"`
}

// KeyID is sha256:<hex of the raw public key>.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// LoadKeySet reads either a single hex public key or a JSON key set.
func LoadKeySet(path string) (*KeySet, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseKeySet(raw)
}

func ParseKeySet(raw []byte) (*KeySet, error) {
	trim := bytes.TrimSpace(raw)
	var ks KeySet
	if len(trim) > 0 && trim[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(trim))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&ks); err != nil {
			return nil, fmt.Errorf("key set: %w", err)
		}
	} else {
		ks.Keys = []*Key{{PublicKeyHex: string(trim)}}
	}
	if len(ks.Keys) == 0 {
		return nil, errors.New("key set is empty")
	}
	for _, k := range ks.Keys {
		b, err := hex.DecodeString(k.PublicKeyHex)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, errors.New("key set: public_key_hex must be a 32-byte Ed25519 key in hex")
		}
		k.pub = ed25519.PublicKey(b)
		if k.KeyID == "" {
			k.KeyID = KeyID(k.pub)
		} else if k.KeyID != KeyID(k.pub) {
			return nil, fmt.Errorf("key set: key_id %s does not match its public key", k.KeyID)
		}
		var perr error
		if k.NotBefore != "" {
			if k.nb, perr = time.Parse(time.RFC3339, k.NotBefore); perr != nil {
				return nil, errors.New("key set: bad not_before")
			}
		}
		if k.NotAfter != "" {
			if k.na, perr = time.Parse(time.RFC3339, k.NotAfter); perr != nil {
				return nil, errors.New("key set: bad not_after")
			}
		}
	}
	return &ks, nil
}

// FeedKey selects the skgate decision key that signs the revocation feed: the key with keyID, or (keyID empty) the only key of the set that
// is valid at now. It refuses a revoked key or one outside its window.
func (ks *KeySet) FeedKey(keyID string, now time.Time) (ed25519.PublicKey, string, error) {
	var found *Key
	n := 0
	for _, k := range ks.Keys {
		if (keyID == "" && k.validAt(now)) || (keyID != "" && k.KeyID == keyID) {
			found, n = k, n+1
		}
	}
	switch {
	case n == 0:
		return nil, "", errors.New("key set: no such decision key for the revocation feed")
	case n > 1:
		return nil, "", errors.New("key set: several decision keys are valid; name the feed key with its key id")
	case !found.validAt(now):
		return nil, "", errors.New("key set: the revocation feed key is revoked or outside its validity window")
	}
	return found.pub, found.KeyID, nil
}

func (k *Key) validAt(t time.Time) bool {
	if k.Revoked {
		return false
	}
	if !k.nb.IsZero() && t.Before(k.nb) {
		return false
	}
	if !k.na.IsZero() && t.After(k.na) {
		return false
	}
	return true
}

// PAE is the DSSE pre-authentication encoding.
func PAE(payloadType string, payload []byte) []byte {
	return append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))), payload...)
}

// Verify checks an envelope at time now. Every failure is an error; there is no partial success.
func (ks *KeySet) Verify(env Envelope, now time.Time) (*Authorization, error) {
	if env.PayloadType != PayloadType {
		return nil, fmt.Errorf("payloadType %q is not an execution authorization", env.PayloadType)
	}
	if len(env.Payload) > maxPayload || len(env.Signatures) == 0 || len(env.Signatures) > 16 {
		return nil, errors.New("envelope has no signature, too many signatures or a payload that is too large")
	}
	raw, err := decodeB64(env.Payload)
	if err != nil {
		return nil, errors.New("payload is not canonical base64")
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return nil, err
	}
	var a Authorization
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	if dec.More() {
		return nil, errors.New("payload: trailing data")
	}
	issued, err := time.Parse(time.RFC3339, a.IssuedAt)
	if err != nil {
		return nil, errors.New("issued_at is not RFC 3339")
	}
	var signer *Key
	pae := PAE(PayloadType, raw)
	for _, se := range env.Signatures {
		sig, err := decodeB64(se.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		for _, k := range ks.Keys {
			if se.KeyID != "" && se.KeyID != k.KeyID {
				continue
			}
			if ed25519.Verify(k.pub, pae, sig) {
				signer = k
			}
		}
		if signer != nil {
			break
		}
	}
	if signer == nil {
		return nil, errors.New("no valid signature from a trusted skgate key")
	}
	if !signer.validAt(now) || !signer.validAt(issued) {
		return nil, errors.New("signing key is revoked or outside its validity window")
	}
	if a.KeyID != signer.KeyID {
		return nil, errors.New("payload key_id does not name the signing key")
	}
	if err := a.check(now, issued); err != nil {
		return nil, err
	}
	return &a, nil
}

func (a *Authorization) check(now, issued time.Time) error {
	switch {
	case a.SchemaVersion != SchemaVersion:
		return fmt.Errorf("schema_version %q is not %s", a.SchemaVersion, SchemaVersion)
	case a.Audience != Audience:
		return fmt.Errorf("audience %q is not %s", a.Audience, Audience)
	case a.AuthorizationID == "" || a.DecisionID == "" || a.RunID == "" || a.Environment == "":
		return errors.New("authorization_id, decision_id, run_id and environment are required")
	case !ValidDigest(a.ArtifactDigest):
		return errors.New("artifact_digest must be sha256:<64 hex>")
	case a.PackageDigest != "" && !ValidDigest(a.PackageDigest):
		return errors.New("package_digest must be sha256:<64 hex>")
	case a.RuntimePolicy.ArtifactDigest != a.ArtifactDigest:
		return errors.New("runtime_policy.artifact_digest differs from artifact_digest")
	case a.MaxUses < 1 || a.MaxUses > MaxUses:
		return fmt.Errorf("max_uses must be 1..%d", MaxUses)
	}
	exp, err := time.Parse(time.RFC3339, a.ExpiresAt)
	if err != nil {
		return errors.New("expires_at is not RFC 3339")
	}
	switch {
	case !now.Before(exp):
		return errors.New("authorization expired")
	case issued.After(now.Add(clockSkew)):
		return errors.New("authorization issued in the future")
	case exp.Sub(issued) > MaxLifetime || !exp.After(issued):
		return errors.New("authorization lifetime out of bounds")
	}
	return nil
}

// decodeB64 is canonical padded base64; Go's decoder silently skips CR and LF, which would give one signature several spellings.
func decodeB64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("whitespace in base64")
	}
	return base64.StdEncoding.Strict().DecodeString(s)
}

// ValidDigest checks sha256:<64 lowercase hex> (skillspec docs/tree-digest.md; see pkg/treedigest).
func ValidDigest(v string) bool { return treedigest.Valid(v) }

// rejectDuplicateKeys fails when any object in the JSON document has two members with the same name.
func rejectDuplicateKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := walk(dec); err != nil {
		return err
	}
	return nil
}

func walk(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k := kt.(string)
			if seen[k] {
				return fmt.Errorf("payload has a duplicate member %q", k)
			}
			seen[k] = true
			if err := walk(dec); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walk(dec); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token() // closing delimiter
	if err == io.EOF {
		return nil
	}
	return err
}
