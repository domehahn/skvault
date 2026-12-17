// Package testkit builds skgate-shaped execution authorizations for tests (the real signer lives in skgate).
package testkit

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/domehahn/skvault/pkg/gateauth"
)

type Gate struct {
	Priv ed25519.PrivateKey
	Pub  ed25519.PublicKey
}

func NewGate() *Gate {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &Gate{Priv: priv, Pub: pub}
}

func (g *Gate) KeySet() *gateauth.KeySet {
	ks, err := gateauth.ParseKeySet([]byte(hex.EncodeToString(g.Pub)))
	if err != nil {
		panic(err)
	}
	return ks
}

func (g *Gate) KeyID() string { return gateauth.KeyID(g.Pub) }

// Digest is a valid sha256 digest string with the given repeated nibble.
func Digest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// Auth returns a valid authorization payload (valid for 5 minutes from now).
func (g *Gate) Auth() gateauth.Authorization {
	now := time.Now().UTC()
	return gateauth.Authorization{
		SchemaVersion: gateauth.SchemaVersion, AuthorizationID: "auth-1", DecisionID: "dec-1", Audience: gateauth.Audience,
		Environment: "prod", ArtifactDigest: Digest("a"), PolicyDigest: Digest("b"), RunID: "run-1", Commands: []string{"run.sh"}, MaxUses: 1,
		IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(5 * time.Minute).Format(time.RFC3339), IssuedBy: "skgate-admission-plane", KeyID: g.KeyID(),
		RuntimePolicy: gateauth.RuntimePolicy{SchemaVersion: "1.0.0", ArtifactDigest: Digest("a"), AllowedCommands: []string{"run.sh"}, AllowedSecrets: []string{"GITHUB_TOKEN"}, TimeoutSeconds: 30, MaxOutputBytes: 1 << 20},
	}
}

// Sign signs v as the payload of a DSSE envelope of the given type.
func (g *Gate) Sign(payloadType string, v any) gateauth.Envelope {
	raw, _ := json.Marshal(v)
	return g.SignRaw(payloadType, raw)
}

func (g *Gate) SignRaw(payloadType string, raw []byte) gateauth.Envelope {
	sig := ed25519.Sign(g.Priv, gateauth.PAE(payloadType, raw))
	return gateauth.Envelope{PayloadType: payloadType, Payload: base64.StdEncoding.EncodeToString(raw),
		Signatures: []gateauth.Signature{{KeyID: g.KeyID(), Sig: base64.StdEncoding.EncodeToString(sig)}}}
}

func (g *Gate) SignAuth(a gateauth.Authorization) gateauth.Envelope {
	return g.Sign(gateauth.PayloadType, a)
}
