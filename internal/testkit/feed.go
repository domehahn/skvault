package testkit

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"
)

// Feed is a stand-in for skgate's GET /api/v1/revocations/feed: an append-only, hash-chained ledger served as DSSE pages signed with the gate's
// decision key, exactly as skgate builds them (revfeed.Chain, revfeed.PAE). Its misbehaviour switches let tests play a hostile or broken gate.
type Feed struct {
	mu         sync.Mutex
	priv       ed25519.PrivateKey
	GateID     string
	Production bool
	events     []revfeed.Event
	recs       int
	// Token, when set, is the bearer token the feed requires.
	Token string

	// ForgeKey signs pages with another key.
	ForgeKey bool
	// ReplayFromZero answers every request with the page from sequence 0 (a replayed / rolled back page).
	ReplayFromZero bool
	// SkipFirst drops the first event of every non-empty page (a gap).
	SkipFirst bool
	// Fork serves another history: the same number of events with different content.
	Fork bool
	// Behind answers 409 (the gate's head is behind the consumer: a restored ledger).
	Behind bool
	// Down answers 503.
	Down bool
	// OtherGate signs pages for another gate id.
	OtherGate bool
	// NonProduction marks pages production=false.
	NonProduction bool
	// Requests counts feed requests.
	Requests int
}

// NewFeed returns a feed signed with the gate's decision key.
func (g *Gate) NewFeed(gateID string) *Feed {
	return &Feed{priv: g.Priv, GateID: gateID, Production: true}
}

func (f *Feed) add(action, id, env, tenant, rec string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if rec == "" {
		f.recs++
		rec = fmt.Sprintf("rec-%d", f.recs)
	}
	var seq uint64
	hash := ""
	if n := len(f.events); n > 0 {
		seq, hash = f.events[n-1].Sequence, f.events[n-1].Hash
	}
	f.events = append(f.events, revfeed.Chain(seq, hash, []revfeed.Event{{Action: action, Identifier: id, Environment: env, Tenant: tenant,
		RecordID: rec, At: time.Now().UTC().Format(time.RFC3339)}})...)
	return rec
}

// Revoke appends a revocation and returns its record id.
func (f *Feed) Revoke(identifier, env, tenant string) string {
	return f.add(revfeed.ActionRevoke, identifier, env, tenant, "")
}

// Quarantine appends a quarantine and returns its record id.
func (f *Feed) Quarantine(identifier, env, tenant string) string {
	return f.add(revfeed.ActionQuarantine, identifier, env, tenant, "")
}

// Unquarantine lifts the quarantine record rec.
func (f *Feed) Unquarantine(identifier, rec string) {
	f.add(revfeed.ActionUnquarantine, identifier, "", "", rec)
}

// Configure changes the misbehaviour switches under the feed's lock (the feed is served concurrently).
func (f *Feed) Configure(fn func(*Feed)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

// Head is the ledger head.
func (f *Feed) Head() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return uint64(len(f.events))
}

func (f *Feed) page(since uint64, nonce string) (revfeed.Feed, error) {
	evs := f.events
	if f.Fork {
		forked := make([]revfeed.Event, len(evs))
		for i, e := range evs {
			e.Identifier += "-fork"
			forked[i] = e
		}
		evs = revfeed.Chain(0, "", forked)
	}
	head := uint64(len(evs))
	if since > head {
		return revfeed.Feed{}, fmt.Errorf("behind")
	}
	now := time.Now().UTC()
	p := revfeed.Feed{SchemaVersion: revfeed.SchemaVersion, GateID: f.GateID, Production: f.Production && !f.NonProduction, Since: since, Head: head,
		Nonce: nonce, IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(revfeed.Freshness).Format(time.RFC3339), Events: []revfeed.Event{}}
	if f.OtherGate {
		p.GateID = "another-gate"
	}
	if head > 0 {
		p.HeadHash = evs[head-1].Hash
	}
	if since > 0 {
		p.SinceHash = evs[since-1].Hash
	}
	end := head
	if since+revfeed.MaxPage < end {
		end = since + revfeed.MaxPage
	}
	p.Events = append(p.Events, evs[since:end]...)
	p.Through = end
	if f.SkipFirst && len(p.Events) > 0 {
		p.Events = p.Events[1:]
	}
	return p, nil
}

// ServeHTTP implements the feed endpoint.
func (f *Feed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Requests++
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path != "/api/v1/revocations/feed" {
		w.WriteHeader(404)
		return
	}
	if f.Token != "" && r.Header.Get("Authorization") != "Bearer "+f.Token {
		w.WriteHeader(401)
		return
	}
	if f.Down {
		w.WriteHeader(503)
		return
	}
	since, err := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
	nonce := r.URL.Query().Get("nonce")
	if err != nil || len(nonce) < 16 {
		w.WriteHeader(400)
		return
	}
	if f.ReplayFromZero {
		since = 0
	}
	p, err := f.page(since, nonce)
	if err != nil || f.Behind {
		w.WriteHeader(409)
		return
	}
	raw, _ := json.Marshal(p)
	key := f.priv
	if f.ForgeKey {
		_, key, _ = ed25519.GenerateKey(rand.Reader)
	}
	env := revfeed.Envelope{PayloadType: revfeed.PayloadType, Payload: base64.StdEncoding.EncodeToString(raw),
		Signatures: []revfeed.Signature{{KeyID: "decision", Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(key, revfeed.PAE(revfeed.PayloadType, raw)))}}}
	_ = json.NewEncoder(w).Encode(map[string]any{"head": p.Head, "through": p.Through, "signed_feed": env})
}
