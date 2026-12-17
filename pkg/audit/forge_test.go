package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An attacker who can recompute SHA-256 can make every hash field right. The chain must still reject a record whose seq or
// prev_hash is wrong, because those are what bind it to its place.
func forge(t *testing.T, mut func(prev Event, e *Event)) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "a.jsonl")
	e1 := Event{Seq: 1, Timestamp: time.Unix(1, 0).UTC(), Action: ActionIssue, PrevHash: Genesis}
	e1.Hash = hashOf(e1)
	e2 := Event{Seq: 2, Timestamp: time.Unix(2, 0).UTC(), Action: ActionAccess, PrevHash: e1.Hash}
	mut(e1, &e2)
	e2.Hash = hashOf(e2)
	var b []byte
	for _, e := range []Event{e1, e2} {
		l, _ := json.Marshal(e)
		b = append(b, append(l, '\n')...)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestForgedPositionIsRejectedEvenWithValidHashes(t *testing.T) {
	if _, _, err := Verify(forge(t, func(Event, *Event) {})); err != nil {
		t.Fatalf("control: a correctly chained forged-by-hand log must verify: %v", err)
	}
	if _, _, err := Verify(forge(t, func(_ Event, e *Event) { e.PrevHash = Genesis })); err == nil {
		t.Error("record that does not point at its predecessor accepted")
	}
	if _, _, err := Verify(forge(t, func(_ Event, e *Event) { e.Seq = 5 })); err == nil {
		t.Error("sequence gap accepted")
	}
}

func TestHashCoversEveryField(t *testing.T) {
	base := Event{Seq: 1, Timestamp: time.Unix(1, 0).UTC(), Action: ActionIssue, Principal: "p", LeaseID: "l", AuthorizationID: "a", RunID: "r", SkillDigest: "d", SecretName: "s", Details: "x", PrevHash: Genesis}
	h := hashOf(base)
	for name, mut := range map[string]func(*Event){
		"seq":       func(e *Event) { e.Seq++ },
		"time":      func(e *Event) { e.Timestamp = e.Timestamp.Add(time.Second) },
		"action":    func(e *Event) { e.Action = ActionRevoke },
		"principal": func(e *Event) { e.Principal = "q" },
		"lease":     func(e *Event) { e.LeaseID = "m" },
		"authz":     func(e *Event) { e.AuthorizationID = "b" },
		"run":       func(e *Event) { e.RunID = "s" },
		"digest":    func(e *Event) { e.SkillDigest = "e" },
		"secret":    func(e *Event) { e.SecretName = "t" },
		"details":   func(e *Event) { e.Details = "y" },
		"prev":      func(e *Event) { e.PrevHash = "other" },
	} {
		e := base
		mut(&e)
		if hashOf(e) == h {
			t.Errorf("hash does not cover %s", name)
		}
	}
}
