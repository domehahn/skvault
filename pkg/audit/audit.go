// Package audit is a persisted, hash-chained, append-only log (JSON lines, mode 0600).
//
// Every event commits to its predecessor: hash = SHA-256("skvault.audit.v1\n" || canonical JSON of the event with hash empty),
// and the event contains seq and prev_hash. Editing, deleting, inserting or re-ordering a record in the middle of the log breaks
// the chain and is detected by Verify. Truncating the tail or rewriting the whole file consistently is only detectable against a
// head (seq, hash) that was stored somewhere the writer cannot reach: use VerifyHead with a pinned head.
//
// Events never contain secret values or lease tokens.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

const Genesis = "genesis"

// Actions.
const (
	ActionIssue  = "ISSUE"
	ActionAccess = "ACCESS"
	ActionRevoke = "REVOKE"
	ActionSecret = "SECRET_PUT"
	ActionDenied = "DENIED"
	// ActionFeed records that the verified skgate revocation feed state advanced (details: head sequence and hash).
	ActionFeed = "REVOCATION_FEED"
	// ActionFeedRefused records a refused feed page (rollback, gap, fork, forged, stale, another gate); the state was kept.
	ActionFeedRefused = "REVOCATION_FEED_REFUSED"
	// ActionLockout records that a principal or address was locked out after repeated failures.
	ActionLockout = "LOCKOUT"
)

type Event struct {
	Seq             uint64    `json:"seq"`
	Timestamp       time.Time `json:"timestamp"`
	Action          string    `json:"action"`
	Principal       string    `json:"principal,omitempty"`
	LeaseID         string    `json:"lease_id,omitempty"`
	AuthorizationID string    `json:"authorization_id,omitempty"`
	RunID           string    `json:"run_id,omitempty"`
	SkillDigest     string    `json:"skill_digest,omitempty"`
	SecretName      string    `json:"secret_name,omitempty"`
	Details         string    `json:"details,omitempty"`
	PrevHash        string    `json:"prev_hash"`
	Hash            string    `json:"hash"`
}

func hashOf(e Event) string {
	e.Hash = ""
	raw, _ := json.Marshal(e)
	h := sha256.New()
	h.Write([]byte("skvault.audit.v1\n"))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

// Log is an open audit file.
type Log struct {
	mu   sync.Mutex
	path string
	seq  uint64
	head string
	now  func() time.Time
}

// Open opens (creating if necessary) the log and verifies the whole existing chain; a broken chain is an error so the service
// refuses to start on a tampered log.
func Open(path string) (*Log, error) {
	l := &Log{path: path, head: Genesis, now: time.Now}
	if _, err := os.Stat(path); err == nil {
		n, head, err := Verify(path)
		if err != nil {
			return nil, fmt.Errorf("audit log %s: %w", path, err)
		}
		l.seq, l.head = n, head
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return l, f.Close()
}

// Head returns the number of events and the hash of the last one (Genesis when empty).
func (l *Log) Head() (uint64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, l.head
}

// Append writes and fsyncs one event. If it returns an error the event is not part of the chain and the caller must fail closed.
func (l *Log) Append(e Event) (*Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Seq = l.seq + 1
	e.Timestamp = l.now().UTC()
	e.PrevHash = l.head
	e.Hash = hashOf(e)
	line, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND, 0o600)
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
	l.seq, l.head = e.Seq, e.Hash
	return &e, nil
}

// Verify re-computes the whole chain of the file and returns the event count and head hash.
func Verify(path string) (uint64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	return verifyReader(f)
}

func verifyReader(r io.Reader) (uint64, string, error) { return verifyReaderIndex(r, nil) }

func verifyReaderIndex(r io.Reader, visit func(seq uint64, hash string)) (uint64, string, error) {
	br := bufio.NewReader(r)
	prev := Genesis
	var n uint64
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			if line[len(line)-1] != '\n' {
				return n, prev, fmt.Errorf("record %d: truncated (no newline)", n+1)
			}
			var e Event
			dec := json.NewDecoder(bytes.NewReader(line))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&e); err != nil {
				return n, prev, fmt.Errorf("record %d: %w", n+1, err)
			}
			if e.Seq != n+1 {
				return n, prev, fmt.Errorf("record %d: sequence %d (missing, duplicated or re-ordered record)", n+1, e.Seq)
			}
			if e.PrevHash != prev {
				return n, prev, fmt.Errorf("record %d: prev_hash does not match the preceding record", e.Seq)
			}
			if hashOf(e) != e.Hash {
				return n, prev, fmt.Errorf("record %d: hash mismatch (record was modified)", e.Seq)
			}
			prev, n = e.Hash, e.Seq
			if visit != nil {
				visit(e.Seq, e.Hash)
			}
		}
		if err == io.EOF {
			return n, prev, nil
		}
		if err != nil {
			return n, prev, err
		}
	}
}

// VerifyHead verifies the chain and that it ends exactly at the pinned head; this detects tail truncation and consistent rewrites.
func VerifyHead(path string, seq uint64, hash string) error {
	n, head, err := Verify(path)
	if err != nil {
		return err
	}
	if n != seq || head != hash {
		return fmt.Errorf("log ends at seq %d hash %s, pinned head is seq %d hash %s", n, head, seq, hash)
	}
	return nil
}

// VerifyAnchored verifies the chain and that, for every pinned (seq -> hash) in want, the event with that sequence has that hash (seq 0 is the
// empty log, hash Genesis) and the log is at least that long. Unlike VerifyHead the log may have grown after the pins: this is the check
// against signed audit-head anchors. A truncated tail (shorter than a pin) or a rewritten prefix (another hash at a pinned seq) is an error.
func VerifyAnchored(path string, want map[uint64]string) (uint64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	got := map[uint64]string{0: Genesis}
	n, head, err := verifyReaderIndex(f, func(seq uint64, hash string) {
		if _, ok := want[seq]; ok {
			got[seq] = hash
		}
	})
	if err != nil {
		return n, head, err
	}
	for seq, h := range want {
		if seq > n {
			return n, head, fmt.Errorf("log ends at seq %d but an anchor pins seq %d: the tail was truncated", n, seq)
		}
		if got[seq] != h {
			return n, head, fmt.Errorf("event %d has hash %s but the anchor pins %s: the log was rewritten", seq, got[seq], h)
		}
	}
	return n, head, nil
}

// Read returns up to limit events with seq > after.
func Read(path string, after uint64, limit int) ([]Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() && len(out) < limit {
		var e Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, err
		}
		if e.Seq > after {
			out = append(out, e)
		}
	}
	return out, sc.Err()
}
