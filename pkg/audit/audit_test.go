package audit_test

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/domehahn/skvault/pkg/audit"
)

func newLog(t *testing.T, n int) (*audit.Log, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := l.Append(audit.Event{Action: audit.ActionIssue, LeaseID: "lease_" + string(rune('a'+i)), SecretName: "S"}); err != nil {
			t.Fatal(err)
		}
	}
	return l, p
}

func rewrite(t *testing.T, p string, f func(string) string) {
	t.Helper()
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(f(string(b))), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestChainPersistsAndVerifies(t *testing.T) {
	l, p := newLog(t, 3)
	n, head, err := audit.Verify(p)
	if err != nil || n != 3 {
		t.Fatalf("%d %v", n, err)
	}
	if s, h := l.Head(); s != 3 || h != head {
		t.Fatal("head mismatch")
	}
	// reopening continues the chain instead of restarting at genesis
	l2, err := audit.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := l2.Append(audit.Event{Action: audit.ActionAccess})
	if e.Seq != 4 || e.PrevHash != head {
		t.Fatalf("chain restarted: %+v", e)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

func TestEditDeleteReorderInsertAreDetected(t *testing.T) {
	for name, mut := range map[string]func(string) string{
		"edit":         func(s string) string { return strings.Replace(s, `"secret_name":"S"`, `"secret_name":"T"`, 1) },
		"delete first": func(s string) string { return s[strings.Index(s, "\n")+1:] },
		"delete middle": func(s string) string {
			ls := strings.SplitAfter(s, "\n")
			return ls[0] + ls[2] + ls[3]
		},
		"reorder": func(s string) string {
			ls := strings.SplitAfter(s, "\n")
			return ls[1] + ls[0] + ls[2] + ls[3]
		},
		"duplicate": func(s string) string {
			ls := strings.SplitAfter(s, "\n")
			return ls[0] + ls[1] + ls[1] + ls[2] + ls[3]
		},
		"missing final newline": func(s string) string { return strings.TrimSuffix(s, "\n") },
		"truncated line":        func(s string) string { return s[:len(s)-10] },
		"garbage":               func(s string) string { return s + "not json\n" },
	} {
		_, p := newLog(t, 3)
		rewrite(t, p, mut)
		if _, _, err := audit.Verify(p); err == nil {
			t.Errorf("%s: tampering not detected", name)
		}
		if _, err := audit.Open(p); err == nil {
			t.Errorf("%s: Open must refuse a broken chain", name)
		}
	}
}

func TestTailTruncationNeedsAPinnedHead(t *testing.T) {
	l, p := newLog(t, 3)
	seq, head := l.Head()
	rewrite(t, p, func(s string) string {
		ls := strings.SplitAfter(s, "\n")
		return ls[0] + ls[1]
	})
	if _, _, err := audit.Verify(p); err != nil {
		t.Fatal("a truncated chain is still self-consistent; that is why heads are pinned")
	}
	if err := audit.VerifyHead(p, seq, head); err == nil {
		t.Fatal("truncation must be detected against the pinned head")
	}
}

func TestVerifyHeadAcceptsTheTrueHead(t *testing.T) {
	l, p := newLog(t, 2)
	s, h := l.Head()
	if err := audit.VerifyHead(p, s, h); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentAppendsKeepASingleChain(t *testing.T) {
	l, p := newLog(t, 0)
	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := l.Append(audit.Event{Action: audit.ActionAccess}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n, _, err := audit.Verify(p); err != nil || n != 25 {
		t.Fatalf("%d %v", n, err)
	}
}

func TestAppendFailureIsReported(t *testing.T) {
	l, p := newLog(t, 1)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(audit.Event{Action: audit.ActionAccess}); err == nil {
		t.Fatal("append to a vanished log must fail so callers fail closed")
	}
}

func TestReadAfter(t *testing.T) {
	_, p := newLog(t, 4)
	ev, err := audit.Read(p, 2, 10)
	if err != nil || len(ev) != 2 || ev[0].Seq != 3 {
		t.Fatalf("%v %+v", err, ev)
	}
}

func TestVerifyAnchored(t *testing.T) {
	l, p := newLog(t, 4)
	_, h2, _ := func() (uint64, string, error) {
		ev, _ := audit.Read(p, 1, 1)
		return ev[0].Seq, ev[0].Hash, nil
	}()
	n, head := l.Head()
	if _, _, err := audit.VerifyAnchored(p, map[uint64]string{0: audit.Genesis, 2: h2, n: head}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := audit.VerifyAnchored(p, map[uint64]string{2: head}); err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Fatalf("wrong hash at a pinned seq: %v", err)
	}
	if _, _, err := audit.VerifyAnchored(p, map[uint64]string{9: head}); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("pin beyond the end: %v", err)
	}
	rewrite(t, p, func(s string) string { return strings.Replace(s, "lease_b", "lease_x", 1) })
	if _, _, err := audit.VerifyAnchored(p, map[uint64]string{}); err == nil {
		t.Fatal("broken chain accepted")
	}
}
