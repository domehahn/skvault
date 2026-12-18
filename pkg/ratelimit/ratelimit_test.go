package ratelimit

import (
	"testing"
	"time"
)

func TestBucketLockoutAndReset(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(Config{Rate: 1, Burst: 2, MaxFailures: 3, Window: time.Minute, Lockout: 10 * time.Minute, MaxLeaseFailures: 2})
	l.Now = func() time.Time { return now }
	if d, _ := l.Allow("k"); d != Allowed {
		t.Fatal(d)
	}
	if d, _ := l.Allow("k"); d != Allowed {
		t.Fatal(d)
	}
	if d, retry := l.Allow("k"); d != RateLimited || retry <= 0 {
		t.Fatalf("burst exceeded: %v %v", d, retry)
	}
	now = now.Add(time.Second)
	if d, _ := l.Allow("k"); d != Allowed {
		t.Fatal("bucket did not refill")
	}
	if d, _ := l.Allow("other"); d != Allowed {
		t.Fatal("keys are independent")
	}
	// failures lock out; a success before the threshold resets the count
	l.Failure("k")
	l.Failure("k")
	l.Success("k")
	if l.Failure("k") || l.Failure("k") {
		t.Fatal("locked out before MaxFailures consecutive failures")
	}
	if !l.Failure("k") {
		t.Fatal("third failure must lock out")
	}
	now = now.Add(time.Hour) // refill, but the lockout is what counts
	now = now.Add(-time.Hour + time.Minute)
	if d, retry := l.Allow("k"); d != LockedOut || retry < 8*time.Minute {
		t.Fatalf("lockout: %v %v", d, retry)
	}
	l.Success("k") // a success cannot lift a lockout in force
	if d, _ := l.Allow("k"); d != LockedOut {
		t.Fatal("success lifted a lockout")
	}
	now = now.Add(10 * time.Minute)
	if d, _ := l.Allow("k"); d != Allowed {
		t.Fatal("lockout did not expire")
	}
	// failures outside the window do not add up
	l.Failure("w")
	l.Failure("w")
	now = now.Add(2 * time.Minute)
	if l.Failure("w") {
		t.Fatal("failures from an old window counted")
	}
	// lease failures
	if l.LeaseFailure("lease_1") || !l.LeaseFailure("lease_1") {
		t.Fatal("lease failure threshold")
	}
}

func TestDefaults(t *testing.T) {
	c := New(Config{}).Config()
	if c.Rate != 5 || c.Burst != 20 || c.MaxFailures != 5 || c.Window != 5*time.Minute || c.Lockout != 15*time.Minute || c.MaxLeaseFailures != 3 {
		t.Fatalf("%+v", c)
	}
}
