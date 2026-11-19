package lease_test

import (
	"testing"
	"time"

	"github.com/domehahn/skvault/pkg/lease"
)

func TestLeaseManager(t *testing.T) {
	mgr := lease.NewManager()
	l, err := mgr.Create("GITHUB_TOKEN", "sha256:1111", "api.github.com", 1*time.Hour, 2)
	if err != nil {
		t.Fatalf("failed to create lease: %v", err)
	}

	// First use: success
	_, err = mgr.ValidateAndUse(l.Token, "sha256:1111", "api.github.com")
	if err != nil {
		t.Fatalf("expected valid lease use, got: %v", err)
	}

	// Mismatched domain: fail
	_, err = mgr.ValidateAndUse(l.Token, "sha256:1111", "evil.com")
	if err == nil {
		t.Fatalf("expected domain mismatch error")
	}

	// Second valid use: success
	_, err = mgr.ValidateAndUse(l.Token, "sha256:1111", "api.github.com")
	if err != nil {
		t.Fatalf("expected valid lease use, got: %v", err)
	}

	// Third use: exceeds max uses
	_, err = mgr.ValidateAndUse(l.Token, "sha256:1111", "api.github.com")
	if err == nil {
		t.Fatalf("expected max uses exceeded error")
	}
}
