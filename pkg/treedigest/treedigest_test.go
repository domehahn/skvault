package treedigest

import (
	"strings"
	"testing"
)

func TestValid(t *testing.T) {
	good := "sha256:" + strings.Repeat("0123456789abcdef", 4)
	if !Valid(good) {
		t.Fatal("valid digest refused")
	}
	for _, bad := range []string{
		"", "sha256:", strings.Repeat("a", 64), "sha256:" + strings.Repeat("A", 64), "SHA256:" + strings.Repeat("a", 64),
		"sha512:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("a", 63), "sha256:" + strings.Repeat("a", 65),
		" sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("a", 63) + "g", "sha256:" + strings.Repeat("a", 63) + "\n",
	} {
		if Valid(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}
