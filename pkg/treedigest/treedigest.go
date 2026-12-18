// Package treedigest is the one place skvault checks the format of a skill tree digest (skillspec docs/tree-digest.md, version 1):
// "sha256:" followed by exactly 64 lowercase hexadecimal characters. skvault never recomputes a tree digest (it never sees the tree); it binds
// the digest of the skgate execution authorization to the lease and compares it, byte for byte, with the digest skrun computed. Any other
// spelling (upper case hex, another algorithm prefix, a bare hex string, surrounding whitespace) is refused wherever a digest is accepted, so two
// spellings of one digest can never be treated as different or as equal.
package treedigest

import "strings"

// Prefix is the only accepted algorithm prefix.
const Prefix = "sha256:"

// Valid reports whether v is sha256:<64 lowercase hex>.
func Valid(v string) bool {
	raw, ok := strings.CutPrefix(v, Prefix)
	if !ok || len(raw) != 64 {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
