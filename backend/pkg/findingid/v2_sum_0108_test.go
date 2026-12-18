package findingid

// Feature 0108 final review (efficiency-5): V2 is V2Sum in hex, so a caller
// may keep the digest and write it later.

import (
	"encoding/hex"
	"testing"
)

func TestV2IsV2SumInHex_0108(t *testing.T) {
	for _, rollup := range []bool{false, true} {
		sum := V2Sum("cwe.a", "Title", "/src/a.py", "/src", "CWE-79", "cwe", rollup)
		if got, want := V2("cwe.a", "Title", "/src/a.py", "/src", "CWE-79", "cwe", rollup), hex.EncodeToString(sum[:]); got != want {
			t.Fatalf("rollup %v: V2 = %q, want V2Sum in hex %q", rollup, got, want)
		}
	}
}
