package modelmeta

// 0110: the broker now asks every provider's API for the model's window, and a
// provider may publish a window larger than any registry entry (Gemini lists
// 2,097,152). Such an answer is accepted up to MaxMeasuredWindow, a ceiling
// that only rejects garbage; above it, the registry stands.

import "testing"

func TestMeasuredWindowAboveTheRegistryIsAccepted_0110(t *testing.T) {
	cases := []struct {
		measured int
		want     int
		src      string
	}{
		{MaxRegistryWindow + 1, MaxRegistryWindow + 1, SourceProbe},
		{2_097_152, 2_097_152, SourceProbe},
		{MaxMeasuredWindow, MaxMeasuredWindow, SourceProbe},
		{MaxMeasuredWindow + 1, 128_000, SourceTable},
	}
	for _, c := range cases {
		w, src := ResolveMeasuredContextWindow("gpt-4o", "", c.measured)
		if w != c.want || src != c.src {
			t.Errorf("measured %d: got (%d, %s), want (%d, %s)", c.measured, w, src, c.want, c.src)
		}
	}
}

func TestMaxMeasuredWindowIsAboveEveryRegistryEntry_0110(t *testing.T) {
	if MaxMeasuredWindow <= MaxRegistryWindow {
		t.Fatalf("MaxMeasuredWindow %d must exceed the registry maximum %d", MaxMeasuredWindow, MaxRegistryWindow)
	}
}
