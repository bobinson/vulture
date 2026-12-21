package report

// Feature 0113 U14 (plan §2, §4): the readable page stays at most 40% larger
// than the 0108 page on the 10,000-row bench report.

import "testing"

// before0113 is the bench report's page size before 0113, in bytes. RED
// measured 4,628,024 bytes on 2026-12-21, under this ceiling already.
const before0113 = 5386024

// maxBenchPage0113 is the size ceiling of the bench report's page: +40%.
const maxBenchPage0113 = before0113 * 14 / 10 // 7,540,433

// byteCount0113 is an io.Writer that only counts the bytes written to it.
type byteCount0113 int

func (n *byteCount0113) Write(p []byte) (int, error) {
	*n += byteCount0113(len(p))
	return len(p), nil
}

func TestHTMLPageSizeBench10k_0113(t *testing.T) {
	var size byteCount0113
	done := false
	var renderErr error
	// benchReport0108 is frozen (bench_0108_test.go) and takes a *testing.B,
	// so testing.Benchmark supplies one. The work runs once: later rounds
	// return at once, so the size is measured a single time.
	testing.Benchmark(func(b *testing.B) {
		if done {
			return
		}
		done = true
		renderErr = RenderPrepared(&size, "html", Prepare(benchReport0108(b)))
	})
	if renderErr != nil {
		t.Fatalf("render html: %v", renderErr)
	}
	if size == 0 {
		t.Fatal("the bench report was not built or rendered (benchReport0108 failed)")
	}
	t.Logf("bench page: %d bytes (ceiling %d)", size, maxBenchPage0113)
	if size > maxBenchPage0113 {
		t.Errorf("bench page is %d bytes, want at most %d (+40%% over %d)", size, maxBenchPage0113, before0113)
	}
}
