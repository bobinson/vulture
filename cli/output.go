package main

// --output FORMAT[=PATH] for `check` (feature 0110 §5.13): repeatable, at
// most one format on stdout, every file target checked with Lstat before the
// engine runs, each file written to a temp file in its own directory and
// renamed, and a failed write is exit 2 after the other outputs are written.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/vulture/backend/pkg/cbomcsv"
	"github.com/vulture/backend/pkg/fileutil"
	"github.com/vulture/backend/pkg/report"
)

// outputSpec is one --output value; an empty path means stdout.
type outputSpec struct {
	format, path string
}

// scanFormatList is the ordered list of the formats `scan` accepts (feature
// 0108 §5.1); scanFormats is its lookup set.
var scanFormatList = []string{"text", "json", "sarif", "html", "md", "cyclonedx", "csv"}

// checkFormatList is the ordered list of the formats `check` accepts: the
// scan list, then the check-only formats (feature 0108 §5.4), which `scan`
// never takes.
var checkFormatList = append(slices.Clone(scanFormatList), report.CheckOnlyFormats...)

// scanFormats is the lookup set of scanFormatList.
var scanFormats = lookupSet(scanFormatList)

// checkFormats is the lookup set of checkFormatList.
var checkFormats = lookupSet(checkFormatList)

// documentEngine maps each format built from an engine's own document to
// that engine.
var documentEngine = map[string]string{"cyclonedx": "cbom", "csv": "cbom"}

// cbomFormats are built from the CycloneDX document, so they need cbom.
var cbomFormats = formatsOf("cbom")

// lookupSet is the set of the items of list.
func lookupSet(list []string) map[string]bool {
	set := make(map[string]bool, len(list))
	for _, v := range list {
		set[v] = true
	}
	return set
}

// formatsOf is the set of the formats documentEngine maps to engine.
func formatsOf(engine string) map[string]bool {
	set := map[string]bool{}
	for format, e := range documentEngine {
		if e == engine {
			set[format] = true
		}
	}
	return set
}

// orJoin joins list with ", " and " or " before the last item.
func orJoin(list []string) string {
	n := len(list)
	if n < 2 {
		return strings.Join(list, "")
	}
	return strings.Join(list[:n-1], ", ") + " or " + list[n-1]
}

// parseOutputSpec splits FORMAT[=PATH] at the first "=".
func parseOutputSpec(v string) (outputSpec, error) {
	format, path, hasPath := strings.Cut(v, "=")
	if !checkFormats[format] {
		return outputSpec{}, fmt.Errorf("%w: unknown --output format %q (want %s)", errUsage, format, strings.Join(checkFormatList, ", "))
	}
	if hasPath && path == "" {
		return outputSpec{}, fmt.Errorf("%w: --output %s= names no file", errUsage, format)
	}
	return outputSpec{format: format, path: path}, nil
}

func oneStdout(specs []outputSpec) error {
	n := 0
	for _, s := range specs {
		if s.path == "" {
			n++
		}
	}
	if n > 1 {
		return fmt.Errorf("%w: at most one --output may go to stdout; give the others a file (FORMAT=PATH)", errUsage)
	}
	return nil
}

// needsDocument reports whether an output is built from an engine's own
// document (the engine then gets --document).
func needsDocument(specs []outputSpec) bool {
	for _, s := range specs {
		if documentEngine[s.format] != "" {
			return true
		}
	}
	return false
}

// checkTargets refuses an existing target that is not a regular file: a
// symlink (live or dangling), a directory, a FIFO or a device.
func checkTargets(specs []outputSpec) error {
	for _, s := range specs {
		if err := regularTarget("--output", s.path); err != nil {
			return err
		}
	}
	return nil
}

// regularTarget refuses the file target of flag when it exists and is not a
// regular file (a folder, a live or dangling symlink); "" is no file.
func regularTarget(flag, path string) error {
	if path == "" {
		return nil
	}
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s target %s exists and is not a regular file", errUsage, flag, path)
	}
	return nil
}

// prepareReport is the one place the CLI prepares a report, so a test can
// count its calls (feature 0108 §5.2).
var prepareReport = report.Prepare

// renderSource is what every output of one run is rendered from: the
// engine's own JSON (json), the CycloneDX document (the documentEngine
// formats), the report prepared once (every other format) and the options
// of the text written to stdout (feature 0108 §5.2).
type renderSource struct {
	raw, doc []byte
	// prepared prepares the report on its first call, so a run prepares
	// once, and not at all when only json or documents are written.
	prepared func() report.Prepared
	text     report.TextOptions
}

// sourceOf is the renderSource of one parsed report.
func sourceOf(raw []byte, rep report.Report, text report.TextOptions) renderSource {
	return renderSource{
		raw: raw, doc: rep.CycloneDX, text: text,
		prepared: sync.OnceValue(func() report.Prepared { return prepareReport(rep) }),
	}
}

// writeOutputs writes every output; it reports false if any failed.
func writeOutputs(env checkEnv, specs []outputSpec, src renderSource) bool {
	ok := true
	for _, s := range specs {
		if err := writePrepared(env.Stdout, s, src); err != nil {
			fmt.Fprintf(env.Stderr, "vulture check: --output %s: %v\n", s.format, err)
			ok = false
		}
	}
	return ok
}

// writeOutput writes one output of rep without colour; it prepares rep
// itself. Test entry point (check_cov_test.go and the frozen
// check_outputs_0108_test.go); the CLI itself calls writePrepared.
func writeOutput(stdout io.Writer, s outputSpec, raw []byte, rep report.Report) error {
	return writePrepared(stdout, s, sourceOf(raw, rep, report.TextOptions{}))
}

// renderOutput writes one format of rep without colour; it prepares rep
// itself. Test entry point (check_cov_test.go and the frozen
// check_outputs_0108_test.go); the CLI itself calls renderPrepared.
func renderOutput(w io.Writer, format string, raw []byte, rep report.Report) error {
	return renderPrepared(w, format, sourceOf(raw, rep, report.TextOptions{}))
}

// writePrepared writes one output from src: to stdout, or to its file
// (feature 0108 §5.2).
func writePrepared(stdout io.Writer, s outputSpec, src renderSource) error {
	var buf bytes.Buffer
	if err := renderSpec(&buf, s, src); err != nil {
		return err
	}
	if s.path == "" {
		_, err := stdout.Write(buf.Bytes())
		return err
	}
	return fileutil.WriteFileAtomic(s.path, buf.Bytes(), 0o644)
}

// renderSpec renders one output: the text on stdout with src's options
// (colour), every other output through renderPrepared.
func renderSpec(w io.Writer, s outputSpec, src renderSource) error {
	if s.path == "" && s.format == "text" {
		return report.RenderPreparedText(w, src.prepared(), src.text)
	}
	return renderPrepared(w, s.format, src)
}

// renderPrepared writes one format from src to w: json is the engine's own
// bytes; a documentEngine format comes from the document the engine built;
// every other format from the prepared report (feature 0108 §5.2).
func renderPrepared(w io.Writer, format string, src renderSource) error {
	if format == "json" {
		_, err := w.Write(src.raw)
		return err
	}
	if documentEngine[format] != "" {
		return renderDocument(w, format, src.doc)
	}
	return report.RenderPrepared(w, format, src.prepared())
}

// renderDocument writes the CycloneDX document report.FromCheckJSON kept
// (--document); a run that returned none is a failed write.
func renderDocument(w io.Writer, format string, doc []byte) error {
	if len(doc) == 0 {
		return errors.New("the engine returned no CycloneDX document")
	}
	return writeCBOM(w, format, doc)
}

// writeCBOM writes a CycloneDX document as itself or as CSV (D7).
func writeCBOM(w io.Writer, format string, doc []byte) error {
	if format == "csv" {
		return cbomcsv.Write(w, doc)
	}
	_, err := w.Write(append(bytes.TrimSpace(doc), '\n'))
	return err
}
