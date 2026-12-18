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
	"strings"

	"github.com/vulture/backend/pkg/cbomcsv"
	"github.com/vulture/backend/pkg/fileutil"
	"github.com/vulture/backend/pkg/report"
)

// outputSpec is one --output value; an empty path means stdout.
type outputSpec struct {
	format, path string
}

// checkFormats are the formats `check` accepts.
var checkFormats = map[string]bool{
	"text": true, "json": true, "sarif": true, "html": true, "md": true, "cyclonedx": true, "csv": true,
}

// scanFormatList is the ordered list of the formats `scan` accepts (feature
// 0108 §5.1); scanFormats is its lookup set.
var scanFormatList []string

// checkFormatList is the ordered list of the formats `check` accepts: the
// scan list, then the check-only formats.
var checkFormatList []string

// scanFormats is the lookup set of scanFormatList.
var scanFormats map[string]bool

// documentEngine maps each format built from an engine's own document to
// that engine.
var documentEngine map[string]string

// cbomFormats are built from the CycloneDX document, so they need cbom.
var cbomFormats = map[string]bool{"cyclonedx": true, "csv": true}

// parseOutputSpec splits FORMAT[=PATH] at the first "=".
func parseOutputSpec(v string) (outputSpec, error) {
	format, path, hasPath := strings.Cut(v, "=")
	if !checkFormats[format] {
		return outputSpec{}, fmt.Errorf("%w: unknown --output format %q (want text, json, sarif, html, md, cyclonedx or csv)", errUsage, format)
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

func needsCBOM(specs []outputSpec) bool {
	for _, s := range specs {
		if cbomFormats[s.format] {
			return true
		}
	}
	return false
}

// checkTargets refuses an existing target that is not a regular file: a
// symlink (live or dangling), a directory, a FIFO or a device.
func checkTargets(specs []outputSpec) error {
	for _, s := range specs {
		if err := checkTarget(s.path); err != nil {
			return err
		}
	}
	return nil
}

func checkTarget(path string) error {
	if path == "" {
		return nil
	}
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: --output target %s exists and is not a regular file", errUsage, path)
	}
	return nil
}

// writeOutputs writes every output; it reports false if any failed.
func writeOutputs(env checkEnv, specs []outputSpec, raw []byte, rep report.Report) bool {
	ok := true
	for _, s := range specs {
		if err := writeOutput(env.Stdout, s, raw, rep); err != nil {
			fmt.Fprintf(env.Stderr, "vulture check: --output %s: %v\n", s.format, err)
			ok = false
		}
	}
	return ok
}

func writeOutput(stdout io.Writer, s outputSpec, raw []byte, rep report.Report) error {
	var buf bytes.Buffer
	if err := renderOutput(&buf, s.format, raw, rep); err != nil {
		return err
	}
	if s.path == "" {
		_, err := stdout.Write(buf.Bytes())
		return err
	}
	return fileutil.WriteFileAtomic(s.path, buf.Bytes(), 0o644)
}

// renderOutput writes one format: json is the engine's own bytes; cyclonedx
// and csv come from the document the engine built.
func renderOutput(w io.Writer, format string, raw []byte, rep report.Report) error {
	switch format {
	case "json":
		_, err := w.Write(raw)
		return err
	case "cyclonedx", "csv":
		return renderDocument(w, format, rep.CycloneDX)
	}
	return report.Render(w, format, rep)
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
