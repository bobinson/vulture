package main

// `scan --output` after feature 0110 (§5.13): text and json behave as
// before; sarif, html and md are rendered from the audit JSON; cyclonedx and
// csv come from GET /api/audits/{id}/cbom and need cbom in the run. An
// unknown value keeps the old fallback, the text summary, but is no longer
// silent: a warning on stderr names it, so a person and a CI log both see it.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"slices"

	"github.com/vulture/backend/pkg/report"
)

const (
	cycloneDXMediaType = "application/vnd.cyclonedx+json"
	// errNotCBOM is the message for any /cbom answer that is not a CBOM.
	errNotCBOMText = "the server did not return a CBOM document"
	// maxAuditBody caps a downloaded audit or CBOM document.
	maxAuditBody = 256 << 20
)

// reportFormats are rendered by backend/pkg/report from the audit JSON.
var reportFormats = map[string]bool{"sarif": true, "html": true, "md": true}

// scanOutputFormats lists the --output values in the warning, built from
// the scan list each time it is printed.
func scanOutputFormats() string { return orJoin(scanFormatList) }

// resolveScanOutput checks --output before any network call and returns the
// format to write. An unknown value falls back to "text" with a warning on
// stderr (the pre-0110 behaviour, now announced); a CBOM format without cbom
// in --types is an error. allowCBOM is false for commands that cannot run
// cbom (prove).
func resolveScanOutput(stderr io.Writer, output string, types []string, allowCBOM bool) (string, error) {
	if !scanAccepts(output, allowCBOM) {
		fmt.Fprintf(stderr, "  Warning: unknown --output %q, writing the text summary (want %s)\n", output, scanOutputFormats())
		return "text", nil
	}
	if cbomFormats[output] && !slices.Contains(types, "cbom") {
		return "", fmt.Errorf("--output %s needs cbom in --types", output)
	}
	return output, nil
}

// scanAccepts reports whether output is a known format for this command.
func scanAccepts(output string, allowCBOM bool) bool {
	return scanFormats[output] && (allowCBOM || !cbomFormats[output])
}

// requireScanOutput returns the format to write, or exits 2 when a CBOM
// format is asked for without cbom in --types.
func requireScanOutput(output string, types []string, allowCBOM bool) string {
	format, err := resolveScanOutput(os.Stderr, output, types, allowCBOM)
	if err != nil {
		usageExitf("%v", err)
	}
	return format
}

// usageExitf prints a usage error and exits 2.
func usageExitf(format string, args ...any) {
	exitf(exitError, format, args...)
}

// finishScan writes the scan's output and exits with its code.
func finishScan(a audit, ci ciFlags, apiURL, token string) {
	if err := writeScanOutput(os.Stdout, a, ci, apiURL, token); err != nil {
		usageExitf("%v", err)
	}
	os.Exit(computeExitCode(a, ci.exitOn))
}

func writeScanOutput(w io.Writer, a audit, ci ciFlags, apiURL, token string) error {
	switch {
	case cbomFormats[ci.output]:
		return downloadCBOM(w, apiURL+"/api/audits/"+a.ID+"/cbom", token, ci.output)
	case reportFormats[ci.output]:
		return renderAudit(w, apiURL+"/api/audits/"+a.ID, token, ci.output)
	}
	outputResult(a, ci, apiURL)
	return nil
}

// renderAudit renders the raw audit JSON, which carries check_id, snippets
// and pqc_readiness that the CLI's own audit struct drops.
func renderAudit(w io.Writer, url, token, format string) error {
	body, resp, err := fetch(url, token)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch the audit for --output %s: HTTP %d", format, resp.StatusCode)
	}
	rep, err := report.FromAuditJSON(body)
	if err != nil {
		return err
	}
	return report.Render(w, format, rep)
}

// downloadCBOM fetches the audit's CycloneDX document and writes it (or its
// CSV). Only the CycloneDX media type with a CycloneDX body is accepted: an
// older backend answers /cbom with the audit JSON.
func downloadCBOM(w io.Writer, url, token, format string) error {
	body, resp, err := fetch(url, token)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("no CBOM document for this audit: %s", notFoundReason(body))
	}
	if !isCBOMAnswer(resp, body) {
		return errors.New(errNotCBOMText)
	}
	return writeCBOM(w, format, body)
}

// fetch GETs url with the token; any status is returned to the caller.
func fetch(url, token string) ([]byte, *http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := apiSend(req, token)
	if err != nil {
		return nil, nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAuditBody))
	return body, resp, err
}

func isCBOMAnswer(resp *http.Response, body []byte) bool {
	return resp.StatusCode == http.StatusOK && isCycloneDXType(resp.Header.Get("Content-Type")) && isCycloneDXBody(body)
}

func isCycloneDXType(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && mt == cycloneDXMediaType
}

func isCycloneDXBody(body []byte) bool {
	var doc struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
	}
	return json.Unmarshal(body, &doc) == nil && doc.BOMFormat == "CycloneDX" && doc.SpecVersion != ""
}

// notFoundReason is the `reason` of a 404 body, or the body's error text.
func notFoundReason(body []byte) string {
	var e struct {
		Error  string `json:"error"`
		Reason string `json:"reason"`
	}
	if json.Unmarshal(body, &e) != nil || e.Reason == "" {
		return "not found (" + e.Error + ")"
	}
	return e.Reason
}
