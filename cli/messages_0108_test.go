package main

// Feature 0108 S6 RED tests (audit #40, design §5.1 message table): every
// list in a message or help line is built from its one source each time it
// is printed. Each test adds a fake entry to the source and renders the
// message in process; the message must name the fake. At RED the messages
// are literals, so each test fails. The --exit-on help line is asserted by
// usage_0108_test.go and requireTypes by check_types_0108_test.go.

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/vulture/backend/pkg/agentregistry"
)

// The unknown-flag error lists the checkFlags keys except "--", sorted,
// joined with ", "; --color is one of them.
func TestUnknownFlagListsTheCheckFlags_0108(t *testing.T) {
	const fake = "--zz-fake-0108"
	set0108(t, &checkFlags, maps.Clone(checkFlags))
	checkFlags[fake] = takeBool
	var keys []string
	for k := range checkFlags {
		if k != "--" {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	_, err := parseCheckArgs([]string{"--no-such-flag"})
	if !errors.Is(err, errUsage) {
		t.Fatalf("err = %v, want a usage error", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "--no-such-flag") || !strings.Contains(msg, strings.Join(keys, ", ")) {
		t.Fatalf("unknown-flag error = %q, want it to name the flag and list %q", msg, strings.Join(keys, ", "))
	}
	if !strings.Contains(msg, "--color") {
		t.Fatalf("unknown-flag error = %q does not list --color", msg)
	}
}

// The help's check --types line follows the registry: a fake Offline entry
// appears in it, in registry order.
func TestHelpTypesLineFollowsTheRegistry_0108(t *testing.T) {
	fake := agentregistry.AgentRegistryEntry{
		Type: "zz0108", Name: "Fake", DirName: "zz0108", Optional: true,
		Offline: true, OfflineGate: "medium",
	}
	set0108(t, &agentregistry.AllAgents, append(slices.Clone(agentregistry.AllAgents), fake))
	types := offline0108(t)
	if !slices.Contains(types, fake.Type) {
		t.Fatalf("OfflineTypes() = %v does not hold the fake Offline entry", types)
	}
	line := between0108(t, checkHelp0108(t), "--types <list>", "--exit-on")
	if want := "available: " + strings.Join(types, ", ") + ")"; !strings.Contains(line, want) {
		t.Fatalf("check --types help line = %q, want %q", line, want)
	}
}

// The check --output error and help line list the check format list.
func TestCheckOutputMessagesFollowTheList_0108(t *testing.T) {
	const fake = "zzfmt0108"
	set0108(t, &checkFormatList, append(slices.Clone(checkFormatList), fake))
	want := strings.Join(checkFormatList, ", ")
	_, err := parseOutputSpec("no-such-format")
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("unknown --output error = %v, want it to list %q", err, want)
	}
	line := between0108(t, checkHelp0108(t), "--output FORMAT[=PATH]", "--changed")
	if !strings.Contains(line, want) {
		t.Fatalf("check --output help line = %q, want it to list %q", line, want)
	}
}

// The scan warning lists the scan list, the last item after " or ".
func TestScanWarningFollowsTheList_0108(t *testing.T) {
	const fake = "zzscan0108"
	set0108(t, &scanFormatList, append(slices.Clone(scanFormatList), fake))
	var stderr strings.Builder
	if _, err := resolveScanOutput(&stderr, "no-such-format", nil, true); err != nil {
		t.Fatal(err)
	}
	if want := "(want " + orList0108(scanFormatList) + ")"; !strings.Contains(stderr.String(), want) {
		t.Fatalf("scan warning = %q, want %q", stderr.String(), want)
	}
}

// The scan warning keeps today's words when the list is not changed. Green
// at RED (guard, P14: scan's stderr does not change).
func TestScanWarningKeepsTodaysWords_0108(t *testing.T) {
	var stderr strings.Builder
	if _, err := resolveScanOutput(&stderr, "no-such-format", nil, true); err != nil {
		t.Fatal(err)
	}
	const want = "(want text, json, sarif, html, md, cyclonedx or csv)"
	if !strings.Contains(stderr.String(), want) {
		t.Fatalf("scan warning = %q, want %q", stderr.String(), want)
	}
}

// scanOutputHelp0108 is the scan/prove --output help line, words joined.
func scanOutputHelp0108(t *testing.T) string {
	t.Helper()
	return words0108(between0108(t, help0108(t), "--output <format>", "--exit-on <severity>"))
}

// The scan/prove --output help line: the scan formats that are not cbom
// formats first, then "scan also" and the cbom formats, each in list order.
func TestScanHelpFollowsTheListAndCBOMFormats_0108(t *testing.T) {
	const plain, doc = "zzscan0108", "zzdoc0108"
	set0108(t, &scanFormatList, append(slices.Clone(scanFormatList), plain, doc))
	set0108(t, &cbomFormats, maps.Clone(cbomFormats))
	cbomFormats[doc] = true
	line := scanOutputHelp0108(t)
	head, tail, ok := strings.Cut(line, "scan also")
	if !ok {
		t.Fatalf("scan --output help line = %q has no \"scan also\" part", line)
	}
	if !strings.Contains(head, plain) || strings.Contains(head, doc) {
		t.Errorf("first part = %q, want %s and not %s", head, plain, doc)
	}
	if !strings.Contains(tail, doc) || strings.Contains(tail, plain) {
		t.Errorf("scan also part = %q, want %s and not %s", tail, doc, plain)
	}
}

// Same words as today when nothing is added. Green at RED (guard).
func TestScanHelpKeepsTodaysWords_0108(t *testing.T) {
	const want = "text (default), json, sarif, html, md; scan also cyclonedx, csv (need cbom in --types)"
	if line := scanOutputHelp0108(t); !strings.Contains(line, want) {
		t.Fatalf("scan --output help line = %q, want %q", line, want)
	}
}

// The documents error names, for each engine missing from --types, its
// formats in format-list order joined with " and ".
func TestDocumentsErrorFollowsDocumentEngine_0108(t *testing.T) {
	const format, engine = "zzdoc0108", "zzengine0108"
	set0108(t, &checkFormatList, append(slices.Clone(checkFormatList), format))
	engines := map[string]string{format: engine}
	maps.Copy(engines, documentEngine)
	set0108(t, &documentEngine, engines)
	err := requireCBOMForDocuments(checkOpts{outputs: []outputSpec{{format: format, path: "out.zz"}}})
	if err == nil {
		t.Fatalf("an output of %s without %s in --types must be a usage error", format, engine)
	}
	msg := err.Error()
	if !strings.Contains(msg, "--output "+format) || !strings.Contains(msg, engine+" in --types") {
		t.Fatalf("documents error = %q, want it to name --output %s and %s", msg, format, engine)
	}
}

// Today's words while cbom is the only document engine. Green at RED (guard).
func TestDocumentsErrorKeepsTodaysWords_0108(t *testing.T) {
	err := requireCBOMForDocuments(checkOpts{outputs: []outputSpec{{format: "csv", path: "out.csv"}}})
	const want = "--output cyclonedx and csv need cbom in --types"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("documents error = %v, want %q", err, want)
	}
}

// With the engine in --types there is no error.
func TestDocumentsNoErrorWhenTheEngineRuns_0108(t *testing.T) {
	const format, engine = "zzdoc0108", "zzengine0108"
	set0108(t, &checkFormatList, append(slices.Clone(checkFormatList), format))
	engines := map[string]string{format: engine}
	maps.Copy(engines, documentEngine)
	set0108(t, &documentEngine, engines)
	opts := checkOpts{types: []string{engine}, outputs: []outputSpec{{format: format, path: "out.zz"}}}
	if err := requireCBOMForDocuments(opts); err != nil {
		t.Fatalf("documents error = %v with %s in --types", err, engine)
	}
	if !needsCBOMOrDocument0108(opts) {
		t.Fatalf("an output of %s must ask the engine for its document", format)
	}
}

// needsCBOMOrDocument0108 reports whether the child is asked for --document.
func needsCBOMOrDocument0108(o checkOpts) bool {
	return chk0110Has(o.childArgs(), "--document")
}
