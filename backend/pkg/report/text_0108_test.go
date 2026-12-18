package report_test

// Feature 0108 S8 (design §5.3, Q7): the new text layout. Findings are
// grouped by file (sorted path) under a `file: <path>` header; inside a
// file by line, then severity rank, then check_id. A row is the line number
// right-aligned to the widest in its file (`-` without a line), the
// severity padded to 8, the check_id and the title. A check_id prints its
// fix once, at its first row; later rows print `fix: see <id> above`. The
// description is not printed; owner lines stay. Each entry under Partly
// scanned / Not scanned is `  -  <path>  (<note>)`. Colour only through
// RenderText with Color.

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// layoutDoc0108 is one cwe engine (gate high) with rows in three files,
// given out of order on the wire.
func layoutDoc0108() map[string]any {
	owned := row0108("cwe.b.cmd", "high", "svc/app.py", 12, "Command built from input")
	owned["references"] = []string{"owner:@app-team", "https://cwe.mitre.org/data/definitions/78.html"}
	rows := []map[string]any{
		row0108("cwe.injection.sql", "high", "svc/app.py", 90, "SQL query built from request input"),
		row0108("cwe.zz.medium", "medium", "svc/app.py", 12, "Medium thing on line twelve"),
		blocking0108(row0108("cwe.injection.sql", "high", "svc/app.py", 12, "SQL query built from request input")),
		row0108("cwe.xss.reflected", "medium", "svc/app.py", 48, "Reflected value in HTML response"),
		owned,
		row0108("cwe.late.row", "low", "svc/app.py", 120, "Row on a three-digit line"),
		blocking0108(row0108("cwe.b.cmd", "critical", "lib/util.py", 5, "Command built from input")),
		row0108("cwe.config.flag", "low", "Makefile", 0, "Debug flag set"),
	}
	doc := doc0108("full", "blocked", eng0108{typ: "cwe", status: "complete", exitOn: "high", rows: rows})
	doc["not_scanned"] = []any{
		map[string]any{"path": "app/wide.py", "reason": "long_lines_skipped", "partial": true, "lines_skipped": 3},
		map[string]any{"path": "vendor/big.js", "reason": "too_large"},
	}
	return doc
}

// row0108Fields are the line, severity and check_id of a text row and its
// title: the words after the check_id.
func rowFields0108(line string) (num, sev, checkID, title string) {
	f := strings.Fields(line)
	if len(f) < 4 {
		return "", "", "", ""
	}
	return f[0], f[1], f[2], strings.Join(f[3:], " ")
}

// rowsOf0108 are the rows of the file group headed `file: <path>`, in order:
// the lines up to the next header or blank line whose first word is a line
// number or "-".
func rowsOf0108(t *testing.T, out, path string) []string {
	t.Helper()
	lines := lines0108(out)
	at := slices.Index(lines, "file: "+path)
	if at < 0 {
		t.Fatalf("no header %q in:\n%s", "file: "+path, out)
	}
	var rows []string
	for _, l := range lines[at+1:] {
		if l == "" || strings.HasPrefix(l, "file: ") {
			break
		}
		if num, _, _, _ := rowFields0108(l); num == "-" || strings.Trim(num, "0123456789") == "" && num != "" {
			rows = append(rows, l)
		}
	}
	return rows
}

func TestTextGroupsByFile_0108(t *testing.T) {
	out := renderOK(t, "text", report0108(t, layoutDoc0108()))
	headers := linesStarting(out, "file: ")
	want := []string{"file: Makefile", "file: lib/util.py", "file: svc/app.py"}
	if !slices.Equal(headers, want) {
		t.Fatalf("file headers = %q, want %q in:\n%s", headers, want, out)
	}
	var got []string
	for _, row := range rowsOf0108(t, out, "svc/app.py") {
		num, sev, id, _ := rowFields0108(row)
		got = append(got, num+" "+sev+" "+id)
	}
	wantRows := []string{
		"12 HIGH cwe.b.cmd", "12 HIGH cwe.injection.sql", "12 MEDIUM cwe.zz.medium",
		"48 MEDIUM cwe.xss.reflected", "90 HIGH cwe.injection.sql", "120 LOW cwe.late.row",
	}
	if !slices.Equal(got, wantRows) {
		t.Errorf("svc/app.py rows = %q, want %q", got, wantRows)
	}
}

func TestTextRowColumns_0108(t *testing.T) {
	out := renderOK(t, "text", report0108(t, layoutDoc0108()))
	rows := rowsOf0108(t, out, "svc/app.py")
	if len(rows) != 6 {
		t.Fatalf("svc/app.py has %d rows, want 6:\n%s", len(rows), out)
	}
	numEnd, sevAt, idAt := map[int]bool{}, map[int]bool{}, map[int]bool{}
	for _, row := range rows {
		num, sev, id, title := rowFields0108(row)
		numEnd[strings.Index(row, num)+len(num)] = true
		sevAt[strings.Index(row, " "+sev+" ")+1] = true
		idAt[strings.Index(row, " "+id+" ")+1] = true
		if !strings.HasSuffix(row, " "+title) {
			t.Errorf("row %q does not end with its title", row)
		}
	}
	if len(numEnd) != 1 || len(sevAt) != 1 || len(idAt) != 1 {
		t.Errorf("columns not aligned (line numbers right-aligned, severity padded to 8):\n%s", strings.Join(rows, "\n"))
	}
}

func TestTextRowWithoutLineShowsDash_0108(t *testing.T) {
	out := renderOK(t, "text", report0108(t, layoutDoc0108()))
	rows := rowsOf0108(t, out, "Makefile")
	if len(rows) != 1 {
		t.Fatalf("Makefile rows = %q, want one", rows)
	}
	if num, sev, id, title := rowFields0108(rows[0]); num != "-" || sev != "LOW" || id != "cwe.config.flag" || title != "Debug flag set" {
		t.Errorf("row without a line = %q, want - LOW cwe.config.flag Debug flag set", rows[0])
	}
}

// nextLine is the line after the one that equals row (trimmed).
func nextLine0108(t *testing.T, out, row string) string {
	t.Helper()
	lines := lines0108(out)
	i := slices.Index(lines, row)
	if i < 0 || i+1 >= len(lines) {
		t.Fatalf("row %q has no next line in:\n%s", row, out)
	}
	return strings.TrimSpace(lines[i+1])
}

func TestTextFixOncePerCheckID_0108(t *testing.T) {
	out := renderOK(t, "text", report0108(t, layoutDoc0108()))
	byID := map[string][]string{}
	for _, path := range []string{"Makefile", "lib/util.py", "svc/app.py"} {
		for _, row := range rowsOf0108(t, out, path) {
			_, _, id, _ := rowFields0108(row)
			byID[id] = append(byID[id], nextLine0108(t, out, row))
		}
	}
	for id, fixes := range byID {
		want := []string{"fix: recommendation for " + id}
		for range fixes[1:] {
			want = append(want, "fix: see "+id+" above")
		}
		if !slices.Equal(fixes, want) {
			t.Errorf("fix lines of %s = %q, want %q", id, fixes, want)
		}
	}
	if len(byID["cwe.injection.sql"]) != 2 || len(byID["cwe.b.cmd"]) != 2 {
		t.Errorf("want two rows each of cwe.injection.sql and cwe.b.cmd: %v", byID)
	}
}

func TestTextNoDescriptionOwnerKept_0108(t *testing.T) {
	out := renderOK(t, "text", report0108(t, layoutDoc0108()))
	if strings.Contains(out, "description of ") {
		t.Errorf("text prints a description:\n%s", out)
	}
	owner := 0
	for _, l := range lines0108(out) {
		if strings.TrimSpace(l) == "owner: @app-team" {
			owner++
		}
	}
	if owner != 1 {
		t.Errorf("want one owner line \"owner: @app-team\", got %d:\n%s", owner, out)
	}
	if len(rowsOf0108(t, out, "svc/app.py")) != 6 {
		t.Errorf("no new-layout rows to check")
	}
}

func TestTextNotScannedEntries_0108(t *testing.T) {
	out := renderOK(t, "text", report0108(t, layoutDoc0108()))
	for _, want := range []string{"  -  app/wide.py  (3 long lines skipped)", "  -  vendor/big.js  (too_large)"} {
		if !slices.Contains(lines0108(out), want) {
			t.Errorf("text lacks the entry line %q:\n%s", want, out)
		}
	}
	for _, heading := range []string{"Partly scanned: 1", "Not scanned: 1"} {
		if !slices.Contains(lines0108(out), heading) {
			t.Errorf("text lacks the heading %q", heading)
		}
	}
}

func TestTextFindingsLine_0108(t *testing.T) {
	out := renderOK(t, "text", report0108(t, layoutDoc0108()))
	want := fmt.Sprintf("Findings: %d in %d files; %d block (exit %d)", 8, 3, 2, 1)
	if got := linesStarting(out, "Findings: "); len(got) != 1 || got[0] != want {
		t.Errorf("findings line = %q, want %q", got, want)
	}
}

const esc0108 = "\x1b"

// sgr0108 matches one ANSI SGR escape sequence.
var sgr0108 = regexp.MustCompile("\x1b\\[[0-9;]*m")

func TestTextColourOnlyWithColor_0108(t *testing.T) {
	r := report0108(t, layoutDoc0108())
	if out := renderOK(t, "text", r); strings.Contains(out, esc0108) {
		t.Errorf("Render(text) holds an escape sequence")
	}
	if out := colourText(t, r, false); strings.Contains(out, esc0108) || out == "" {
		t.Errorf("RenderText without colour holds an escape sequence or nothing: %q", out)
	}
	coloured := colourText(t, r, true)
	first, _, _ := strings.Cut(coloured, "\n")
	if !strings.Contains(first, esc0108+"[1m") || !strings.Contains(first, "verdict") {
		t.Errorf("the verdict line is not bold: %q", first)
	}
	plain := sgr0108.ReplaceAllString(coloured, "")
	if plain != colourText(t, r, false) {
		t.Errorf("colour changed more than escape sequences:\n%s\n---\n%s", plain, colourText(t, r, false))
	}
}
