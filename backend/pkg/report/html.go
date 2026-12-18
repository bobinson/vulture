package report

import (
	"html/template"
	"io"
	"slices"
	"strings"
)

// noOwner groups the findings whose references name no owner.
const noOwner = "(no owner)"

// htmlPage is one self-contained page: no script, no external fetch, a CSP
// that forbids everything but inline style. html/template escapes every
// value; no value is ever marked as trusted markup.
var htmlPage = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vulture report</title>
<style>
body{font-family:system-ui,sans-serif;background:#F6F5F0;color:#1f2328;margin:2rem;line-height:1.45}
h1{font-size:1.4rem}h2{font-size:1.15rem;margin-top:2rem}h3{font-size:1rem;margin:1rem 0 .25rem}
.top{background:#fff;border:1px solid #e5e3da;border-radius:8px;padding:1rem 1.25rem}
.score{font-size:1.6rem;font-weight:600;color:#2563eb}
.f{background:#fff;border:1px solid #e5e3da;border-radius:6px;padding:.6rem .9rem;margin:.4rem 0}
.sev{font-weight:600;text-transform:uppercase;font-size:.8rem}
pre{background:#f1efe8;padding:.5rem;overflow:auto;white-space:pre-wrap}
code{font-size:.9em}
</style>
</head>
<body>
<h1>{{.Tool}}</h1>
<section class="top">
<p>Verdict: <strong>{{.Verdict}}</strong></p>
{{if .HasReadiness}}<p>{{.ReadinessLabel}}: <span class="score">{{.ReadinessValue}}</span></p>{{end}}
{{range .Engines}}<p>{{.Line}}{{range .Errors}}<br>error: {{.}}{{end}}</p>{{end}}
<p>Findings: {{.Total}}{{.BaselineNote}}</p>{{with .Skipped}}
<p>{{.}}</p>{{end}}
</section>
{{range .Owners}}<h2>Owner: {{.Name}}</h2>
{{range .Files}}<h3><code>{{.Path}}</code></h3>
{{range .Findings}}<div class="f"><span class="sev">{{.Severity}}</span> {{.Title}}
<div><code>{{.Location}}</code> · <code>{{.CheckID}}</code> · {{.Category}}</div>
{{if .Description}}<p>{{.Description}}</p>{{end}}{{if .Recommendation}}<p>Fix: {{.Recommendation}}</p>{{end}}{{if .Snippet}}<pre>{{.Snippet}}</pre>{{end}}</div>
{{end}}{{end}}{{end}}
{{if .Partly}}<h2>Partly scanned</h2>{{template "listed" .Partly}}{{end}}
{{if .NotScanned}}<h2>Not scanned</h2>{{template "listed" .NotScanned}}{{end}}
</body>
</html>
{{define "listed"}}<ul>{{range .}}<li><code>{{.Path}}</code> ({{.Note}})</li>{{end}}</ul>{{end}}`))

type htmlView struct {
	Tool, Verdict                  string
	HasReadiness                   bool
	ReadinessLabel, ReadinessValue string
	Engines                        []htmlEngine
	Total                          int
	BaselineNote, Skipped          string
	Owners                         []htmlOwner
	Partly, NotScanned             []htmlListed
}

// htmlEngine is one engine's line (engineLines) and its errors.
type htmlEngine struct {
	Line   string
	Errors []string
}

// htmlListed is one partly scanned or not scanned file and what is shown
// beside it.
type htmlListed struct {
	Path, Note string
}

type htmlOwner struct {
	Name  string
	Files []htmlFile
}

type htmlFile struct {
	Path     string
	Findings []htmlFinding
}

type htmlFinding struct {
	Severity, Title, Location, CheckID, Category string
	Description, Recommendation, Snippet         string
}

// renderHTML writes the page: score, status and each engine's summary at
// the top, then the findings grouped by owner, then file; baseline-matched
// rows are counted, not shown.
func renderHTML(w io.Writer, r Report) error {
	shown, inBaseline := shownFindings(r)
	v := htmlView{
		Tool: r.Tool, Verdict: r.Verdict, HasReadiness: r.Readiness != nil, Engines: htmlEngines(r),
		Total: len(shown), BaselineNote: baselineNote(r, inBaseline), Skipped: skippedLine(r),
		Owners: groupByOwner(shown),
	}
	partly, rest := splitPartly(r.NotScanned)
	v.Partly, v.NotScanned = htmlListedOf(partly), htmlListedOf(rest)
	if v.HasReadiness {
		v.ReadinessLabel, v.ReadinessValue = readinessLabel(r), readinessValue(r)
	}
	return htmlPage.Execute(w, v)
}

func htmlEngines(r Report) []htmlEngine {
	lines := engineLines(r)
	out := make([]htmlEngine, len(lines))
	for i, line := range lines {
		out[i] = htmlEngine{Line: line, Errors: r.Engines[i].Errors}
	}
	return out
}

func htmlListedOf(ns []NotScanned) []htmlListed {
	out := make([]htmlListed, 0, len(ns))
	for _, n := range ns {
		out = append(out, htmlListed{Path: n.Path, Note: n.note()})
	}
	return out
}

// groupByOwner groups findings, in prepared order, by owner (named owners
// in order, the ownerless last), then by file in path order; inside a file
// the most severe come first.
func groupByOwner(fs []Finding) []htmlOwner {
	byOwner := map[string]map[string][]Finding{}
	for _, f := range fs {
		o := ownerKey(f)
		if byOwner[o] == nil {
			byOwner[o] = map[string][]Finding{}
		}
		byOwner[o][f.FilePath] = append(byOwner[o][f.FilePath], f)
	}
	out := make([]htmlOwner, 0, len(byOwner))
	for _, o := range sortedOwnerKeys(byOwner) {
		out = append(out, htmlOwner{Name: o, Files: groupFiles(byOwner[o])})
	}
	return out
}

func ownerKey(f Finding) string {
	if o := owners(f); o != "" {
		return o
	}
	return noOwner
}

func sortedOwnerKeys(m map[string]map[string][]Finding) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		if (a == noOwner) != (b == noOwner) {
			return boolRank(a == noOwner) - boolRank(b == noOwner)
		}
		return strings.Compare(a, b)
	})
	return keys
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

func groupFiles(byFile map[string][]Finding) []htmlFile {
	paths := make([]string, 0, len(byFile))
	for p := range byFile {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	out := make([]htmlFile, 0, len(paths))
	for _, p := range paths {
		out = append(out, htmlFile{Path: p, Findings: htmlFindings(byFile[p])})
	}
	return out
}

func htmlFindings(fs []Finding) []htmlFinding {
	out := make([]htmlFinding, 0, len(fs))
	for _, f := range fs {
		out = append(out, htmlFinding{
			Severity: f.Severity, Title: f.Title, Location: location(f), CheckID: f.CheckID, Category: f.Category,
			Description: f.Description, Recommendation: f.Recommendation, Snippet: f.CodeSnippet,
		})
	}
	return out
}
