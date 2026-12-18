package report

import (
	"encoding/xml"
	"io"
	"strconv"
	"strings"
)

// JUnit XML (feature 0108 §5.4): one <testsuite name="vulture.<engine>">
// per engine, one <testcase> per finding. Only a row that blocks
// (Finding.Blocks) is a <failure>; a baseline-matched row and a row that
// does not block are <skipped>. A failed engine's suite has one "engine
// error" case holding its errors, so a crashed skill never shows as a pass;
// any other engine with no findings has one passing "no findings" case.
// When the engine of each finding is unknown (feature 0108 §5.2, rule 3),
// one suite "vulture" holds every finding. encoding/xml escapes every
// value; sanitize removed the control runes.

type junitMessage struct {
	Message string `xml:"message,attr,omitempty"`
	Type    string `xml:"type,attr,omitempty"`
	Text    string `xml:",chardata"`
}

type junitCase struct {
	Classname string        `xml:"classname,attr,omitempty"`
	Name      string        `xml:"name,attr"`
	Props     *junitProps   `xml:"properties,omitempty"`
	Failure   *junitMessage `xml:"failure,omitempty"`
	Skipped   *junitMessage `xml:"skipped,omitempty"`
	Error     *junitMessage `xml:"error,omitempty"`
}

// junitProps name the engines of a folded row: one property per engine,
// `engine.<type>` = its check_id, the shown row's first (feature 0108 §5.6).
type junitProps struct {
	List []junitProp `xml:"property"`
}

type junitProp struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Errors   int         `xml:"errors,attr"`
	Skipped  int         `xml:"skipped,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitSuites struct {
	XMLName xml.Name     `xml:"testsuites"`
	Suites  []junitSuite `xml:"testsuite"`
}

func renderJUnit(w io.Writer, r Report) error {
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(junitSuites{Suites: suitesOf(r)}); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

// suitesOf is one suite per engine, in engine order, or the one suite
// "vulture" when the findings' engines are unknown.
func suitesOf(r Report) []junitSuite {
	if len(r.Findings) > 0 && r.Findings[0].Engine() == "" {
		return []junitSuite{suiteOf("vulture", r, r.Findings, failedEngines(r.Engines), len(r.Findings))}
	}
	byEngine, reported := findingsByEngine(r.Findings), reportedBy(r.Findings)
	suites := make([]junitSuite, 0, len(r.Engines))
	for _, e := range r.Engines {
		suites = append(suites, suiteOf("vulture."+e.Type, r, byEngine[e.Type], e, reported[e.Type]))
	}
	return suites
}

func findingsByEngine(fs []Finding) map[string][]Finding {
	out := map[string][]Finding{}
	for _, f := range fs {
		out[f.Engine()] = append(out[f.Engine()], f)
	}
	return out
}

// failedEngines is one Engine for the "vulture" suite: failed, with every
// error, when any engine failed.
func failedEngines(es []Engine) Engine {
	var out Engine
	for _, e := range es {
		if e.Status == "failed" {
			out.Status = "failed"
			out.Errors = append(out.Errors, e.Errors...)
		}
	}
	return out
}

// reportedBy counts the rows each engine reported, a row folded into
// another engine's row included, so an engine whose only row was folded
// away never gets the passing "no findings" case (feature 0108 §5.6). A
// plain row counts for its own engine; a folded row counts once for each
// entry of Engines, its own engine (the first entry) included.
func reportedBy(fs []Finding) map[string]int {
	n := map[string]int{}
	for _, f := range fs {
		n[f.Engine()] += boolRank(len(f.Engines) == 0)
		for _, h := range f.Engines {
			n[h.Engine]++
		}
	}
	return n
}

// suiteOf is one suite: a case per row of fs, then the closing case;
// reported is the number of rows the suite's engine reported.
func suiteOf(name string, r Report, fs []Finding, e Engine, reported int) junitSuite {
	su := junitSuite{Name: name}
	for _, f := range fs {
		su.add(caseOf(r, f))
	}
	if c, ok := closingCase(e, reported); ok {
		su.add(c)
	}
	return su
}

// add appends c and counts it.
func (su *junitSuite) add(c junitCase) {
	su.Cases = append(su.Cases, c)
	su.Tests++
	su.Failures += boolRank(c.Failure != nil)
	su.Skipped += boolRank(c.Skipped != nil)
	su.Errors += boolRank(c.Error != nil)
}

func caseOf(r Report, f Finding) junitCase {
	c := junitCase{Classname: f.FilePath, Name: f.CheckID + ":" + strconv.Itoa(f.LineStart), Props: junitPropsOf(f)}
	switch {
	case r.matched(f):
		c.Skipped = &junitMessage{Message: "in baseline: " + f.Title}
	case f.Blocks():
		c.Failure = &junitMessage{Message: f.Title, Type: f.Severity, Text: f.Recommendation}
	default:
		c.Skipped = &junitMessage{Message: "does not block: " + f.Title}
	}
	return c
}

// junitPropsOf is the properties of a folded row; nil for any other row.
func junitPropsOf(f Finding) *junitProps {
	if len(f.Engines) == 0 {
		return nil
	}
	p := &junitProps{List: make([]junitProp, len(f.Engines))}
	for i, h := range f.Engines {
		p.List[i] = junitProp{Name: "engine." + h.Engine, Value: h.CheckID}
	}
	return p
}

// closingCase is a failed engine's "engine error" case, or the passing "no
// findings" case of an engine with none.
func closingCase(e Engine, findings int) (junitCase, bool) {
	if e.Status == "failed" {
		return junitCase{Name: "engine error", Error: &junitMessage{Message: "engine failed", Text: strings.Join(e.Errors, "\n")}}, true
	}
	return junitCase{Name: "no findings"}, findings == 0
}
