package report

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

// GitHub workflow commands (feature 0108 §5.4): one ::error, ::warning or
// ::notice line per finding, the command from the severity table. GitHub
// shows at most 10 annotations of each level per step, so at most
// githubCap of each are written, most severe first (prepared order), and
// one more ::notice:: line counts the rows the cap left out (within the
// notice budget). Baseline-matched rows are left out before the cap.

// githubCap is the annotations written per command.
var githubCap = map[string]int{"error": 10, "warning": 10, "notice": 9}

// githubData escapes a command's message; githubProperty a property value
// (actions/toolkit's escapeData and escapeProperty).
var (
	githubData     = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	githubProperty = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C")
)

func renderGitHub(w io.Writer, r Report) error {
	bw := bufio.NewWriter(w)
	shown, _ := shownFindings(r)
	written := map[string]int{}
	dropped := 0
	for _, f := range shown {
		cmd := severityOf(f.Severity).command
		if written[cmd] >= githubCap[cmd] {
			dropped++
			continue
		}
		written[cmd]++
		_, _ = bw.WriteString(githubLine(cmd, f))
	}
	if dropped > 0 {
		_, _ = bw.WriteString("::notice::" + strconv.Itoa(dropped) + " more findings; see the md step summary or --output json\n")
	}
	return bw.Flush()
}

// githubLine is `::<cmd> file=…,line=…,endLine=…,title=<check_id>::<title>`.
func githubLine(cmd string, f Finding) string {
	return "::" + cmd + " file=" + githubProperty.Replace(f.FilePath) + githubLines(f) +
		",title=" + githubProperty.Replace(f.CheckID) + "::" + githubData.Replace(f.Title+alsoReported(f)) + "\n"
}

// githubLines are the line properties: none without a line, endLine only
// when it does not end before the start.
func githubLines(f Finding) string {
	if f.LineStart <= 0 {
		return ""
	}
	s := ",line=" + strconv.Itoa(f.LineStart)
	if end := f.endLine(); end > 0 {
		s += ",endLine=" + strconv.Itoa(end)
	}
	return s
}
