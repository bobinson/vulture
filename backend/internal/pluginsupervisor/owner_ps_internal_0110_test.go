package pluginsupervisor

import "testing"

// `docker ps` reads the owner label as a FOURTH column, so three-column output
// (an older mock, or a container without the label) still parses.
func TestParsePSOutput_ReadsTheOwnerColumn(t *testing.T) {
	got := parsePSOutput("vulture-agent-a\timg\tUp 1m\tv1-mine\nvulture-agent-b\timg\tUp\t\nvulture-agent-c|img|Up\n")
	want := []RunningContainer{
		{Name: "vulture-agent-a", Image: "img", Status: "Up 1m", Owner: "v1-mine"},
		{Name: "vulture-agent-b", Image: "img", Status: "Up"},
		{Name: "vulture-agent-c", Image: "img", Status: "Up"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}
