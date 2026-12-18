// Package agentlimit reads VULTURE_AGENT_MAX_AUDIT_SECONDS, the whole-audit
// limit of an agent, the way the agents read it: audit_runner's
// _safe_int_env, which is Python's int() of the value with 900 for "" and for
// a value that is not an integer (feature 0108 §5.7, P25). `vulture check`
// reads it with Seconds; the backend shares DefaultSeconds. It is public
// because `internal/` cannot be imported by the CI client.
//
// One difference stays: int() also reads digits of other scripts (Arabic-Indic
// and the like); PyInt reads ASCII digits only, so such a value is the default.
package agentlimit

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// Var is the variable the agents and `vulture check` read.
const Var = "VULTURE_AGENT_MAX_AUDIT_SECONDS"

// DefaultSeconds is the limit when Var is unset, empty or not an integer.
const DefaultSeconds = 900

// pyInt is the text Python's int() reads in base 10, after the spaces around
// it: an optional sign, then ASCII digits with one "_" between two digits.
var pyInt = regexp.MustCompile(`^[+-]?[0-9]+(?:_[0-9]+)*$`)

// PyInt reads s as Python's int(s) does for a str in base 10, and whether s
// is such an integer. A value past int64 is cut to the nearest end
// (math.MaxInt64 or math.MinInt64): for a limit, as good as none.
func PyInt(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if !pyInt.MatchString(s) {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.ReplaceAll(s, "_", ""), 10, 64)
	return n, err == nil || errors.Is(err, strconv.ErrRange)
}

// Seconds is the limit value gives, as _safe_int_env reads it: "" is
// DefaultSeconds; an integer is itself (0 or less means no limit); anything
// else is DefaultSeconds and not valid, which the caller reports, as the
// agents log invalid_env_int.
func Seconds(value string) (n int64, valid bool) {
	if value == "" {
		return DefaultSeconds, true
	}
	if n, ok := PyInt(value); ok {
		return n, true
	}
	return DefaultSeconds, false
}
