package main

// Feature 0108 S6 coverage: orJoin with fewer than two items, which no
// message list of today reaches (the scan list and the --color values are
// longer).

import "testing"

func TestOrJoin_0108(t *testing.T) {
	cases := []struct {
		list []string
		want string
	}{
		{nil, ""},
		{[]string{"a"}, "a"},
		{[]string{"a", "b"}, "a or b"},
		{[]string{"a", "b", "c"}, "a, b or c"},
	}
	for _, tc := range cases {
		if got := orJoin(tc.list); got != tc.want {
			t.Errorf("orJoin(%q) = %q, want %q", tc.list, got, tc.want)
		}
	}
}
