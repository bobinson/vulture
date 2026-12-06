package netguard

import (
	"net"
	"testing"
)

// TestIsInternalIPEachRule pins the answer for one address per rule, so a
// change in how the rules are checked cannot change the result.
func TestIsInternalIPEachRule(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},        // loopback
		{"::1", true},              // loopback v6
		{"10.1.2.3", true},         // private
		{"fd00::1", true},          // private v6 (ULA)
		{"169.254.1.1", true},      // link-local unicast
		{"fe80::1", true},          // link-local unicast v6
		{"224.0.0.1", true},        // link-local multicast
		{"ff02::1", true},          // link-local multicast v6
		{"ff01::1", true},          // interface-local multicast
		{"239.1.1.1", true},        // multicast
		{"0.0.0.0", true},          // unspecified
		{"::", true},               // unspecified v6
		{"100.64.0.1", true},       // CGNAT
		{"0.1.2.3", true},          // "this network"
		{"198.18.0.1", true},       // benchmarking
		{"192.0.0.8", true},        // IETF protocol assignments
		{"8.8.8.8", false},         // public
		{"2001:4860::8888", false}, // public v6
		{"100.128.0.1", false},     // just past CGNAT
	}
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		if ip == nil {
			t.Fatalf("bad test address %q", c.ip)
		}
		if got := IsInternalIP(ip); got != c.want {
			t.Errorf("IsInternalIP(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
	if !IsInternalIP(nil) {
		t.Error("IsInternalIP(nil) = false, want true")
	}
}
