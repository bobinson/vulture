package config

import "testing"

// TestIsLocalURL_Characterization pins how isLocalURL reads a URL today,
// edge cases included, so a structural change cannot alter the answer.
func TestIsLocalURL_Characterization(t *testing.T) {
	cases := map[string]bool{
		"":                           false,
		"localhost":                  true,
		"http://localhost":           true,
		"http://localhost:8080/v1":   true,
		"http://LOCALHOST:8080":      false,
		"http://127.0.0.1:1234?x=1":  true,
		"http://127.5.6.7#frag":      true,
		"http://[::1]:11434/v1":      true,
		"http://[::1]":               false, // quirk: port strip eats the last group
		"::1":                        false, // same quirk
		"http://10.0.0.1":            true,
		"http://192.168.1.1:80":      true,
		"http://172.16.0.1":          true,
		"http://172.31.255.255:9":    true,
		"http://172.15.0.1":          false,
		"http://172.32.0.1":          false,
		"http://172.abc":             false,
		"http://172.20":              true,
		"https://api.openai.com/v1":  false,
		"https://10.example.com":     true,
		"http://user@localhost:80":   false,
		"http://[fe80::1]:80":        false,
		"ftp://192.168.0.5/path?q#f": true,
		"http://8.8.8.8":             false,
		"localhost:1234/a/b":         true,
		"http://host:1:2":            false,
	}
	for in, want := range cases {
		if got := isLocalURL(in); got != want {
			t.Errorf("isLocalURL(%q) = %v, want %v", in, got, want)
		}
	}
}
