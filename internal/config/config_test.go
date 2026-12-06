package config

import "testing"

func TestValidPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/": true, "/abc/": true, "/a.b_c~d-e/f/": true, "/dns-query": true,
		"": false, "abc/": false, "/a b/": false, "/{x}/": false, "/a%20b/": false, "/a?b/": false, "GET /": false,
	} {
		if got := ValidPath(p); got != want {
			t.Errorf("ValidPath(%q) = %v, want %v", p, got, want)
		}
	}
}
