package db

import "testing"

func TestStripHostPort(t *testing.T) {
	cases := []struct{ in, want string }{
		{"10.0.188.136:3000", "10.0.188.136"},
		{"10.0.188.136", "10.0.188.136"},
		{"[2001:db8::1]:8080", "2001:db8::1"},
		{"2001:db8::1", "2001:db8::1"},
		{" 1.2.3.4:80 ", "1.2.3.4"},
		{"example.com:443", "example.com"},
		{"api.example.com:8080", "api.example.com"},
		{"example.com", "example.com"},
	}
	for _, c := range cases {
		if got := stripHostPort(c.in); got != c.want {
			t.Errorf("stripHostPort(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
