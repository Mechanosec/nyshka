package main

import (
	"strings"
	"testing"
)

func TestParseSeed(t *testing.T) {
	for _, c := range []struct {
		raw    string
		forced Kind
		kind   Kind
		value  string
	}{
		{"example.com", "", "domain", "example.com"},
		{"https://Example.com/path", "", "domain", "example.com"},
		{"example.com.", "", "domain", "example.com"},
		{"8.8.8.8", "", "ip", "8.8.8.8"},
		{"2001:4860:4860::8888", "", "ip", "2001:4860:4860::8888"},
		{"Bob@Example.com", "", "email", "bob@example.com"},
		{"0671234567", "", "phone", "+380671234567"},
		{"380671234567", "", "phone", "+380671234567"},
		{"+38 (067) 123-45-67", "", "phone", "+380671234567"},
		{"ivan_dev", "", "nick", "ivan_dev"},
		{"ivan.dev", "nick", "nick", "ivan.dev"},
	} {
		got, err := ParseSeed(c.raw, c.forced)
		if err != nil || got != (Seed{c.kind, c.value}) {
			t.Errorf("ParseSeed(%q, %q) = %v, %v", c.raw, c.forced, got, err)
		}
	}
}

func TestParseSeedRejects(t *testing.T) {
	for _, c := range []struct {
		raw    string
		forced Kind
	}{
		{"", ""}, {"192.168.1.1", ""}, {"127.0.0.1", ""}, {"192.168.1.999", ""},
		{"+380001", ""}, {"00380671234567", ""}, {"80671234567", ""}, {"приклад.укр", ""}, {"-rf", ""}, {"a b", ""},
		{"a/b", "nick"}, {"example.com", "foo"}, {"example.com", "ip"},
	} {
		if got, err := ParseSeed(c.raw, c.forced); err == nil {
			t.Errorf("ParseSeed(%q, %q) = %v, want error", c.raw, c.forced, got)
		}
	}
	if _, err := ParseSeed("приклад.укр", ""); !strings.Contains(err.Error(), "xn--") {
		t.Errorf("no xn-- hint: %v", err)
	}
}
