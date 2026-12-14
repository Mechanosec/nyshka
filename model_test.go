package main

import (
	"reflect"
	"testing"
)

func TestMergeKeepsAllEvidence(t *testing.T) {
	got := Merge([]Finding{
		{"host", "a.example", "hypothesis", []Evidence{{Source: "one"}}},
		{"ip", "8.8.8.8", "fact", []Evidence{{Source: "one"}}},
		{"host", "a.example", "fact", []Evidence{{Source: "two"}}},
	})
	if len(got) != 2 || got[0].Level != "fact" || len(got[0].Evidence) != 2 {
		t.Fatalf("got %+v", got)
	}
}

func TestMergeKeepsDifferentPages(t *testing.T) {
	got := Merge([]Finding{
		{"mention", "Contacts", Hypothesis, []Evidence{{URL: "https://a.test/1"}}},
		{"mention", "Contacts", Hypothesis, []Evidence{{URL: "https://b.test/2"}}},
	})
	if len(got) != 2 {
		t.Fatalf("pages with the same title merged: %+v", got)
	}
}

func TestNextStepsCaps(t *testing.T) {
	f := []Finding{
		{Type: "host", Value: "example.com"}, // the seed itself
		{Type: "ip", Value: "10.0.0.1"},      // private: nyshka would refuse it
		{Type: "nick", Value: "bob"}, {Type: "ip", Value: "8.8.8.8"},
		{Type: "ip", Value: "8.8.8.8"}, {Type: "subdomain", Value: "x.example.com"},
	}
	want := []string{"nyshka --type nick bob", "nyshka 8.8.8.8"}
	if got := NextSteps(Seed{"domain", "example.com"}, f); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
	for _, ip := range []string{"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5", "1.1.1.6", "1.1.1.7", "1.1.1.8", "1.1.1.9"} {
		f = append(f, Finding{Type: "ip", Value: ip})
	}
	if got := NextSteps(Seed{"domain", "example.com"}, f); len(got) != 10 {
		t.Fatalf("got %d steps", len(got))
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{"a.b-c": "a.b-c", "a'b": `'a'\''b'`, "$(x)": "'$(x)'", "": "''"} {
		if got := shellQuote(in); got != want {
			t.Errorf("%q -> %s", in, got)
		}
	}
}
