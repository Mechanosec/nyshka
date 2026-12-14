package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// offline fails every HTTP request; DNS answers from dns.
func offline(dns fakeDNS) *Env {
	return &Env{DNS: dns, Getenv: func(string) string { return "" },
		Client: fakeClient(func(*http.Request) (*http.Response, error) { return nil, errors.New("offline") })}
}

func runCLI(env *Env, args ...string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	code = run(args, env, &o, &e)
	return code, o.String(), e.String()
}

func TestFlagsAfterSeed(t *testing.T) {
	for i, order := range []func(path string) []string{
		func(p string) []string { return []string{"0671234567", "-o", p} },
		func(p string) []string { return []string{"-o", p, "0671234567"} },
	} {
		path := filepath.Join(t.TempDir(), "r.html")
		code, out, errOut := runCLI(offline(fakeDNS{}), order(path)...)
		if _, err := os.Stat(path); err != nil || code != 1 || !strings.Contains(out, "+380671234567 (телефон)") {
			t.Errorf("case %d: code %d, %v\n%s%s", i, code, err, out, errOut)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"a.com", "b.com"}, {"a.com", "--type", "foo"}, {"192.168.1.1"}, {"a.com", "--nope"}} {
		code, out, errOut := runCLI(offline(fakeDNS{}), args...)
		if code != 2 || out != "" || errOut == "" {
			t.Errorf("%q: code %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}

func TestExistingReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.html")
	if err := os.WriteFile(path, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := offline(fakeDNS{})
	env.Client = fakeClient(func(r *http.Request) (*http.Response, error) {
		t.Errorf("request before the check: %s", r.URL)
		return nil, errors.New("x")
	})
	if code, _, _ := runCLI(env, "ivan_dev", "-o", path); code != 2 {
		t.Errorf("code %d", code)
	}
	if b, _ := os.ReadFile(path); string(b) != "mine" {
		t.Error("report overwritten")
	}
}

func TestReportWriteFailure(t *testing.T) {
	code, out, errOut := runCLI(offline(fakeDNS{}), "0671234567", "-o", filepath.Join(t.TempDir(), "no", "r.html"))
	if code != 1 || !strings.Contains(out, "Kyivstar") || errOut == "" {
		t.Error(code, out, errOut)
	}
}

func TestExitCodes(t *testing.T) {
	if code, _, _ := runCLI(offline(fakeDNS{err: errors.New("no dns")}), "example.com"); code != 1 {
		t.Errorf("all failed: %d", code)
	}
	code, out, _ := runCLI(offline(fakeDNS{ip: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}), "example.com")
	if code != 0 || !strings.Contains(out, "НЕ ВДАЛОСЯ ПЕРЕВІРИТИ") || !strings.Contains(out, "nyshka 8.8.8.8") {
		t.Errorf("partial: %d\n%s", code, out)
	}
}

func TestJSONStdoutClean(t *testing.T) {
	_, out, _ := runCLI(offline(fakeDNS{}), "ivan_dev", "--json")
	var r Report
	dec := json.NewDecoder(strings.NewReader(out))
	if err := dec.Decode(&r); err != nil || dec.More() {
		t.Fatal(err, out)
	}
	if r.Seed.Kind != KindNick || len(r.SearchLinks) < 3 {
		t.Errorf("%+v", r.Seed)
	}
}

// Links are the fallback whenever the search API gave no answer.
func TestSearchLinksFallback(t *testing.T) {
	for status, want := range map[int]bool{200: false, 401: true, 404: true} {
		env := offline(fakeDNS{})
		env.Getenv = withKey("NYSHKA_SEARCH_KEY")
		env.Client = fakeClient(func(*http.Request) (*http.Response, error) { return reply(status, `{}`), nil })
		if _, out, _ := runCLI(env, "0671234567"); strings.Contains(out, "www.google.com/search?q=%22") != want {
			t.Errorf("HTTP %d:\n%s", status, out)
		}
	}
}

func TestKeysNeverLeak(t *testing.T) {
	for _, seed := range []string{"8.8.8.8", "bob@example.com", "0671234567"} {
		env := offline(fakeDNS{})
		env.Getenv = func(string) string { return "SECRET" }
		path := filepath.Join(t.TempDir(), "r.html")
		_, out, errOut := runCLI(env, seed, "-o", path)
		html, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out+errOut+string(html), "SECRET") {
			t.Errorf("%s: key leaked", seed)
		}
	}
}
