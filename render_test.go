package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testTime = time.Date(2026, 12, 14, 10, 30, 0, 0, time.UTC)

func testReport(f ...Finding) Report {
	for i := range f {
		if f[i].Evidence == nil {
			f[i].Evidence = []Evidence{{Source: "crt.sh", At: testTime}}
		}
	}
	return Report{Seed: Seed{KindDomain, "example.com"}, StartedAt: testTime, Findings: f}
}

func render(t *testing.T, f func(io.Writer, Report) error, r Report) string {
	t.Helper()
	var b bytes.Buffer
	if err := f(&b, r); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestTextCap(t *testing.T) {
	var f []Finding
	for i := range 25 {
		f = append(f, Finding{Type: "subdomain", Value: fmt.Sprintf("h%02d.example.com", i), Level: Fact})
	}
	r := testReport(f...)
	text := render(t, RenderText, r)
	if strings.Count(text, ".example.com") != 20 || !strings.Contains(text, "ще 5, дивись -o або --json") {
		t.Error(text)
	}
	for name, out := range map[string]string{"html": render(t, RenderHTML, r), "json": render(t, RenderJSON, r)} {
		if !strings.Contains(out, "h24.example.com") {
			t.Errorf("%s is truncated", name)
		}
	}
}

func TestTextBlocks(t *testing.T) {
	r := testReport(Finding{Type: "account", Value: "GitHub", Level: Hypothesis,
		Evidence: []Evidence{{Source: "GitHub", URL: "https://github.com/bob", At: testTime}}})
	r.Sources = []SourceResult{{"Wayback", Failed, "тайм-аут"}, {"DNS MX", Empty, ""}, {"Shodan", Skipped, "немає ключа"}}
	r.Next = []string{"nyshka 8.8.8.8"}
	r.SearchLinks = []Link{{"Google", "https://www.google.com/search?q=x"}}
	text := render(t, RenderText, r)
	pos := -1
	for _, want := range []string{"example.com (домен)", "ФАКТИ", "(немає)", "ГІПОТЕЗИ", "https://github.com/bob",
		"НЕ ВДАЛОСЯ ПЕРЕВІРИТИ", "Wayback", "тайм-аут", "ПРОПУЩЕНО", "Shodan", "НІЧОГО НЕ ЗНАЙДЕНО", "DNS MX",
		"ПОШУК ВРУЧНУ", "google.com", "ДАЛІ", "nyshka 8.8.8.8"} {
		i := strings.Index(text, want)
		if i <= pos {
			t.Fatalf("%q missing or out of order in:\n%s", want, text)
		}
		pos = i
	}
	if text := render(t, RenderText, testReport()); strings.Contains(text, "ПРОПУЩЕНО") || strings.Contains(text, "ДАЛІ") {
		t.Errorf("empty blocks shown:\n%s", text)
	}
}

func TestTextShowsFactAccountLink(t *testing.T) {
	text := render(t, RenderText, testReport(Finding{Type: "account", Value: "GitHub", Level: Fact,
		Evidence: []Evidence{{Source: "Gravatar", URL: "https://github.com/bob", At: testTime}}}))
	if !strings.Contains(text, "https://github.com/bob") {
		t.Error(text)
	}
}

func TestJSONEscapesTerminalControls(t *testing.T) {
	const raw = "a\u009b1m\u202eb\U000e0001"
	out := render(t, RenderJSON, testReport(Finding{Type: "txt", Value: raw, Level: Fact}))
	if strings.ContainsAny(out, "\u009b\u202e\U000e0001") {
		t.Error("raw control characters in JSON")
	}
	var r Report
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Findings[0].Value != raw {
		t.Errorf("data changed: %q, %v", r.Findings, err)
	}
}

func TestHostileValues(t *testing.T) {
	r := testReport(
		Finding{Type: "txt", Value: "\x1b[31mred‮\u009b1m\nnew", Level: Fact},
		Finding{Type: "mention", Value: "<script>alert(1)</script>", Level: Hypothesis,
			Evidence: []Evidence{{Source: "s", URL: "javascript:alert(1)", At: testTime}}})
	r.Sources = []SourceResult{{"x", Failed, "\x1b[2J"}}
	text, html := render(t, RenderText, r), render(t, RenderHTML, r)
	for _, bad := range []string{"\x1b", "‮", "\u009b", "red\n"} {
		if strings.Contains(text, bad) || strings.Contains(html, bad) {
			t.Errorf("%q survived", bad)
		}
	}
	if strings.Contains(html, "<script>alert") || strings.Count(html, "<script") != 1 || strings.Contains(html, "javascript:") || strings.Contains(text, "javascript:") {
		t.Error(html)
	}
}

func TestHTMLSelfContained(t *testing.T) {
	r := testReport(Finding{Type: "ip", Value: "8.8.8.8", Level: Fact},
		Finding{Type: "account", Value: "GitHub", Level: Hypothesis, Evidence: []Evidence{{Source: "GitHub", URL: "https://github.com/bob", At: testTime}}})
	html := render(t, RenderHTML, r)
	for _, bad := range []string{"src=", "<link", "<img", "@import"} {
		if strings.Contains(html, bad) {
			t.Errorf("contains %s", bad)
		}
	}
	if !strings.Contains(html, `href="https://github.com/bob"`) || !strings.Contains(html, "noreferrer") {
		t.Error("no clickable link")
	}
	if n := strings.Count(html, `class="at"`); n != 2 {
		t.Errorf("%d timestamps", n)
	}
}

// The policy must allow exactly our script, so injected markup can never run.
func TestHTMLScriptMatchesPolicy(t *testing.T) {
	out := render(t, RenderHTML, testReport(Finding{Type: "ip", Value: "8.8.8.8", Level: Fact}))
	_, rest, _ := strings.Cut(out, "<script>")
	script, _, ok := strings.Cut(rest, "</script>")
	sum := sha256.Sum256([]byte(script))
	want := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if !ok || len(script) < 100 || !strings.Contains(html.UnescapeString(out), want) {
		t.Errorf("policy does not match the script, want %s", want)
	}
	if strings.Contains(out, "unsafe-eval") || strings.Contains(html.UnescapeString(out), "script-src 'unsafe-inline'") {
		t.Error("policy is too wide")
	}
}

func TestHTMLSummaryAndEmptyBlocks(t *testing.T) {
	r := testReport(Finding{Type: "account", Value: "GitHub", Level: Hypothesis,
		Evidence: []Evidence{{Source: "GitHub", URL: "https://github.com/bob", At: testTime}}})
	r.Sources = []SourceResult{{"a", Empty, ""}, {"b", Empty, ""}, {"c", Failed, "x"}}
	out := render(t, RenderHTML, r)
	for _, want := range []string{"Фактів: 0", "Гіпотез: 1", "Не вдалося перевірити: 1", ">https://github.com/bob</a>", "a, b"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q", want)
		}
	}
	if strings.Contains(out, "<h2>Факти") {
		t.Error("empty facts block shown")
	}
}

func TestJSONShape(t *testing.T) {
	out := render(t, RenderJSON, Report{Seed: Seed{KindIP, "8.8.8.8"}})
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"findings", "sources", "next", "search_links"} {
		if _, ok := m[k].([]any); !ok {
			t.Errorf("%s = %v", k, m[k])
		}
	}
}

func TestWriteReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.html")
	if err := WriteReport(path, testReport()); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	before, _ := os.ReadFile(path)
	if st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
	if err := WriteReport(path, testReport(Finding{Type: "ip", Value: "1.1.1.1", Level: Fact})); err == nil {
		t.Error("overwrote the report")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("content changed")
	}
}
