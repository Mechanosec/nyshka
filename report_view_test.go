package main

import (
	"fmt"
	"html"
	"strings"
	"testing"
)

func nickReport() Report {
	r := testReport(
		Finding{Type: "account", Value: "GitHub", Level: Hypothesis, Evidence: []Evidence{{Source: "GitHub", URL: "https://github.com/bob", At: testTime}}},
		Finding{Type: "name", Value: "Bob Dev", Level: Fact},
		Finding{Type: "breach", Value: "Canva", Level: Hypothesis},
		Finding{Type: "ip", Value: "8.8.8.8", Level: Fact},
		Finding{Type: "email", Value: "bob@example.com", Level: Hypothesis},
	)
	for i := range 30 {
		r.Findings = append(r.Findings, Finding{Type: "subdomain", Value: fmt.Sprintf("h%02d.example.com", i), Level: Hypothesis,
			Evidence: []Evidence{{Source: "crt.sh", At: testTime}}})
	}
	r.Seed = Seed{KindNick, "bob"}
	r.Sources = []SourceResult{{"Wayback", Failed, "тайм-аут"}, {"Shodan", Skipped, "немає ключа, додай його в nyshka ui"}, {"DNS MX", Empty, ""}, {"crt.sh", Found, ""}}
	return r
}

func TestHTMLSections(t *testing.T) {
	out := render(t, RenderHTML, nickReport())
	pos := -1
	for _, want := range []string{`id="summary"`, "Bob Dev", "bob@example.com", ">Особа", ">Акаунти", ">Контакти", ">Витоки", ">Інфраструктура", "Стан джерел"} {
		i := strings.Index(out, want)
		if i <= pos {
			t.Fatalf("%q missing or out of order", want)
		}
		pos = i
	}
	if !strings.Contains(out, `<a class="chip guess" href="https://github.com/bob"`) {
		t.Error("no account chip")
	}
	// A hypothesis is never shown as a fact: every row says what it is.
	if n := strings.Count(out, `<span class="lvl`); n != 35 {
		t.Errorf("%d level marks", n)
	}
	// 30 subdomains fold into their own closed group.
	if !strings.Contains(out, `<details class="group"><summary>Піддомен`) {
		t.Error("big group not folded")
	}
	if strings.Contains(out, "<h2>Згадки</h2>") || strings.Contains(out, "Не вдалося перевірити</h2>") {
		t.Error("empty section or loud failure block shown")
	}
}

func TestHTMLSourceStatus(t *testing.T) {
	out := render(t, RenderHTML, nickReport())
	_, block, ok := strings.Cut(out, `<details class="sources"`)
	if !ok || strings.HasPrefix(block, " open") {
		t.Fatal("source status is not one closed block")
	}
	block = html.UnescapeString(block)
	for _, want := range []string{"не відповіло вчасно", "Wayback", "необов'язковий ключ", "DNS MX"} {
		if !strings.Contains(block, want) {
			t.Errorf("no %q", want)
		}
	}
}
