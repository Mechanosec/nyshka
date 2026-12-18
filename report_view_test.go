package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"slices"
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
	for _, want := range []string{"не відповіло вчасно", "Wayback", "Без ключа", "DNS MX"} {
		if !strings.Contains(block, want) {
			t.Errorf("no %q", want)
		}
	}
}

// exportFixture has every block the web UI changes: lead cards, a nested check and "what to check next".
func exportFixture() Report {
	r := nickMatchReport()
	r.StartedAt = testTime
	r.Findings = append(r.Findings, fact("email", "owner@example.com", ""))
	r.Next = []string{"nick:Mechanosec", "email:owner@example.com"}
	return r
}

// The saved file must not change when the web UI does: same bytes as before the leads panel.
func TestExportUnchanged(t *testing.T) {
	sum := sha256.Sum256([]byte(render(t, RenderHTML, exportFixture())))
	if got := hex.EncodeToString(sum[:]); got != exportGolden {
		t.Error(got)
	}
}

const exportGolden = "d57f13b9b0aad826847e1223ab855a1e99342af9c8cd3499374a74118e2daeec" // captured before the leads panel

func TestReportLeadPanel(t *testing.T) {
	u := newUI(t, nil)
	r := exportFixture()
	id, err := u.s.store.SaveReport(r)
	if err != nil {
		t.Fatal(err)
	}
	page := u.send("GET", "/report/"+id, nil, nil).Body.String()
	for _, want := range []string{`<aside class="leadpanel"`, `action="/dig"`, `name="from" value="` + id + `"`, `name="lead" value="email:owner@example.com"`, "Зачіпки · 2", "Копати →", "що можна копати далі", `<html lang="uk">`,
		`<input type="hidden" name="back" value="/report/` + id + `">`} {
		if !strings.Contains(page, want) {
			t.Errorf("no %s", want)
		}
	}
	for _, bad := range []string{"Що перевірити далі", "Це той самий", `<article class="lead"`, "/notmine"} {
		if strings.Contains(page, bad) {
			t.Errorf("%s is still there", bad)
		}
	}
	en := u.send("GET", "/report/"+id, nil, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "nyshka_lang", Value: "en"}) }).Body.String()
	if !strings.Contains(en, `<html lang="en">`) || !strings.Contains(en, "Leads · 2") || !strings.Contains(en, "Dig →") || !strings.Contains(en, ">Search</a>") {
		t.Error("the panel is not in English")
	}
}

func TestReportLeadPanelInProject(t *testing.T) {
	u := newUI(t, nil)
	s := u.s.store
	root, err := s.SaveReport(Report{Seed: Seed{KindDomain, "example-shop.ua"}, StartedAt: testTime,
		Findings: []Finding{fact("phone", "+380445550100", ""), fact("email", "owner@example.com", ""), fact("nick", "exampleshop", "")}})
	if err != nil {
		t.Fatal(err)
	}
	child, err := s.SaveReport(Report{Seed: Seed{KindPhone, "+380445550100"}, StartedAt: testTime, Findings: []Finding{fact("name", "Owner", "")}})
	if err != nil {
		t.Fatal(err)
	}
	pid := newProjectVia(u, url.Values{"name": {"exampleshop"}})
	if _, err := s.UpdateProject(pid, func(p *Project) error {
		p.Scans = []ProjectScan{{Report: root}, {Report: child, Parent: root}}
		p.NotMine = []string{"nick:exampleshop"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	page := u.send("GET", "/report/"+root, nil, nil).Body.String()
	for _, want := range []string{`href="/project/` + pid + `"`, "exampleshop", "✔ перевірено · 1", `href="/report/` + child + `"`,
		`<s>exampleshop</s>`, `action="/project/` + pid + `/notmine"`, `name="key" value="email:owner@example.com"`} {
		if !strings.Contains(page, want) {
			t.Errorf("no %s", want)
		}
	}
	// "not mine" from the report returns to the report; a foreign address goes home.
	w := u.send("POST", "/project/"+pid+"/notmine", url.Values{"key": {"email:owner@example.com"}, "on": {"1"}, "back": {"/report/" + root}}, nil)
	if p, _ := s.LoadProject(pid); w.Code != 303 || w.Header().Get("Location") != "/report/"+root || !slices.Contains(p.NotMine, "email:owner@example.com") {
		t.Error(w.Code, w.Header(), p.NotMine)
	}
	if w := u.send("POST", "/project/"+pid+"/notmine", url.Values{"key": {"email:owner@example.com"}, "back": {"//evil.example.com"}}, nil); w.Header().Get("Location") != "/" {
		t.Error(w.Header())
	}
}

// Rows of an old Deeper block are not leads of this report: no Dig button there.
func TestNoDigInDeeperRows(t *testing.T) {
	u := newUI(t, nil)
	from := fact("email", "owner@example.com", "")
	id, err := u.s.store.SaveReport(Report{Seed: Seed{KindDomain, "example-shop.ua"}, StartedAt: testTime, Findings: []Finding{from},
		Deeper: []Report{{Seed: Seed{KindEmail, "owner@example.com"}, From: &from, Findings: []Finding{fact("phone", "+380445550100", "")}}}})
	if err != nil {
		t.Fatal(err)
	}
	if page := u.send("GET", "/report/"+id, nil, nil).Body.String(); strings.Contains(page, `value="phone:&#43;380445550100"`) || !strings.Contains(page, "&#43;380445550100") {
		t.Error("a nested row can be dug from the top report")
	}
}
