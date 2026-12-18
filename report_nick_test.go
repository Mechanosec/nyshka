package main

import (
	"html"
	"regexp"
	"strings"
	"testing"
)

func TestVariantWhy(t *testing.T) {
	for v, want := range map[string]string{
		"MechanoSec29":   "інший регістр",
		"mechano_sec29":  "інші роздільники",
		"mechanosec":     "без «29»",
		"mechanosec2029": "«2029» замість «29»",
	} {
		if got := variantWhy("uk", "mechanosec29", v); got != want {
			t.Errorf("%s: %q, want %q", v, got, want)
		}
	}
	if got := variantWhy("uk", "bob", "bob_77"); got != "з «77»" {
		t.Error(got)
	}
}

func nickMatchReport() Report {
	variant := guess("nick", "Mechanosec", "https://github.com/Mechanosec")
	variant.Evidence[0].Source = similarName
	mention := func(text, src string) Finding {
		f := guess("mention", text, "https://t.me/x/1")
		f.Evidence[0].Source = src
		return f
	}
	account := guess("account", "Medium", "https://medium.com/@mechanosec29")
	account.Evidence[0].Source = "WhatsMyName"
	deep := guess("account", "GitHub", "https://github.com/Mechanosec")
	return Report{Seed: Seed{KindNick, "mechanosec29"},
		Findings: []Finding{account, variant, mention("t.me/x/1: пишіть @mechanosec29", "Telegram, пости"), mention("forum: mechanosec29", "Пошук у вебі")},
		Deeper:   []Report{{Seed: Seed{KindNick, "Mechanosec"}, From: &variant, Findings: []Finding{deep}}}}
}

// Cards are a part of the saved file; the interface shows the leads panel instead.
func TestNickReportSeparatesMatches(t *testing.T) {
	var b strings.Builder
	if err := renderHTML(&b, nickMatchReport(), "", nil); err != nil {
		t.Fatal(err)
	}
	page := html.UnescapeString(b.String())
	for _, want := range []string{
		`id="tiles"`, `data-view="direct"`, `data-view="nomention"`, // the overview and the switch
		`class="lead" data-key="nick:mechanosec"`, "без «29»", // a card for the variant, with the reason
		`data-match="exact"`, // the entered nick's own account
		`<button type="button" class="svc" data-svc="Telegram, пости" aria-pressed="false">Telegram, пости <b>1</b></button>`,
		`data-svc="Пошук у вебі"`,
		`class="deeper" data-match="variant" data-key="nick:mechanosec"`, // the variant's own check is marked too
		"Акаунти: точний нік",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("no %s", want)
		}
	}
	// The variant is a card, not a name in the summary or a plain row.
	if strings.Contains(page[:strings.Index(page, `class="lead"`)], ">Mechanosec<") {
		t.Error("the variant is in the summary")
	}
	// The variant is a card, not a plain row among the person's names.
	if regexp.MustCompile(`<td class="type">Нік</td>`).MatchString(page) {
		t.Error("the variant is still a row")
	}
	// The GitHub account found for the variant is shown in its card and is not exact.
	card := page[strings.Index(page, `class="lead"`):]
	card = card[:strings.Index(card, "</article>")]
	if !strings.Contains(card, "GitHub") || !strings.Contains(card, `data-match="variant"`) {
		t.Error(card)
	}
	// A lead's own similar nicks do not make cards again inside its block.
	r := nickMatchReport()
	r.Deeper[0].Findings = append(r.Deeper[0].Findings, r.Findings[1])
	b.Reset()
	renderHTML(&b, r, "", nil)
	if n := strings.Count(b.String(), `<article class="lead"`); n != 1 {
		t.Error(n, "cards")
	}
}

func TestMentionsFromOneSourceFilterByPlace(t *testing.T) {
	var rows []tableRow
	for _, v := range []string{"t.me/a/1: x", "t.me/a/2: y", "t.me/b/7: z"} {
		f := guess("mention", v, "https://t.me/s/x")
		f.Evidence[0].Source = "Telegram, пости"
		rows = append(rows, tableRow{Finding: f, Svc: sourcesOf(f)})
	}
	got := serviceCounts(rows)
	if len(got) != 2 || got[0] != (serviceCount{"t.me/a", 2}) || got[1] != (serviceCount{"t.me/b", 1}) {
		t.Error(got)
	}
}

func TestOtherReportsSayDirect(t *testing.T) {
	r := Report{Seed: Seed{KindDomain, "example.com"}, Findings: []Finding{guess("ip", "1.2.3.4", "")}}
	var b strings.Builder
	if err := renderHTML(&b, r, "", nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "точний нік") || !strings.Contains(b.String(), `data-match="exact"`) {
		t.Error("a domain report talks about nicks")
	}
}

// Links that leave the report open in a new tab, so the report stays where it was.
func TestOutsideLinksOpenNewTab(t *testing.T) {
	var b strings.Builder
	r := nickMatchReport()
	r.Next = []string{"nick:Mechanosec"}
	if err := renderHTML(&b, r, "abc", nil); err != nil {
		t.Fatal(err)
	}
	links := regexp.MustCompile(`<a [^>]*href="https?:[^>]*>`).FindAllString(b.String(), -1)
	if len(links) < 3 {
		t.Fatal(links)
	}
	for _, a := range links {
		if !strings.Contains(a, `target="_blank"`) || !strings.Contains(a, "noopener") {
			t.Error(a)
		}
	}
}
