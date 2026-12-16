package main

// How a finding relates to what was entered: directly, through a lead the check followed, or as a mention in text.

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

const similarName = "Схожі ніки"

const (
	matchExact   = "exact"   // about the entered value itself
	matchVariant = "variant" // about another spelling of the entered nick
	matchLead    = "lead"    // about a lead found on the way
	matchMention = "mention" // the value only occurs in someone's text
)

var matchBadges = map[string]string{matchVariant: "≈ варіант", matchLead: "→ через зачіпку", matchMention: "~ згадка"}

func fromSource(f Finding, name string) bool {
	return slices.ContainsFunc(f.Evidence, func(e Evidence) bool { return e.Source == name })
}

// matchOf classifies a finding of a report that is itself about the entered value (under == "") or about a lead.
func matchOf(f Finding, under string) string {
	switch {
	case f.Type == "mention" || f.Type == "archived_url":
		return matchMention
	case under != "":
		return under
	case f.Type == "nick" && fromSource(f, similarName):
		return matchVariant
	}
	return matchExact
}

// underOf is the match of everything in a nested report.
func underOf(r Report) string {
	switch {
	case r.From == nil:
		return ""
	case r.Seed.Kind == KindNick && fromSource(*r.From, similarName):
		return matchVariant
	}
	return matchLead
}

// placeOf is where a mention was seen: a Telegram channel or a site.
func placeOf(f Finding) string {
	if f.Type != "mention" {
		return ""
	}
	if rest, ok := strings.CutPrefix(f.Value, "t.me/"); ok {
		if ch, _, ok := strings.Cut(rest, "/"); ok {
			return "t.me/" + ch
		}
	}
	for _, e := range f.Evidence {
		if u, err := url.Parse(e.URL); err == nil && u.Hostname() != "" {
			return strings.TrimPrefix(u.Hostname(), "www.")
		}
	}
	return ""
}

func sourcesOf(f Finding) string {
	var names []string
	for _, e := range f.Evidence {
		if !slices.Contains(names, e.Source) {
			names = append(names, e.Source)
		}
	}
	if p := placeOf(f); p != "" && !slices.Contains(names, p) {
		names = append(names, p)
	}
	return strings.Join(names, "|")
}

// variantWhy says in a few words how a nick differs from the entered one.
func variantWhy(seed, v string) string {
	if strings.EqualFold(seed, v) {
		return "інший регістр"
	}
	strip := func(s string) string {
		return strings.ToLower(strings.NewReplacer(".", "", "_", "", "-", "").Replace(s))
	}
	a, b := strip(seed), strip(v)
	if a == b {
		return "інші роздільники"
	}
	ad, bd := digitsRe.FindString(a), digitsRe.FindString(b)
	switch {
	case bd == "":
		return "без «" + ad + "»"
	case ad == "":
		return "з «" + bd + "»"
	}
	return "«" + bd + "» замість «" + ad + "»"
}

func leadKey(s Seed) string { return string(s.Kind) + ":" + strings.ToLower(s.Value) }

// leadCard is a lead the check found: why it is there and what its own check found.
type leadCard struct {
	Key, Value, Why, Match string
	UI                     string // the report ID in the interface, for the button that checks the lead
	Kind                   Kind
	Links                  []string // pages where a variant was seen
	Rows                   []tableRow
	Summary                []summaryLine
	Total                  int
	Anchor                 string // the prefix of its full block; "" when it was not checked
	Check                  *Seed
}

// leadCards builds a card for each checked lead and each nick variant, and returns the findings left for the sections.
func leadCards(r Report, prefixes []string) ([]leadCard, []Finding) {
	var cards []leadCard
	index := map[string]int{}
	for i, d := range r.Deeper {
		under := underOf(d)
		c := leadCard{Key: leadKey(d.Seed), Value: d.Seed.Value, Kind: d.Seed.Kind, Match: under, Total: len(d.Findings), Anchor: prefixes[i]}
		if under == matchVariant {
			c.Why = "Схоже написання: " + variantWhy(r.Seed.Value, d.Seed.Value) + ". Може бути інша людина."
		} else {
			c.Why = origin(d.From)
		}
		for _, f := range d.Findings {
			if f.Type == "account" {
				c.Rows = append(c.Rows, tableRow{Finding: f, Match: under, Svc: sourcesOf(f)})
			}
		}
		c.Summary = summarize(d.Findings)
		index[c.Key] = len(cards)
		cards = append(cards, c)
	}
	var rest []Finding
	for _, f := range r.Findings {
		if matchOf(f, "") != matchVariant {
			rest = append(rest, f)
			continue
		}
		s := Seed{KindNick, f.Value}
		i, ok := index[leadKey(s)]
		if !ok {
			i, index[leadKey(s)] = len(cards), len(cards)
			cards = append(cards, leadCard{Key: leadKey(s), Value: f.Value, Kind: KindNick, Match: matchVariant, Check: &s,
				Why: "Схоже написання: " + variantWhy(r.Seed.Value, f.Value) + ". Може бути інша людина."})
		}
		for _, e := range f.Evidence {
			if u := webURL(e.URL); u != "" && !slices.Contains(cards[i].Links, u) {
				cards[i].Links = append(cards[i].Links, u)
			}
		}
	}
	return cards, rest
}

type tile struct {
	Title, Note, Href string
	N                 int
}

func tiles(r Report, cards []leadCard, findings []Finding, p string) []tile {
	direct, mentions, inLeads := 0, 0, 0
	for _, f := range findings {
		if matchOf(f, "") == matchMention {
			mentions++
		} else {
			direct++
		}
	}
	for _, c := range cards {
		inLeads += c.Total
	}
	title := "Прямо про «" + r.Seed.Value + "»"
	if r.Seed.Kind == KindNick {
		title = "Точний нік «" + r.Seed.Value + "»"
	}
	return []tile{
		{title, "знайдено саме про це значення", "#" + p + "summary", direct},
		{"Через зачіпки", fmt.Sprintf("%d зачіпок, у них знахідок: %d", len(cards), inLeads), "#" + p + "leads", len(cards)},
		{"Згадки в тексті", "значення трапилось у чужому тексті", "#" + p + "mentions", mentions},
	}
}

type serviceCount struct {
	Name string
	N    int
}

// serviceCounts counts the sources of the rows, for the filter of mentions.
// When all came from one source, it counts the places instead: channels and sites.
func serviceCounts(rows []tableRow) (out []serviceCount) {
	count := func(name string) {
		if i := slices.IndexFunc(out, func(c serviceCount) bool { return c.Name == name }); i >= 0 {
			out[i].N++
		} else {
			out = append(out, serviceCount{name, 1})
		}
	}
	for _, r := range rows {
		for _, e := range r.Evidence {
			count(e.Source)
		}
	}
	if len(out) < 2 {
		out = nil
		for _, r := range rows {
			if p := placeOf(r.Finding); p != "" {
				count(p)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b serviceCount) int { return b.N - a.N })
	return out[:min(len(out), 12)] // more buttons than this is noise; the word filter finds the rest
}

func withUI(cards []leadCard, id string) []leadCard {
	for i := range cards {
		cards[i].UI = id
	}
	return cards
}
