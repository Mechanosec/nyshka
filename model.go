package main

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

type Level string

const (
	Fact       Level = "fact"
	Hypothesis Level = "hypothesis"
)

type Evidence struct {
	Source string    `json:"source"`
	URL    string    `json:"url,omitempty"`
	At     time.Time `json:"at"`
}

type Finding struct {
	Type     string     `json:"type"`
	Value    string     `json:"value"`
	Level    Level      `json:"level"`
	Evidence []Evidence `json:"evidence"`
}

type Status string

const (
	Found   Status = "found"
	Empty   Status = "empty"
	Failed  Status = "failed"
	Skipped Status = "skipped"
)

type SourceResult struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type Link struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

type Report struct {
	Seed        Seed           `json:"seed"`
	StartedAt   time.Time      `json:"started_at"`
	Findings    []Finding      `json:"findings"`
	Sources     []SourceResult `json:"sources"`
	Next        []string       `json:"next"`
	SearchLinks []Link         `json:"search_links"`
}

// Merge joins findings with the same type and value. A fact outranks a hypothesis.
// Pages and accounts differ by link: two sites may share a title.
func Merge(in []Finding) []Finding {
	out := []Finding{}
	index := map[[3]string]int{}
	for _, f := range in {
		key := [3]string{f.Type, f.Value}
		if (f.Type == "mention" || f.Type == "account") && len(f.Evidence) > 0 {
			key[2] = f.Evidence[0].URL
		}
		i, seen := index[key]
		if !seen {
			index[key] = len(out)
			f.Evidence = slices.Clone(f.Evidence)
			out = append(out, f)
			continue
		}
		out[i].Evidence = append(out[i].Evidence, f.Evidence...)
		if f.Level == Fact {
			out[i].Level = Fact
		}
	}
	return out
}

const maxNext = 5

// NextSteps suggests ready-to-paste commands; nyshka never follows them itself.
func NextSteps(seed Seed, findings []Finding) []string {
	kinds := map[string]Kind{"ip": KindIP, "host": KindDomain, "mail_domain": KindDomain, "nick": KindNick}
	out := []string{}
	for _, f := range findings {
		kind, ok := kinds[f.Type]
		if !ok {
			continue
		}
		s, err := ParseSeed(f.Value, kind)
		if err != nil || s == seed {
			continue
		}
		cmd := "nyshka "
		if kind == KindNick {
			cmd += "--type nick "
		}
		cmd += shellQuote(s.Value)
		if !slices.Contains(out, cmd) {
			out = append(out, cmd)
		}
		if len(out) == maxNext {
			break
		}
	}
	return out
}

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9._@+:-]+$`)

func shellQuote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
