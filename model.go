package main

import (
	"net/url"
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

type Report struct {
	Seed      Seed           `json:"seed"`
	StartedAt time.Time      `json:"started_at"`
	Findings  []Finding      `json:"findings"`
	Sources   []SourceResult `json:"sources"`
	Next      []string       `json:"next"`
	Deeper    []Report       `json:"deeper,omitempty"`  // filled by --deep
	From      *Finding       `json:"from,omitempty"`    // the finding that led to a nested report
	Options   *ScanOptions   `json:"options,omitempty"` // how the scan was run; nil in old reports
}

// ScanOptions are the switches a scan was started with.
type ScanOptions struct {
	Extended bool `json:"extended"`
	Exact    bool `json:"exact"`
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

// freeMail domains say nothing about the owner of an address.
var freeMail = strings.Fields(`gmail.com googlemail.com outlook.com hotmail.com live.com msn.com yahoo.com icloud.com me.com
	proton.me protonmail.com aol.com gmx.com gmx.net mail.com zoho.com tutanota.com ukr.net i.ua meta.ua bigmir.net email.ua online.ua
	yahoo.co.uk ymail.com pm.me fastmail.com hey.com mail.ru bk.ru list.ru inbox.ru yandex.ru yandex.com ya.ru rambler.ru
	web.de t-online.de orange.fr free.fr wp.pl o2.pl onet.pl interia.pl seznam.cz qq.com 163.com`)

// Lead is a seed found during a check, with the finding it came from.
type Lead struct {
	Seed Seed
	From Finding
}

// NextSeeds lists what the findings allow to check next.
func NextSeeds(seed Seed, findings []Finding) []Lead {
	kinds := map[string]Kind{"ip": KindIP, "host": KindDomain, "mail_domain": KindDomain, "nick": KindNick, "email": KindEmail, "phone": KindPhone, "wallet": KindWallet}
	var out []Lead
	key := func(s Seed) Seed { return Seed{s.Kind, strings.ToLower(s.Value)} }
	seen := map[Seed]bool{key(seed): true}
	for _, f := range findings {
		kind, value := kinds[f.Type], f.Value
		if f.Type == "link" { // a bare site address is likely personal, a deep page is not
			if u, err := url.Parse(value); err == nil && strings.Trim(u.Path, "/") == "" && u.RawQuery == "" && nickFromURL(value) == "" {
				kind, value = KindDomain, strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
			}
		}
		if kind == "" {
			continue
		}
		s, err := ParseSeed(value, kind)
		if err != nil || seen[key(s)] || kind == KindDomain && slices.Contains(freeMail, s.Value) {
			continue
		}
		seen[key(s)] = true
		out = append(out, Lead{s, f})
	}
	return out
}

const maxNext = 5

// pickDeep takes up to maxNext seeds, one of each kind in turn, so that six IPs do not push out an email.
func pickDeep(in []Lead) []Lead {
	var out []Lead
	for round := 0; len(out) < min(maxNext, len(in)); round++ {
		for _, kind := range []Kind{KindEmail, KindNick, KindPhone, KindWallet, KindDomain, KindIP} {
			n := 0
			for _, s := range in {
				if s.Seed.Kind != kind {
					continue
				}
				if n == round && len(out) < maxNext {
					out = append(out, s)
				}
				n++
			}
		}
	}
	return out
}

// NextSteps turns the next seeds into ready-to-paste commands.
func NextSteps(seed Seed, findings []Finding) []string {
	out := []string{}
	for _, lead := range NextSeeds(seed, findings) {
		s := lead.Seed
		cmd := "nyshka "
		if s.Kind == KindNick {
			cmd += "--type nick "
		}
		out = append(out, cmd+shellQuote(s.Value))
		if len(out) == 2*maxNext {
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
