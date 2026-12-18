package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nyaruka/phonenumbers"
)

const (
	searchName  = "Пошук у вебі"
	adSites     = "(site:olx.ua OR site:prom.ua OR site:work.ua OR site:dom.ria.com OR site:auto.ria.com)"
	socialSites = "(site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:t.me OR site:x.com OR site:tiktok.com)"
	forumSites  = "(site:github.com OR site:reddit.com OR site:pastebin.com OR site:stackoverflow.com OR site:youtube.com OR site:dou.ua)"
	documents   = "(filetype:pdf OR filetype:docx OR filetype:xlsx)"
)

// searchQueries are exact-match queries; phones are searched in every common spelling.
func searchQueries(seed Seed) []string {
	values := []string{seed.Value}
	extra := []string{documents, socialSites}
	switch seed.Kind {
	case KindIP:
		return []string{`"` + seed.Value + `"`}
	case KindDomain:
		return []string{"site:" + seed.Value + " " + documents, "site:" + seed.Value + ` (ЄДРПОУ OR оферта OR контакти OR contacts OR "privacy policy")`,
			`"@` + seed.Value + `"`, `"` + seed.Value + `" -site:` + seed.Value}
	case KindNick:
		extra = []string{socialSites, forumSites}
	case KindPhone:
		extra = []string{adSites, socialSites, documents}
		if n, err := phonenumbers.Parse(seed.Value, ""); err == nil {
			values = append(values, phoneFormats(n)...)
		}
	}
	phrase := `"` + strings.Join(values, `" OR "`) + `"`
	out := []string{phrase}
	for _, e := range extra {
		out = append(out, "("+phrase+") "+e)
	}
	if seed.Kind == KindPhone { // a single spelling finds pages that the joined query misses
		if n, err := phonenumbers.Parse(seed.Value, ""); err == nil {
			if d := uaDigits(n); d != "" {
				tail := d[1:3] + " " + d[3:6] + " " + d[6:8] + " " + d[8:]
				values = append(values, "+380 "+tail, "+38 0"+tail,
					d[:3]+"-"+d[3:6]+"-"+d[6:8]+"-"+d[8:], "("+d[:3]+") "+d[3:6]+"-"+d[6:8]+"-"+d[8:]) // as in ads
			}
		}
		for _, v := range values {
			out = append(out, `"`+v+`"`)
		}
	}
	return out
}

var errPlan = errors.New("безкоштовний план Serper не дозволяє частину запитів")

var (
	companyCodeRe = regexp.MustCompile(`(?i)(?:ЄДРПОУ|ЕДРПОУ|EDRPOU|ідентифікаційний код)\D{0,15}(\d{8})\b`)
	companyNameRe = regexp.MustCompile(`(?:ТОВ|ТзОВ|ПрАТ|ПАТ|АТ|ДП|КП|ФОП)\s*[«"“]([^»"”]{2,80})[»"”]`)
)

func onSite(link, domain string) bool {
	u, err := url.Parse(link)
	return err == nil && (u.Hostname() == domain || strings.HasSuffix(u.Hostname(), "."+domain))
}

// companyFacts finds the legal name and the state register code of a Ukrainian company.
func companyFacts(text, link string) (out []Finding) {
	for _, m := range companyNameRe.FindAllStringSubmatch(text, 3) {
		out = append(out, guess("site_owner", strings.Join(strings.Fields(m[0]), " "), link))
	}
	for _, m := range companyCodeRe.FindAllStringSubmatch(text, 3) {
		out = append(out, guess("company_code", m[1], link))
	}
	return out
}

type page struct{ Title, URL, Text string }

// seedMatcher finds the seed in a search result: search engines loosen exact queries.
// Longer numbers, names and addresses that only contain the seed do not count.
func seedMatcher(seed Seed) *regexp.Regexp {
	switch seed.Kind {
	case KindPhone:
		n, err := phonenumbers.Parse(seed.Value, "")
		if err != nil {
			break
		}
		const gap = `[\s\p{Zs}().\-\x{2010}-\x{2015}/]*`
		spaced := func(digits string) string { return strings.Join(strings.Split(digits, ""), gap) }
		code, national := strconv.Itoa(int(n.GetCountryCode())), phonenumbers.GetNationalSignificantNumber(n)
		forms := `(?:00)?` + spaced(code) + gap + `(?:\(0\))?` + gap + spaced(national)
		// Without the country code a short number is too common to mean anything.
		if local := onlyDigits(phonenumbers.Format(n, phonenumbers.NATIONAL)); len(local) >= 9 {
			forms += "|" + spaced(local)
		}
		return regexp.MustCompile(`(?:^|\D)(?:` + forms + `)(?:\D|$)`)
	case KindIP:
		return regexp.MustCompile(`(?:^|[^\d.:a-f])` + regexp.QuoteMeta(seed.Value) + `(?:$|\.?[^\d.:a-f]|:\d+\b|[.:]$)`)
	case KindDomain:
		return regexp.MustCompile(`(?i)(?:^|[^a-z0-9-])` + regexp.QuoteMeta(seed.Value) + `(?:$|[^a-z0-9.-]|\.(?:$|[^a-z0-9]))`)
	case KindEmail:
		return regexp.MustCompile(`(?i)(?:^|[^a-z0-9._%+-])` + regexp.QuoteMeta(seed.Value) + `(?:$|[^a-z0-9.-]|\.(?:$|[^a-z0-9]))`)
	}
	return regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}_])` + regexp.QuoteMeta(seed.Value) + `(?:$|[^\p{L}\p{N}_])`)
}

func onlyDigits(s string) string {
	return strings.Map(func(r rune) rune {
		if r < '0' || r > '9' {
			return -1
		}
		return r
	}, s)
}

// SearchSource uses Google through Serper, or Brave if only its key is set.
func SearchSource() Source {
	return Source{Name: searchName, Timeout: 90 * time.Second, Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
		search, key, engine := serper, env.Getenv("NYSHKA_SERPER_KEY"), "Google"
		if key == "" {
			search, key, engine = brave, env.Getenv("NYSHKA_SEARCH_KEY"), "Brave"
		}
		if key == "" {
			return nil, ErrNoKey
		}
		var out []Finding
		var refused error
		seen, hidden := map[string]bool{}, map[string]bool{}
		shown := seedMatcher(seed)
		for i, q := range searchQueries(seed) {
			if i > 0 { // free plans allow about one request per second
				select {
				case <-ctx.Done():
					return out, ctx.Err()
				case <-time.After(env.Client.Backoff):
				}
			}
			pages, err := search(ctx, env, key, q)
			if loose := strings.ReplaceAll(q, `"`, ""); err == errPlan && loose != q { // the free plan refuses some quoted queries
				pages, err = search(ctx, env, key, loose)
			}
			if err == errPlan {
				refused = err
				continue
			}
			if err != nil {
				return out, err // what was found so far stays in the report
			}
			for _, p := range pages {
				p.Title, p.Text = plainText(p.Title), plainText(p.Text)
				about := p.Title + "\n" + p.Text // Google gives one page different addresses
				if seen[p.URL] || seen[about] {
					continue
				}
				if !shown.MatchString(about + "\n" + p.URL) {
					hidden[about] = true
					continue
				}
				seen[p.URL], seen[about] = true, true
				value := p.Title
				if p.Text != "" {
					value += ": " + p.Text
				}
				out = append(out, guess("mention", value, p.URL))
				if seed.Kind == KindDomain && onSite(p.URL, seed.Value) { // the site names its owner itself
					out = append(out, companyFacts(p.Title+" "+p.Text, p.URL)...)
				}
				for _, e := range findEmails(p.Text) {
					// An address next to a number is often its owner's.
					if seed.Kind == KindPhone || seed.Kind == KindDomain && (strings.HasSuffix(e, "@"+seed.Value) || strings.HasSuffix(e, "."+seed.Value)) {
						out = append(out, guess("email", e, p.URL))
					}
				}
			}
		}
		if refused != nil {
			return out, refused
		}
		if len(out) == 0 {
			note := fmt.Sprintf("%s: запитів %d, жодної сторінки з точним збігом", engine, len(searchQueries(seed)))
			if len(hidden) > 0 {
				note += fmt.Sprintf("; відкинуто сторінок: %d, у їх описі й адресі немає точного збігу", len(hidden))
			}
			return nil, emptyNote(note)
		}
		return out, nil
	}}
}

func serper(ctx context.Context, env *Env, key, query string) ([]page, error) {
	in, err := json.Marshal(map[string]string{"q": query, "gl": "ua", "hl": "uk"})
	if err != nil {
		return nil, err
	}
	r, err := env.Client.Post(ctx, "https://google.serper.dev/search", in, map[string]string{"X-API-KEY": key, "Content-Type": "application/json"})
	if err != nil {
		return nil, err
	}
	if r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden {
		return nil, errBadKey
	}
	if bytes.Contains(r.Body, []byte("Not enough credits")) {
		return nil, errors.New("вичерпано ліміт ключа")
	}
	if bytes.Contains(r.Body, []byte("not allowed for free accounts")) {
		return nil, errPlan
	}
	var body struct {
		Organic []struct{ Title, Link, Snippet string }
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []page
	for _, o := range body.Organic {
		out = append(out, page{o.Title, o.Link, o.Snippet})
	}
	return out, nil
}

func brave(ctx context.Context, env *Env, key, query string) ([]page, error) {
	r, err := env.Client.Get(ctx, "https://api.search.brave.com/res/v1/web/search?count=20&q="+url.QueryEscape(query),
		map[string]string{"X-Subscription-Token": key})
	if err != nil {
		return nil, err
	}
	if r.Status == http.StatusUnauthorized || bytes.Contains(r.Body, []byte("SUBSCRIPTION_TOKEN_INVALID")) {
		return nil, errBadKey
	}
	var body struct {
		Web struct {
			Results []struct{ Title, URL, Description string }
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []page
	for _, p := range body.Web.Results {
		out = append(out, page{p.Title, p.URL, p.Description})
	}
	return out, nil
}
