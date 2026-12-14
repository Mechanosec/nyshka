package main

import (
	"bytes"
	"context"
	"net/url"
	"strings"

	"github.com/nyaruka/phonenumbers"
)

// searchQuery is an exact-match query; phones are searched in every common format.
func searchQuery(seed Seed) string {
	values := []string{seed.Value}
	if seed.Kind == KindPhone {
		if n, err := phonenumbers.Parse(seed.Value, ""); err == nil {
			values = append(values, phoneFormats(n)...)
		}
	}
	return `"` + strings.Join(values, `" OR "`) + `"`
}

// SearchLinks returns ready-made queries to open by hand.
func SearchLinks(seed Seed) []Link {
	if seed.Kind != KindEmail && seed.Kind != KindPhone && seed.Kind != KindNick {
		return []Link{}
	}
	q := url.QueryEscape(searchQuery(seed))
	return []Link{
		{"Google", "https://www.google.com/search?q=" + q},
		{"Bing", "https://www.bing.com/search?q=" + q},
		{"DuckDuckGo", "https://duckduckgo.com/?q=" + q},
	}
}

const searchName = "Brave Search"

func SearchSource() Source {
	return Source{Name: searchName, Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
		key := env.Getenv("NYSHKA_SEARCH_KEY")
		if key == "" {
			return nil, ErrNoKey
		}
		r, err := env.Client.Get(ctx, "https://api.search.brave.com/res/v1/web/search?count=20&q="+url.QueryEscape(searchQuery(seed)),
			map[string]string{"X-Subscription-Token": key})
		if err != nil {
			return nil, err
		}
		if r.Status == 401 || bytes.Contains(r.Body, []byte("SUBSCRIPTION_TOKEN_INVALID")) {
			return nil, errBadKey
		}
		var body struct {
			Web struct{ Results []struct{ Title, URL string } }
		}
		if err := decode(r, &body); err != nil {
			return nil, err
		}
		var out []Finding
		for _, p := range body.Web.Results {
			out = append(out, guess("mention", p.Title, p.URL))
		}
		return out, nil
	}}
}

// ManualLinks opens pages that nyshka does not check itself: they need a login or block bots.
func ManualLinks(seed Seed) []Link {
	v := url.QueryEscape(seed.Value)
	google := "https://www.google.com/search?q="
	switch seed.Kind {
	case KindNick:
		return []Link{
			{"Instagram", "https://www.instagram.com/" + v + "/"}, {"X", "https://x.com/" + v}, {"Facebook", "https://www.facebook.com/" + v},
			{"TikTok", "https://www.tiktok.com/@" + v}, {"Reddit", "https://www.reddit.com/user/" + v}, {"LinkedIn", "https://www.linkedin.com/in/" + v},
			{"Twitch", "https://www.twitch.tv/" + v}, {"Steam", "https://steamcommunity.com/id/" + v}, {"Pinterest", "https://www.pinterest.com/" + v + "/"},
		}
	case KindDomain:
		return []Link{
			{"Документи", google + url.QueryEscape("site:"+seed.Value+" (filetype:pdf OR filetype:docx OR filetype:xlsx)")},
			{"Згадки на сайтах", google + url.QueryEscape(`"`+seed.Value+`" -site:`+seed.Value)},
			{"Код на GitHub", "https://github.com/search?type=code&q=" + url.QueryEscape(`"`+seed.Value+`"`)},
			{"Архів", "https://web.archive.org/web/*/" + seed.Value}, {"VirusTotal", "https://www.virustotal.com/gui/domain/" + v},
			{"Shodan", "https://www.shodan.io/search?query=" + url.QueryEscape("hostname:"+seed.Value)},
		}
	case KindIP:
		return []Link{
			{"Shodan", "https://www.shodan.io/host/" + seed.Value}, {"Censys", "https://search.censys.io/hosts/" + seed.Value},
			{"VirusTotal", "https://www.virustotal.com/gui/ip-address/" + seed.Value}, {"AbuseIPDB", "https://www.abuseipdb.com/check/" + seed.Value},
			{"GreyNoise", "https://viz.greynoise.io/ip/" + seed.Value},
		}
	case KindEmail:
		return []Link{
			{"Код на GitHub", "https://github.com/search?type=code&q=" + url.QueryEscape(`"`+seed.Value+`"`)},
			{"Документи", google + url.QueryEscape(`"`+seed.Value+`" (filetype:pdf OR filetype:docx OR filetype:xlsx)`)},
		}
	case KindPhone:
		digits := strings.TrimPrefix(seed.Value, "+")
		phrase := searchQuery(seed)
		return []Link{
			{"Telegram", "https://t.me/+" + digits}, {"WhatsApp", "https://wa.me/" + digits},
			{"Truecaller", "https://www.truecaller.com/search/ua/" + digits},
			{"Оголошення", google + url.QueryEscape("("+phrase+") (site:olx.ua OR site:prom.ua OR site:work.ua OR site:dom.ria.com OR site:auto.ria.com)")},
			{"Соцмережі", google + url.QueryEscape("("+phrase+") (site:facebook.com OR site:instagram.com OR site:t.me)")},
			{"Документи", google + url.QueryEscape("("+phrase+") (filetype:pdf OR filetype:docx OR filetype:xlsx)")},
		}
	}
	return nil
}
