package main

import (
	"bytes"
	"encoding/json"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Detail says where a profile response keeps one more piece of data.
type Detail struct {
	Type   string
	Path   string // JSON path: "them.[].profile.bio", "[]" walks a list
	Re     string // or a regexp with one group, for HTML pages
	Prefix string // put before the value, e.g. to turn a nick into a link
	Trim   string // cut from the start of the value
	Skip   string // regexp of stock phrases to ignore
}

const maxText = 300

var (
	breakRe   = regexp.MustCompile(`(?i)<br\s*/?>|</p>|</li>|</div>`)
	tagRe     = regexp.MustCompile(`<[^>]*>`)
	emailRe   = regexp.MustCompile(`(?i)[a-z0-9_][a-z0-9._%+-]*@(?:[a-z0-9-]+\.)+[a-z]{2,24}`)
	linkRe    = regexp.MustCompile(`(?i)https?://[^\s<>"']+|\b(?:[a-z0-9-]+\.)+[a-z]{2,24}/[^\s<>"']*`)
	dateForms = []string{time.RFC3339, "2006-01-02", "Jan 2, 2006"}
)

// extract reads everything a found profile tells about its owner.
// All of it stays a hypothesis: the same nick may belong to someone else.
func (s Site) extract(body []byte, nick string) []Finding {
	profile := s.profileURL(nick)
	var doc any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if dec.Decode(&doc) != nil {
		doc = nil
	}
	var out []Finding
	add := func(typ, value string) {
		if value != "" {
			out = append(out, guess(typ, value, profile))
		}
	}
	for _, d := range s.Details {
		var values []string
		if d.Path != "" {
			values = walk(doc, strings.Split(d.Path, "."))
		} else {
			for _, m := range regexp.MustCompile(d.Re).FindAllSubmatch(body, -1) {
				values = append(values, string(m[1]))
			}
		}
		for _, v := range values {
			v = plainText(strings.TrimPrefix(v, d.Trim))
			if v == "" || d.Skip != "" && regexp.MustCompile(d.Skip).MatchString(v) {
				continue
			}
			v = d.Prefix + v
			switch d.Type {
			case "joined", "last_seen":
				add(d.Type, day(v))
			case "link":
				for _, part := range strings.Fields(v) {
					add("link", asLink(part))
				}
			case "email":
				if realEmail(v) {
					add("email", strings.ToLower(v))
				}
			case "name":
				if !strings.EqualFold(v, nick) {
					add("name", v)
				}
			case "bio":
				short := []rune(v)
				if len(short) > maxText {
					short = append(short[:maxText], '…')
				}
				add("bio", string(short))
				for _, e := range emailRe.FindAllString(v, -1) {
					if realEmail(e) {
						add("email", strings.ToLower(e))
					}
				}
				for _, l := range linkRe.FindAllString(emailRe.ReplaceAllString(v, " "), -1) {
					add("link", asLink(strings.TrimRight(l, ".,;:!?)")))
				}
			default:
				add(d.Type, v)
			}
		}
	}
	// A linked account under another nick is a new lead.
	for _, f := range slices.Clone(out) {
		if n := nickFromURL(f.Value); f.Type == "link" && n != "" && !strings.EqualFold(n, nick) {
			add("nick", n)
		}
	}
	return Merge(out)
}

// walk collects scalar values at the path.
func walk(v any, path []string) []string {
	if len(path) == 0 {
		switch x := v.(type) {
		case string:
			return []string{x}
		case json.Number:
			return []string{x.String()}
		}
		return nil
	}
	if path[0] == "[]" {
		var out []string
		list, _ := v.([]any)
		for _, item := range list {
			out = append(out, walk(item, path[1:])...)
		}
		return out
	}
	obj, _ := v.(map[string]any)
	return walk(obj[path[0]], path[1:])
}

func plainText(s string) string {
	s = tagRe.ReplaceAllString(breakRe.ReplaceAllString(s, " "), "")
	return strings.Join(strings.Fields(html.UnescapeString(s)), " ")
}

// day turns Unix time (seconds or milliseconds) or a known date format into YYYY-MM-DD.
func day(s string) string {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n > 1e11 {
			n /= 1000
		}
		return time.Unix(n, 0).UTC().Format(time.DateOnly)
	}
	for _, form := range dateForms {
		if t, err := time.Parse(form, s); err == nil {
			return t.Format(time.DateOnly)
		}
	}
	return ""
}

// realEmail drops addresses that services generate to hide the real one.
func realEmail(s string) bool {
	_, err := parseEmail(s)
	return err == nil && !strings.Contains(strings.ToLower(s), "noreply")
}

func asLink(s string) string {
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || !domainRe.MatchString(strings.ToLower(u.Hostname())) {
		return ""
	}
	return u.String()
}

// canonical makes links to the same page equal: scheme, www, case and a final slash do not matter.
func canonical(link string) string {
	u, err := url.Parse(link)
	if err != nil {
		return ""
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	if host == "twitter.com" {
		host = "x.com"
	}
	out := host + strings.TrimRight(strings.ToLower(u.Path), "/")
	if id := u.Query().Get("id"); id != "" { // Hacker News keeps the nick in the query
		out += "?id=" + strings.ToLower(id)
	}
	return out
}

// otherProfiles are sites nyshka cannot check itself but recognizes in links.
var otherProfiles = []string{
	"https://x.com/{}", "https://instagram.com/{}", "https://facebook.com/{}", "https://reddit.com/user/{}", "https://reddit.com/u/{}",
	"https://twitch.tv/{}", "https://tiktok.com/@{}", "https://linkedin.com/in/{}", "https://medium.com/@{}", "https://threads.net/@{}",
}

var profileRes = func() (out []*regexp.Regexp) {
	templates := slices.Clone(otherProfiles)
	for _, s := range sites {
		templates = append(templates, s.Profile)
	}
	for _, t := range templates {
		before, after, _ := strings.Cut(canonical(strings.ReplaceAll(t, "{}", "nyshkanick")), "nyshkanick")
		out = append(out, regexp.MustCompile(`(?i)^`+regexp.QuoteMeta(before)+`([a-z0-9_][a-z0-9._-]{0,38}?)`+regexp.QuoteMeta(after)+`$`))
	}
	return out
}()

// nickFromURL returns the nick if the link is a profile on a known site.
func nickFromURL(link string) string {
	c := canonical(link)
	for _, re := range profileRes {
		if m := re.FindStringSubmatch(c); m != nil {
			// canonical is lowercase; keep the author's spelling. Search the original
			// string: lowercasing may change its length and shift every position.
			all := regexp.MustCompile("(?i)"+regexp.QuoteMeta(m[1])).FindAllString(link, -1)
			if len(all) > 0 {
				return all[len(all)-1]
			}
			return m[1]
		}
	}
	return ""
}

// CrossLinks finds accounts that point at each other. The link itself is a fact,
// and the strongest sign that both accounts have one owner.
func CrossLinks(findings []Finding) []Finding {
	accounts := map[string]string{} // canonical URL -> site
	for _, f := range findings {
		if f.Type == "account" {
			for _, e := range f.Evidence {
				accounts[canonical(e.URL)] = f.Value
			}
		}
	}
	type pair struct{ from, to string }
	links := map[pair]Evidence{}
	var order []pair
	for _, f := range findings {
		to := accounts[canonical(f.Value)]
		if f.Type != "link" || to == "" {
			continue
		}
		for _, e := range f.Evidence {
			p := pair{e.Source, to}
			if _, seen := links[p]; !seen && p.from != p.to {
				links[p] = e
				order = append(order, p)
			}
		}
	}
	var out []Finding
	for i, p := range order {
		back := pair{p.to, p.from}
		e, mutual := links[back]
		if mutual && slices.Index(order, back) < i {
			continue
		}
		f := Finding{"cross_link", p.from + " → " + p.to, Fact, []Evidence{links[p]}}
		if mutual {
			f.Value = p.from + " ↔ " + p.to
			f.Evidence = append(f.Evidence, e)
		}
		out = append(out, f)
	}
	return out
}
