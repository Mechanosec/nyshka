package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/nyaruka/phonenumbers"
)

var lineTypes = map[phonenumbers.PhoneNumberType]string{
	phonenumbers.FIXED_LINE:           "стаціонарний",
	phonenumbers.MOBILE:               "мобільний",
	phonenumbers.FIXED_LINE_OR_MOBILE: "стаціонарний або мобільний",
	phonenumbers.TOLL_FREE:            "безкоштовна лінія",
	phonenumbers.PREMIUM_RATE:         "платна лінія",
	phonenumbers.VOIP:                 "VoIP",
}

func PhoneSources() []Source {
	return []Source{{Name: "Розбір номера", Local: true, Run: func(_ context.Context, _ *Env, seed Seed) ([]Finding, error) {
		n, err := phonenumbers.Parse(seed.Value, "")
		if err != nil {
			return nil, err
		}
		out := []Finding{fact("country", phonenumbers.GetRegionCodeForNumber(n), "")}
		if t := lineTypes[phonenumbers.GetNumberType(n)]; t != "" {
			out = append(out, fact("line_type", t, ""))
		}
		if phonenumbers.GetNumberType(n) == phonenumbers.FIXED_LINE { // a mobile code says only the country
			if city, err := phonenumbers.GetGeocodingForNumber(n, "uk"); err == nil && city != "" {
				out = append(out, fact("region", city, ""))
			}
		}
		for _, f := range phoneFormats(n)[:2] { // the rest only helps searching
			out = append(out, fact("format", f, ""))
		}
		// The prefix shows who issued the number; it may have been ported since.
		if c, err := phonenumbers.GetCarrierForNumber(n, "en"); err == nil && c != "" {
			out = append(out, guess("carrier", c, ""))
		}
		return out, nil
	}},
		{Name: "Call Insider", Run: callInsider},
		{Name: "КтоЗвонил", Run: ktoZvonil},
		{Name: "OpenStreetMap", Timeout: 60 * time.Second, Run: openStreetMap},
		{Name: "Wikidata", Run: wikidataPhone},
	}
}

// phoneFormats lists common spellings; Ukrainians mostly write 067 123 45 67.
func phoneFormats(n *phonenumbers.PhoneNumber) []string {
	out := []string{phonenumbers.Format(n, phonenumbers.INTERNATIONAL), phonenumbers.Format(n, phonenumbers.NATIONAL)}
	if d := uaDigits(n); d != "" {
		if !strings.HasPrefix(d, "0800") && !strings.HasPrefix(d, "0900") {
			out = append(out, d[:3]+" "+d[3:6]+" "+d[6:8]+" "+d[8:])
		}
		out = append(out, d)
	}
	return out
}

// uaDigits returns a Ukrainian number as 0XXXXXXXXX, or "" for other countries.
func uaDigits(n *phonenumbers.PhoneNumber) string {
	d := phonenumbers.GetNationalSignificantNumber(n)
	if n.GetCountryCode() != 380 || len(d) != 9 {
		return ""
	}
	return "0" + d
}

const maxReviews = 5

func review(text, date, link string) Finding {
	if r := []rune(text); len(r) > maxText {
		text = string(r[:maxText]) + "…"
	}
	if date != "" {
		text += " (" + date + ")"
	}
	return guess("review", text, link)
}

var (
	ciNumberRe = regexp.MustCompile(`(?s)id="number-variants">(.*?)</h2>`)
	ciBlockRe  = regexp.MustCompile(`(?s)^( phonebook)?".*?<h3>(.*?)</h3>`)
	ciMetaRe   = regexp.MustCompile(`(?s)<div class="meta (address|category)">(.*?)</div>`)
	ciRatingRe = regexp.MustCompile(`(Позитивне|Негативні) \(<span[^>]*>(\d+)<`)
	ciReviewRe = regexp.MustCompile(`class="summary"><p[^>]*>((?:[^<]|<br\s*/?>)*)</p></div>\s*<div class="comment-edit`)
	ldJSONRe   = regexp.MustCompile(`(?s)<script[^>]+ld\+json[^>]*>(.*?)</script>`)
	errLayout  = errors.New("неочікувана сторінка: перевірка на бота або новий дизайн")
)

// callInsider is a Ukrainian directory: company profiles plus names and reviews from users.
func callInsider(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	n, err := phonenumbers.Parse(seed.Value, "")
	if err != nil {
		return nil, err
	}
	link := "https://www.callinsider.com.ua/ua/" + uaDigits(n)
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil || r.Status == http.StatusNotFound {
		return nil, err
	}
	if err := r.Err(); err != nil {
		return nil, err
	}
	page := string(r.Body)
	if m := ciNumberRe.FindStringSubmatch(page); m == nil || !strings.Contains(onlyDigits(plainText(m[1])), uaDigits(n)) {
		return nil, errLayout
	}
	var out []Finding
	for _, block := range strings.Split(page, `class="profile-block`)[1:] {
		b := ciBlockRe.FindStringSubmatch(block)
		if b == nil {
			continue
		}
		name := plainText(b[2])
		if b[1] != "" {
			out = append(out, guess("phone_name", name, link))
			continue
		}
		out = append(out, guess("org", name, link))
		for _, m := range ciMetaRe.FindAllStringSubmatch(block, -1) {
			out = append(out, guess(map[string]string{"address": "address", "category": "activity"}[m[1]], plainText(m[2]), link))
		}
	}
	votes := map[string]string{}
	for _, m := range ciRatingRe.FindAllStringSubmatch(page, -1) {
		votes[m[1]] = m[2]
	}
	if up, down := votes["Позитивне"], votes["Негативні"]; up != "" && down != "" && up+down != "00" {
		out = append(out, guess("rating", "Call Insider: позитивних "+up+", негативних "+down, link))
	}
	for _, m := range ciReviewRe.FindAllStringSubmatch(page, maxReviews) {
		if text := plainText(m[1]); text != "" {
			out = append(out, review(text, "", link))
		}
	}
	return out, nil
}

// ktoZvonil invites bots to its number pages (llms.txt); the data is in JSON-LD.
func ktoZvonil(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	digits := strings.TrimPrefix(seed.Value, "+")
	link := "https://ktozvonil.net/nomer/" + digits
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil || r.Status == http.StatusNotFound {
		return nil, err
	}
	if err := r.Err(); err != nil {
		return nil, err
	}
	var out []Finding
	verdict, known := "", false
	for _, m := range ldJSONRe.FindAllSubmatch(r.Body, -1) {
		var doc struct {
			Graph []struct {
				Type   string `json:"@type"`
				Name   string
				About  struct{ Identifier string }
				Rating struct {
					Reviews json.Number `json:"reviewCount"`
				} `json:"aggregateRating"`
				Review []struct {
					Date string `json:"datePublished"`
					Body string `json:"reviewBody"`
				}
			} `json:"@graph"`
		}
		if json.Unmarshal(m[1], &doc) != nil {
			continue
		}
		for _, g := range doc.Graph {
			if g.Type == "ItemPage" {
				known = g.About.Identifier == digits
				_, verdict, _ = strings.Cut(g.Name, "? ")
			}
		}
		for _, g := range doc.Graph {
			if g.Type == "Product" {
				value := "КтоЗвонил: " + verdict
				if g.Rating.Reviews != "" {
					value += ", відгуків " + g.Rating.Reviews.String()
				}
				out = append(out, guess("rating", value, link))
				for _, v := range g.Review {
					if text := plainText(v.Body); text != "" && len(out) <= maxReviews {
						out = append(out, review(text, v.Date, link))
					}
				}
			}
		}
	}
	if !known {
		return nil, errLayout
	}
	return out, nil
}

// storedFormats are spellings used in open databases, which only match exact strings.
// ponytail: fields with several numbers are missed; a worldwide regexp search is too slow.
func storedFormats(n *phonenumbers.PhoneNumber) []string {
	out := []string{phonenumbers.Format(n, phonenumbers.E164), phonenumbers.Format(n, phonenumbers.INTERNATIONAL),
		strings.TrimPrefix(phonenumbers.Format(n, phonenumbers.RFC3966), "tel:")}
	if d := uaDigits(n); d != "" {
		a, x, y, z := d[1:3], d[3:6], d[6:8], d[8:]
		for _, code := range []string{"+380 " + a, "+380 (" + a + ")", "+38 0" + a, "+38 (0" + a + ")"} {
			out = append(out, code+" "+x+" "+y+" "+z, code+" "+x+"-"+y+"-"+z)
		}
	}
	return sortedUnique(out)
}

func openStreetMap(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	n, err := phonenumbers.Parse(seed.Value, "")
	if err != nil {
		return nil, err
	}
	q := "[out:json][timeout:40];("
	for _, v := range storedFormats(n) {
		for _, key := range []string{"phone", "contact:phone", "contact:mobile"} {
			q += `nwr["` + key + `"="` + v + `"];`
		}
	}
	r, err := env.Client.Get(ctx, "https://overpass-api.de/api/interpreter?data="+url.QueryEscape(q+");out tags 10;"), nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Remark   string
		Elements []struct {
			Type string
			ID   int64
			Tags map[string]string
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if strings.Contains(body.Remark, "error") && len(body.Elements) == 0 {
		return nil, errors.New("сервер не встиг виконати запит")
	}
	var out []Finding
	for _, e := range body.Elements {
		link := fmt.Sprintf("https://www.openstreetmap.org/%s/%d", e.Type, e.ID)
		add := func(typ, value string) {
			if value != "" {
				out = append(out, guess(typ, value, link))
			}
		}
		add("org", cmp.Or(e.Tags["name"], e.Tags["operator"]))
		var address []string
		for _, k := range []string{"addr:city", "addr:street", "addr:housenumber"} {
			if e.Tags[k] != "" {
				address = append(address, e.Tags[k])
			}
		}
		add("address", strings.Join(address, ", "))
		if mail := cmp.Or(e.Tags["email"], e.Tags["contact:email"]); realEmail(mail) {
			add("email", strings.ToLower(mail))
		}
		add("link", asLink(cmp.Or(e.Tags["website"], e.Tags["contact:website"])))
	}
	return out, nil
}

func wikidataPhone(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	n, err := phonenumbers.Parse(seed.Value, "")
	if err != nil {
		return nil, err
	}
	q := `SELECT ?i ?iLabel ?site WHERE { VALUES ?p {"` + strings.Join(storedFormats(n), `" "`) + `"} ?i wdt:P1329 ?p.
		OPTIONAL { ?i wdt:P856 ?site } SERVICE wikibase:label { bd:serviceParam wikibase:language "uk,en" } } LIMIT 10`
	r, err := env.Client.Get(ctx, "https://query.wikidata.org/sparql?format=json&query="+url.QueryEscape(q), nil)
	if err != nil {
		return nil, err
	}
	type value struct{ Value string }
	var body struct {
		Results struct {
			Bindings []struct {
				I     value
				Label value `json:"iLabel"`
				Site  value
			}
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []Finding
	for _, b := range body.Results.Bindings {
		out = append(out, guess("org", b.Label.Value, b.I.Value))
		if l := asLink(b.Site.Value); l != "" {
			out = append(out, guess("link", l, b.I.Value))
		}
	}
	return onePerValue(out), nil
}

// phoneSourcesFor leaves out the Ukrainian directory for foreign numbers.
func phoneSourcesFor(seed Seed) []Source {
	n, err := phonenumbers.Parse(seed.Value, "")
	return slices.DeleteFunc(PhoneSources(), func(s Source) bool { return s.Name == "Call Insider" && (err != nil || uaDigits(n) == "") })
}
