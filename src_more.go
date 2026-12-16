package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Free sources that need no key.

// ubuntuKeys reads names and other addresses from PGP keys. Unlike keys.openpgp.org,
// this server does not verify the address, so everything here is a guess.
func ubuntuKeys(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	link := "https://keyserver.ubuntu.com/pks/lookup?op=index&search=" + url.QueryEscape(seed.Value)
	r, err := env.Client.Get(ctx, link+"&options=mr", nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	if err := r.Err(); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(string(r.Body), "info:") {
		return nil, errors.New("неочікуваний формат відповіді")
	}
	var out []Finding
	for _, key := range strings.Split(string(r.Body), "\npub:")[1:] {
		var found []Finding
		same := false
		for _, line := range strings.Split(key, "\n") {
			rest, ok := strings.CutPrefix(line, "uid:")
			if !ok {
				continue
			}
			uid, _, _ := strings.Cut(rest, ":")
			if s, err := url.PathUnescape(uid); err == nil {
				uid = s
			}
			name, _, _ := strings.Cut(uid, "<")
			name, _, _ = strings.Cut(name, "(") // a comment
			if name = strings.TrimSpace(plainText(name)); name != "" && !strings.Contains(name, "@") {
				found = append(found, guess("name", name, link))
			}
			for _, e := range findEmails(uid) {
				if strings.EqualFold(e, seed.Value) {
					same = true
				} else {
					found = append(found, guess("email", e, link))
				}
			}
		}
		if same { // the search is loose
			out = append(out, found...)
		}
	}
	return onePerValue(out), nil
}

// breachInfo is what is known about one breach; never its contents.
type breachInfo struct {
	Name, Date, Domain, Description, PasswordRisk string
	Data                                          []string
	Records                                       int
}

var passwordRisk = map[string]string{"plaintext": "відкритим текстом", "easytocrack": "легко зламати", "hardtocrack": "стійкий хеш", "unknown": "невідомо"}

// finding puts all that is known about a breach in one row, so the details stay next to the name.
func (b breachInfo) finding() Finding {
	parts := []string{b.Name}
	if when := strings.Trim(b.Date+", "+b.Domain, ", "); when != "" {
		parts[0] += " (" + when + ")"
	}
	if len(b.Data) > 0 {
		parts = append(parts, "дані: "+strings.Join(b.Data, ", "))
	}
	if b.Records > 0 {
		parts = append(parts, "записів: "+thousands(b.Records))
	}
	if r := passwordRisk[b.PasswordRisk]; r != "" && b.PasswordRisk != "unknown" {
		parts = append(parts, "паролі: "+r)
	}
	if d := []rune(strings.TrimSpace(b.Description)); len(d) > 0 {
		if len(d) > 400 {
			d = append(d[:400], '…')
		}
		parts = append(parts, string(d))
	}
	return guess("breach", strings.Join(parts, " · "), "https://xposedornot.com/breach/"+url.PathEscape(b.Name))
}

func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + " " + s[i:]
	}
	return s
}

// breachCatalog is the public XposedOrNot list of breaches, by name and by site. Nil when it is unavailable.
func breachCatalog(ctx context.Context, env *Env) map[string]breachInfo {
	r, err := env.Client.GetList(ctx, "https://api.xposedornot.com/v1/breaches")
	if err != nil {
		return nil
	}
	var body struct {
		ExposedBreaches []struct {
			BreachID, BreachedDate, Domain, ExposureDescription, PasswordRisk string
			ExposedData                                                       []string
			ExposedRecords                                                    int
		}
	}
	if decode(r, &body) != nil {
		return nil
	}
	out := map[string]breachInfo{}
	for _, b := range body.ExposedBreaches {
		info := breachInfo{b.BreachID, b.BreachedDate[:min(7, len(b.BreachedDate))], b.Domain, b.ExposureDescription, b.PasswordRisk, b.ExposedData, b.ExposedRecords}
		out[strings.ToLower(b.BreachID)] = info
		if b.Domain != "" {
			out[strings.ToLower(b.Domain)] = info
		}
	}
	return out
}

// xposedOrNot names the breaches an address was seen in and describes them, never their content.
func xposedOrNot(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://api.xposedornot.com/v1/breach-analytics?email="+url.QueryEscape(seed.Value), nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	var body struct {
		Error         string
		BreachMetrics *struct {
			Passwords_Strength []map[string]int
			Risk               []struct {
				Risk_Label string
				Risk_Score int
			}
		}
		ExposedBreaches *struct {
			Breaches_Details []struct {
				Breach, Domain, Xposed_Date, Xposed_Data, Details, Password_Risk string
				Xposed_Records                                                   int
			}
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Error != "" {
		return nil, errors.New("джерело повернуло помилку")
	}
	if body.ExposedBreaches == nil {
		return nil, nil
	}
	list := body.ExposedBreaches.Breaches_Details
	var out []Finding
	if m := body.BreachMetrics; m != nil {
		summary := fmt.Sprintf("витоків: %d", len(list))
		if len(m.Passwords_Strength) > 0 {
			var parts []string
			for _, k := range [][2]string{{"PlainText", "plaintext"}, {"EasyToCrack", "easytocrack"}, {"StrongHash", "hardtocrack"}, {"Unknown", "unknown"}} {
				if n := m.Passwords_Strength[0][k[0]]; n > 0 {
					parts = append(parts, fmt.Sprintf("%s %d", passwordRisk[k[1]], n))
				}
			}
			if len(parts) > 0 {
				summary += "; паролі: " + strings.Join(parts, ", ")
			}
		}
		if len(m.Risk) > 0 && m.Risk[0].Risk_Label != "" {
			summary += fmt.Sprintf("; ризик за XposedOrNot: %s (%d зі 100)", m.Risk[0].Risk_Label, m.Risk[0].Risk_Score)
		}
		out = append(out, guess("breach_summary", summary, "https://xposedornot.com/"))
	}
	catalog := breachCatalog(ctx, env)
	for _, b := range list {
		info, ok := catalog[strings.ToLower(b.Breach)]
		if !ok {
			var data []string
			if b.Xposed_Data != "" {
				data = strings.Split(b.Xposed_Data, ";")
			}
			info = breachInfo{b.Breach, b.Xposed_Date, b.Domain, b.Details, b.Password_Risk, data, b.Xposed_Records}
		}
		out = append(out, info.finding())
	}
	return out, nil
}

func launchpad(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://api.launchpad.net/1.0/people?ws.op=findPerson&text="+url.QueryEscape(seed.Value), nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Entries []struct {
			Name, Display_name, Web_link string
			Is_team                      bool
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []Finding
	for _, p := range body.Entries {
		if p.Is_team {
			continue
		}
		out = append(out, guess("account", "Launchpad", p.Web_link), guess("nick", p.Name, p.Web_link))
		if p.Display_name != "" {
			out = append(out, guess("name", p.Display_name, p.Web_link))
		}
	}
	return out, nil
}

// npm shows the addresses of package maintainers.
func npm(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://registry.npmjs.org/-/v1/search?size=50&text="+url.QueryEscape(seed.Value), nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Objects []struct {
			Package struct {
				Name        string
				Maintainers []struct{ Email, Username string }
			}
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []Finding
	for _, o := range body.Objects {
		for _, m := range o.Package.Maintainers {
			if strings.EqualFold(m.Email, seed.Value) && m.Username != "" { // the search is loose
				out = append(out, guess("nick", m.Username, "https://www.npmjs.com/package/"+o.Package.Name))
			}
		}
	}
	return onePerValue(out), nil
}

// stopForumSpam works for emails and IPs: field is the name of both the parameter and the answer.
func stopForumSpam(field string) Source {
	return Source{Name: "StopForumSpam", Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
		r, err := env.Client.Get(ctx, "https://api.stopforumspam.org/api?json&"+field+"="+url.QueryEscape(seed.Value), nil)
		if err != nil {
			return nil, err
		}
		type entry struct {
			Frequency int
			LastSeen  string
		}
		var body struct {
			Success   int
			Email, IP entry
		}
		if err := decode(r, &body); err != nil {
			return nil, err
		}
		if body.Success != 1 {
			return nil, errors.New("джерело повернуло помилку")
		}
		e := body.Email
		if field == "ip" {
			e = body.IP
		}
		if e.Frequency == 0 {
			return nil, nil
		}
		return []Finding{guess("spam", fmt.Sprintf("скарг: %d, остання %s", e.Frequency, day(e.LastSeen)), "https://www.stopforumspam.com/")}, nil
	}}
}

func ipWho(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	link := "https://ipwho.is/" + seed.Value
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Success                        bool
		Message, Country, Region, City string
		Connection                     struct{ ISP string }
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if !body.Success {
		if strings.Contains(strings.ToLower(body.Message), "reserved") {
			return nil, nil
		}
		return nil, errors.New("джерело повернуло помилку")
	}
	var place []string
	for _, p := range []string{body.City, body.Region, body.Country} {
		if p != "" && !slices.Contains(place, p) {
			place = append(place, p)
		}
	}
	var out []Finding
	if len(place) > 0 { // where the provider is, not where the person is
		out = append(out, guess("location", strings.Join(place, ", "), link))
	}
	if body.Connection.ISP != "" {
		out = append(out, guess("org", body.Connection.ISP, link))
	}
	return out, nil
}

func greyNoise(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://api.greynoise.io/v3/community/"+seed.Value, nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	var body struct {
		Noise, Riot          bool
		Classification, Name string
		LastSeen             string `json:"last_seen"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	link, seen := "https://viz.greynoise.io/ip/"+seed.Value, ""
	if body.LastSeen != "" {
		seen = " (" + body.LastSeen + ")"
	}
	var out []Finding
	if body.Noise {
		out = append(out, fact("tag", "сканує інтернет, "+body.Classification+seen, link))
	}
	if body.Riot {
		out = append(out, fact("tag", "відомий сервіс: "+body.Name+seen, link))
	}
	return out, nil
}

func torRelay(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://onionoo.torproject.org/details?fields=nickname,or_addresses,exit_addresses,flags&search="+url.QueryEscape(seed.Value), nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Relays []struct {
			Nickname string
			Or       []string `json:"or_addresses"`
			Exit     []string `json:"exit_addresses"`
			Flags    []string
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var out []Finding
	for _, relay := range body.Relays {
		here := slices.Contains(relay.Exit, seed.Value)
		for _, a := range relay.Or {
			p, err := netip.ParseAddrPort(a)
			here = here || err == nil && p.Addr().String() == seed.Value
		}
		if !here { // the search matches prefixes
			continue
		}
		value := "вузол Tor " + relay.Nickname
		if slices.Contains(relay.Flags, "Exit") {
			value += ", вихідний"
		}
		out = append(out, fact("tag", value, "https://metrics.torproject.org/rs.html#search/"+seed.Value))
	}
	return out, nil
}

// subdomainCenter collects names from many places and does not say whether they still exist.
func subdomainCenter(domain string) Source {
	return Source{Name: "Subdomain Center", Timeout: slowTimeout, Run: func(ctx context.Context, env *Env, _ Seed) ([]Finding, error) {
		link := "https://api.subdomain.center/?domain=" + domain
		r, err := env.Client.Get(ctx, link, nil)
		if err != nil {
			return nil, err
		}
		var names, hosts []string
		if err := decode(r, &names); err != nil {
			return nil, err
		}
		for _, n := range names {
			if h, ok := subdomainOf(n, domain); ok {
				hosts = append(hosts, h)
			}
		}
		var out []Finding
		for _, h := range sortedUnique(hosts) {
			out = append(out, guess("subdomain", h, link))
		}
		return out, nil
	}}
}
