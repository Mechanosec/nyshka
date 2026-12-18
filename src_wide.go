package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/nyaruka/phonenumbers"
)

// wikidataProps are the properties shown: finding type and what to put before the value.
var wikidataProps = map[string][2]string{
	"P856": {"link", ""}, "P2002": {"link", "https://x.com/"}, "P2003": {"link", "https://www.instagram.com/"},
	"P2013": {"link", "https://www.facebook.com/"}, "P3789": {"link", "https://t.me/"}, "P4264": {"link", "https://www.linkedin.com/company/"},
	"P2397": {"link", "https://www.youtube.com/channel/"}, "P2037": {"link", "https://github.com/"}, "P1329": {"phone", ""}, "P968": {"email", ""},
	"P127": {"company_info", "власник: "}, "P749": {"company_info", "материнська компанія: "}, "P112": {"company_info", "засновник: "},
	"P169": {"company_info", "керівник у різні роки: "}, "P159": {"company_info", "штаб-квартира: "}, "P17": {"company_info", "країна: "},
	"P571": {"company_info", "заснована: "}, "P3125": {"company_code", ""}, "P1278": {"lei", ""},
}

// siteAddresses are the spellings of a home page address.
func siteAddresses(domain string) (out []string) {
	for _, scheme := range []string{"https://", "http://"} {
		for _, host := range []string{domain, "www." + domain} {
			out = append(out, scheme+host, scheme+host+"/")
		}
	}
	return out
}

// wikidata finds organizations by their phone, email or official site.
func wikidata(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	var match string
	switch seed.Kind {
	case KindPhone:
		n, err := phonenumbers.Parse(seed.Value, "")
		if err != nil {
			return nil, err
		}
		match = `VALUES ?v {"` + strings.Join(storedFormats(n), `" "`) + `"} ?i wdt:P1329 ?v.`
	case KindEmail:
		match = `?i wdt:P968 <mailto:` + url.PathEscape(seed.Value) + `>.`
	default:
		match = `VALUES ?v {<` + strings.Join(siteAddresses(seed.Value), `> <`) + `>} ?i wdt:P856 ?v.`
	}
	var props []string
	for p := range wikidataProps {
		props = append(props, "wdt:"+p)
	}
	q := `SELECT ?i ?iLabel ?p ?x ?xLabel WHERE { ` + match + ` OPTIONAL { VALUES ?p {` + strings.Join(sortedUnique(props), " ") + `} ?i ?p ?x }
		SERVICE wikibase:label { bd:serviceParam wikibase:language "uk,en" } } LIMIT 100`
	r, err := env.Client.Get(ctx, "https://query.wikidata.org/sparql?format=json&query="+url.QueryEscape(q), nil)
	if err != nil {
		return nil, err
	}
	type value struct{ Value string }
	var body struct {
		Results *struct {
			Bindings []struct {
				I      value
				Label  value `json:"iLabel"`
				P, X   value
				XLabel value `json:"xLabel"`
			}
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Results == nil {
		return nil, errors.New("неочікуваний формат відповіді")
	}
	var out []Finding
	for _, b := range body.Results.Bindings {
		out = append(out, guess("org", b.Label.Value, b.I.Value))
		prop := wikidataProps[b.P.Value[strings.LastIndex(b.P.Value, "/")+1:]]
		v := prop[1] + b.X.Value
		switch prop[0] {
		case "company_info":
			shown := cmp.Or(b.XLabel.Value, b.X.Value)
			if d, _, ok := strings.Cut(shown, "T00:00:00Z"); ok {
				shown = d
			}
			if !strings.HasPrefix(shown, "http") { // an item without a label in uk or en
				out = append(out, guess("company_info", prop[1]+shown, b.I.Value))
			}
		case "company_code", "lei":
			out = append(out, guess(prop[0], b.X.Value, b.I.Value))
		case "link":
			if v = asLink(v); v != "" && !(seed.Kind == KindDomain && slices.Contains(siteAddresses(seed.Value), v)) {
				out = append(out, guess("link", v, b.I.Value))
			}
		case "email":
			if v = strings.ToLower(strings.TrimPrefix(v, "mailto:")); realEmail(v) && v != seed.Value {
				out = append(out, guess("email", v, b.I.Value))
			}
		case "phone":
			if s, err := ParseSeed(v, KindPhone); err == nil && s != seed {
				out = append(out, guess("phone", v, b.I.Value))
			}
		}
	}
	return onePerValue(out), nil
}

// osmFilters builds an exact search: a worldwide search by pattern is too slow.
func osmFilters(seed Seed) string {
	var keys, values []string
	switch seed.Kind {
	case KindPhone:
		keys = []string{"phone", "contact:phone", "contact:mobile"}
		if n, err := phonenumbers.Parse(seed.Value, ""); err == nil {
			values = storedFormats(n)
		}
	case KindEmail:
		keys, values = []string{"email", "contact:email"}, []string{seed.Value}
	default:
		keys, values = []string{"website", "contact:website"}, siteAddresses(seed.Value)
	}
	q := ""
	for _, v := range values {
		for _, key := range keys {
			q += `nwr["` + key + `"="` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(v) + `"];`
		}
	}
	return q
}

// thcLines reads the CSV of ip.thc.org, a free index of DNS names that welcomes bots.
func thcLines(ctx context.Context, env *Env, query string) ([]string, error) {
	r, err := env.Client.Get(ctx, "https://ip.thc.org/api/v1/"+query+"&hide_header=true", nil)
	if err != nil {
		return nil, err
	}
	if err := r.Err(); err != nil {
		return nil, err
	}
	lines := strings.Fields(string(r.Body))
	if len(lines) > 0 {
		if name, _, _ := strings.Cut(lines[0], ","); !domainRe.MatchString(strings.ToLower(name)) && !strings.Contains(name, ".") {
			return nil, errors.New("неочікуваний формат відповіді")
		}
	}
	return lines, nil
}

func thcDomain(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	lines, err := thcLines(ctx, env, "subdomains/download?limit=5000&domain="+seed.Value)
	var hosts []string
	for _, l := range lines {
		if h, ok := subdomainOf(l, seed.Value); ok {
			hosts = append(hosts, h)
		}
	}
	var out []Finding
	for _, h := range sortedUnique(hosts) {
		out = append(out, guess("subdomain", h, "https://ip.thc.org/sb/"+seed.Value))
	}
	return out, err
}

func thcIP(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	if ip, err := netip.ParseAddr(seed.Value); err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return nil, nil // names of other people's home networks
	}
	lines, err := thcLines(ctx, env, "download?limit=100&ip_address="+url.QueryEscape(seed.Value))
	var out []Finding
	for _, l := range lines {
		if name, _, _ := strings.Cut(strings.ToLower(l), ","); domainRe.MatchString(name) {
			out = append(out, guess("seen_site", name, "https://ip.thc.org/"+seed.Value))
		}
	}
	return onePerValue(out), err
}

func abuseContact(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://stat.ripe.net/data/abuse-contact-finder/data.json?resource="+url.QueryEscape(seed.Value), nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Status string
		Data   struct {
			Contacts []string `json:"abuse_contacts"`
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Status != "ok" {
		return nil, errors.New("джерело повернуло помилку")
	}
	var out []Finding
	for _, c := range body.Data.Contacts {
		out = append(out, fact("abuse", c, "https://stat.ripe.net/"+seed.Value))
	}
	return out, nil
}

// microsoft365 asks whether the domain has a tenant; its public settings are open to everyone.
func microsoft365(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	link := "https://login.microsoftonline.com/" + seed.Value + "/.well-known/openid-configuration"
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil {
		return nil, err
	}
	if r.Status == http.StatusBadRequest && strings.Contains(string(r.Body), `"invalid_tenant"`) {
		return nil, nil
	}
	var body struct{ Issuer string }
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Issuer == "" {
		return nil, errors.New("неочікуваний формат відповіді")
	}
	return []Finding{fact("service", "Microsoft 365", link)}, nil
}

// serviceMarks are found in SPF includes, verification records and mail servers.
var serviceMarks = []struct{ mark, name string }{
	{"_spf.google.com", "Google Workspace"}, {"aspmx.l.google.com", "Google Workspace"}, {"spf.protection.outlook.com", "Microsoft 365"}, {"mail.protection.outlook.com", "Microsoft 365"},
	{"mail.zendesk.com", "Zendesk"}, {"atlassian-domain-verification=", "Atlassian"}, {"facebook-domain-verification=", "Meta Business"},
	{"sendgrid.net", "SendGrid"}, {"mailgun.org", "Mailgun"}, {"servers.mcsv.net", "Mailchimp"}, {"mandrillapp.com", "Mandrill"}, {"amazonses", "Amazon SES"},
	{"_spf.salesforce.com", "Salesforce"}, {"hubspotemail.net", "HubSpot"}, {"spf.unisender.com", "UniSender"}, {"sendpulse", "SendPulse"}, {"esputnik", "eSputnik"},
	{"zoho", "Zoho"}, {"docusign=", "DocuSign"}, {"stripe-verification=", "Stripe"}, {"apple-domain-verification=", "Apple"}, {"adobe-idp-site-verification=", "Adobe"},
	{"slack-domain-verification=", "Slack"}, {"openai-domain-verification=", "OpenAI"}, {"anthropic-domain-verification", "Anthropic"}, {"notion-domain-verification=", "Notion"},
	{"miro-verification=", "Miro"}, {"zoom_verify", "Zoom"}, {"ms-domain-verification=", "Azure"}, {"cisco-ci-domain-verification=", "Cisco Webex"}, {"dropbox-domain-verification=", "Dropbox"},
	{"pphosted.com", "Proofpoint"}, {"mimecast", "Mimecast"}, {"messagelabs.com", "Symantec Email Security"}, {"secureserver.net", "GoDaddy"},
	{"protonmail", "Proton Mail"}, {"messagingengine.com", "Fastmail"}, {"freshdesk.com", "Freshdesk"}, {"have-i-been-pwned-verification=", "Have I Been Pwned"},
}

// dnsServices names the companies whose services the domain is set up for.
func dnsServices(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	txt, err := env.DNS.LookupTXT(ctx, rooted(seed.Value))
	if dnsErr(err) != nil {
		return nil, err
	}
	mx, err := env.DNS.LookupMX(ctx, rooted(seed.Value))
	if dnsErr(err) != nil {
		return nil, err
	}
	var records, names []string
	for _, t := range txt { // free text proves nothing
		if t = strings.ToLower(t); strings.HasPrefix(t, "v=spf1") || !strings.Contains(t, " ") {
			records = append(records, t)
		}
	}
	for _, m := range mx {
		records = append(records, trimDot(m.Host))
	}
	for _, r := range records {
		for _, s := range serviceMarks {
			if strings.Contains(r, s.mark) {
				names = append(names, s.name)
			}
		}
	}
	var out []Finding
	for _, n := range sortedUnique(names) {
		out = append(out, guess("service", n, "")) // an old record may outlive the service
	}
	return out, nil
}

var caaRe = regexp.MustCompile(`^\d+ (issue|issuewild|iodef) "([^"]*)"$`)

// soaAndCAA uses DNS over HTTPS: the standard resolver cannot ask for these records.
func soaAndCAA(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	var out []Finding
	addEmail := func(e, link string) {
		// DNS companies put their own address here.
		if e = strings.ToLower(e); realEmail(e) && (mailDomain(e) == seed.Value || strings.HasSuffix(mailDomain(e), "."+seed.Value)) {
			out = append(out, guess("email", e, link))
		}
	}
	for _, typ := range []string{"SOA", "CAA"} {
		link := "https://dns.google/resolve?name=" + seed.Value + "&type=" + typ
		r, err := env.Client.Get(ctx, link, nil)
		if err != nil {
			return out, err
		}
		var body struct {
			Status *int
			Answer []struct {
				Type int
				Data string
			}
		}
		if err := decode(r, &body); err != nil {
			return out, err
		}
		if body.Status == nil || *body.Status != 0 && *body.Status != 3 { // 3 is "no such name"
			return out, errors.New("DNS-сервер повернув помилку")
		}
		if typ == "SOA" && *body.Status == 3 {
			return []Finding{fact("domain_status", "такого імені немає в DNS (NXDOMAIN): домен не продовжено, видалено або ще не зареєстровано", link)}, nil
		}
		for _, a := range body.Answer {
			if f := strings.Fields(a.Data); a.Type == 6 && len(f) > 1 {
				// The first dot that is not escaped stands for "@".
				user, host, ok := strings.Cut(strings.ReplaceAll(strings.TrimSuffix(f[1], "."), `\.`, "\x00"), ".")
				if ok {
					addEmail(strings.ReplaceAll(user, "\x00", ".")+"@"+host, link)
				}
			}
			if m := caaRe.FindStringSubmatch(a.Data); a.Type == 257 && m != nil {
				if mail, ok := strings.CutPrefix(m[2], "mailto:"); ok {
					addEmail(mail, link)
				} else if ca, _, _ := strings.Cut(m[2], ";"); m[1] != "iodef" && strings.TrimSpace(ca) != "" {
					out = append(out, fact("caa", strings.TrimSpace(ca), link))
				}
			}
		}
	}
	return onePerValue(out), nil
}

// githubUsers finds accounts that show this address in their profile.
func githubUsers(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	r, err := env.Client.Get(ctx, "https://api.github.com/search/users?per_page=5&q="+url.QueryEscape(`"`+seed.Value+`" in:email`), nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Items *[]struct {
			Login string
			URL   string `json:"html_url"`
		}
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Items == nil {
		return nil, errors.New("неочікуваний формат відповіді")
	}
	var out []Finding
	for _, u := range *body.Items {
		out = append(out, guess("account", "GitHub", u.URL), guess("nick", u.Login, u.URL))
	}
	return out, nil
}

var (
	cfNumberRe = regexp.MustCompile(`(?s)<h1>.*?<bdi[^>]*>(.*?)</bdi>`)
	cfVoteRe   = regexp.MustCompile(`<li class='[^']*'>([1-9]\d*x [^<]+)</li>`)
	cfReviewRe = regexp.MustCompile(`(?s)class="review_time" title="([^"]*)".*?itemprop="description">(.*?)</span>`)

	pdNumberRe = regexp.MustCompile(`(?s)<h1>(.*?)</h1>`)
	pdOrgRe    = regexp.MustCompile(`(?s)id="company-profile"><h2><span>[^:<]*:([^<]*)<`)
	pdMailRe   = regexp.MustCompile(`href="mailto:([^"?]+)"`)
	pdDangerRe = regexp.MustCompile(`id="progress-bar-inner-text">\s*(\d+ ?%)`)
	pdCountRe  = regexp.MustCompile(`id="count-comments">\s*([1-9]\d*)`)
	pdReviewRe = regexp.MustCompile(`(?s)class="comment-text">(.*?)</p>.*?class="date">(.*?)</span>`)
)

// certOwner reads the organization from certificates: an OV or EV certificate names it,
// and the certificate authority has checked that name.
func certOwner(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	link := "https://api.certspotter.com/v1/issuances?domain=" + seed.Value + "&expand=cert_der"
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil {
		return nil, err
	}
	var raw []struct {
		DER string `json:"cert_der"`
	}
	if err := decode(r, &raw); err != nil {
		return nil, err
	}
	var out []Finding
	for _, c := range raw {
		der, err := base64.StdEncoding.DecodeString(c.DER)
		if err != nil {
			continue
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil || cert.VerifyHostname(seed.Value) != nil {
			continue
		}
		for _, org := range cert.Subject.Organization {
			out = append(out, fact("site_owner", org, "https://crt.sh/?q="+seed.Value))
		}
	}
	return onePerValue(out), nil
}

// errRobot: nyshka does not pass robot checks.
var errRobot = errors.New("сайт закрився перевіркою на бота, а nyshka її не обходить")

// noPage: the directory opens a page for a new number only to a person who passes its captcha.
type noPage string

const noPageSays = "схоже, у довідника ще немає сторінки про цей номер: нову він відкриває лише людині після капчі, nyshka її не обходить. Відкрий сам: "

func (l noPage) Error() string { return noPageSays + string(l) }
func (noPage) Unwrap() error   { return errRobot }

// directoryPage loads a page about the number and checks that it is about this very number.
func directoryPage(ctx context.Context, env *Env, seed Seed, link string, number *regexp.Regexp) (string, error) {
	r, err := env.Client.Get(ctx, link, nil)
	if err != nil {
		return "", err
	}
	if bytes.Contains(bytes.ToLower(r.Body), []byte("recaptcha")) && !number.Match(r.Body) {
		return "", errRobot
	}
	m := number.FindSubmatch(r.Body)
	if m == nil || !strings.Contains(onlyDigits(plainText(string(m[1]))), onlyDigits(seed.Value)) {
		return "", errLayout
	}
	return string(r.Body), r.Err()
}

func callFilter(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	link := "https://callfilter.app/" + onlyDigits(seed.Value)
	page, err := directoryPage(ctx, env, seed, link, cfNumberRe)
	if err != nil {
		return nil, err
	}
	var votes []string
	for _, m := range cfVoteRe.FindAllStringSubmatch(page, -1) {
		votes = append(votes, plainText(m[1]))
	}
	var out []Finding
	if len(votes) > 0 {
		out = append(out, guess("rating", "CallFilter: "+strings.Join(votes, ", "), link))
	}
	for _, m := range cfReviewRe.FindAllStringSubmatch(page, maxReviews) {
		if text := plainText(m[2]); text != "" {
			out = append(out, review(text, plainText(m[1]), link))
		}
	}
	return out, nil
}

func phoneDirectory(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	link := "https://www.telefonnyjdovidnyk.com.ua/nomer/" + onlyDigits(seed.Value)
	page, err := directoryPage(ctx, env, seed, link, pdNumberRe)
	if errors.Is(err, errRobot) { // it sends numbers it has no page for to a captcha
		return nil, noPage(link)
	}
	if err != nil {
		return nil, err
	}
	var out []Finding
	if m := pdOrgRe.FindStringSubmatch(page); m != nil {
		out = append(out, guess("org", plainText(m[1]), link))
		for _, m := range ciMetaRe.FindAllStringSubmatch(page, -1) {
			out = append(out, guess(map[string]string{"address": "address", "category": "activity"}[m[1]], plainText(m[2]), link))
		}
		if m := pdMailRe.FindStringSubmatch(page); m != nil && realEmail(m[1]) {
			out = append(out, guess("email", strings.ToLower(m[1]), link))
		}
	}
	if count, danger := pdCountRe.FindStringSubmatch(page), pdDangerRe.FindStringSubmatch(page); count != nil && danger != nil {
		out = append(out, guess("rating", "Телефонний довідник: небезпека "+danger[1]+", оцінок "+count[1], link))
	}
	for _, m := range pdReviewRe.FindAllStringSubmatch(page, maxReviews) {
		if text := plainText(m[1]); text != "" {
			out = append(out, review(text, plainText(m[2]), link))
		}
	}
	return out, nil
}

var (
	anyLinkRe = regexp.MustCompile(`(?i)<(?:a|link)\s[^>]*>`)
	relMeRe   = regexp.MustCompile(`(?i)\brel=["'](?:[^"']*\s)?me(?:\s[^"']*)?["']`)
	hrefAnyRe = regexp.MustCompile(`(?i)\bhref=["'](https?://[^"']+)["']`)
)

// pageDetails reads only what a profile page itself marks as data about its owner: schema.org
// cards of this nick and rel="me" links. Links that the page of a made-up nick also has are the site's own.
func pageDetails(page, control []byte, nick, link string) []Finding {
	var doc struct {
		Name, Bio string
		Links     []string
	}
	for _, m := range ldJSONRe.FindAllSubmatch(page, -1) {
		var v any
		if json.Unmarshal(m[1], &v) != nil {
			continue
		}
		if card := ownCard(v, nick); card != nil && doc.Name == "" {
			doc.Name, _ = card["name"].(string)
			doc.Bio, _ = card["description"].(string)
			doc.Links = append(walk(card["sameAs"], nil), walk(card["sameAs"], []string{"[]"})...)
		}
	}
	own, _ := url.Parse(link)
	if own == nil {
		return nil
	}
	labels := strings.Split(own.Hostname(), ".")
	brand := strings.ToLower(labels[max(0, len(labels)-2)])
	var me []string
	for _, tag := range anyLinkRe.FindAllString(string(page), -1) {
		if m := hrefAnyRe.FindStringSubmatch(tag); m != nil && relMeRe.MatchString(tag) {
			me = append(me, m[1])
		}
	}
	// Links to the accounts of the site itself mean a common footer, not this person.
	if len(brand) < 4 || !slices.ContainsFunc(me, func(l string) bool { return strings.Contains(strings.ToLower(l), brand) }) {
		doc.Links = append(doc.Links, me...)
	}
	doc.Links = slices.DeleteFunc(doc.Links, func(l string) bool {
		u, err := url.Parse(l)
		return err != nil || strings.TrimPrefix(u.Hostname(), "www.") == strings.TrimPrefix(own.Hostname(), "www.") || strings.Contains(string(control), l)
	})
	body, err := json.Marshal(doc)
	if err != nil {
		return nil
	}
	return Site{Profile: link, Details: []Detail{{Type: "name", Path: "Name"}, {Type: "bio", Path: "Bio"}, {Type: "link", Path: "Links.[]"}}}.extract(body, nick)
}

// ownCard finds the schema.org card of the person with this nick.
func ownCard(v any, nick string) map[string]any {
	switch x := v.(type) {
	case []any:
		for _, item := range x {
			if c := ownCard(item, nick); c != nil {
				return c
			}
		}
	case map[string]any:
		if x["@type"] == "Person" {
			for _, key := range []string{"alternateName", "identifier", "url", "@id"} {
				s, _ := x[key].(string)
				s = strings.TrimRight(s, "/")
				if strings.EqualFold(strings.TrimPrefix(s[strings.LastIndex(s, "/")+1:], "@"), nick) {
					return x
				}
			}
		}
		for _, key := range []string{"mainEntity", "@graph", "author"} {
			if c := ownCard(x[key], nick); c != nil {
				return c
			}
		}
	}
	return nil
}
