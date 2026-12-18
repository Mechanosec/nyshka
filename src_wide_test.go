package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

var domainSeed = Seed{KindDomain, "example.com"}

func domainOne(t *testing.T, name string, status int, body string) ([]string, []Finding, error) {
	return one(t, builtInSources(domainSeed), name, domainSeed, status, body)
}

func TestWikidataDomain(t *testing.T) {
	row := func(p, v string) string {
		return `{"i":{"value":"http://www.wikidata.org/entity/Q1"},"iLabel":{"value":"Приклад"},"p":{"value":"http://www.wikidata.org/prop/direct/` + p + `"},"x":{"value":"` + v + `"}}`
	}
	body := `{"results":{"bindings":[` + strings.Join([]string{row("P2002", "example"), row("P968", "mailto:Info@example.com"), row("P1329", "+380 44 209 00 70"), row("P856", "https://example.com/"), row("P9999", "x")}, ",") + `]}}`
	got, f, err := domainOne(t, "Wikidata", 200, body)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "org=Приклад", "link=https://x.com/example", "email=info@example.com", "phone=+380 44 209 00 70")
	if f[0].Level != Hypothesis {
		t.Error(f[0])
	}
}

func TestOpenStreetMapByEmailAndDomain(t *testing.T) {
	body := `{"elements":[{"type":"node","id":1,"tags":{"name":"Shop","phone":"+380441112233; +380441112244","website":"https://example.com","email":"bob@example.com"}}]}`
	got, _, err := one(t, builtInSources(mailSeed), "OpenStreetMap", mailSeed, 200, body)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "org=Shop", "link=https://example.com", "phone=+380441112233", "phone=+380441112244")
	got, _, _ = domainOne(t, "OpenStreetMap", 200, body)
	wantList(t, got, "org=Shop", "email=bob@example.com", "phone=+380441112233", "phone=+380441112244")
	if !strings.Contains(osmFilters(mailSeed), `["contact:email"="bob@example.com"]`) || !strings.Contains(osmFilters(domainSeed), `["website"="https://www.example.com/"]`) {
		t.Error(osmFilters(mailSeed), osmFilters(domainSeed))
	}
	if q := osmFilters(Seed{KindEmail, `a"];b@example.com`}); strings.Contains(q, `a"]`) {
		t.Error("the query can be changed from outside:", q)
	}
}

func TestTHC(t *testing.T) {
	got, f, err := domainOne(t, "THC", 200, "example.com\nA.example.com\na.example.com\nevil-example.com\n")
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "subdomain=a.example.com")
	if f[0].Level != Hypothesis {
		t.Error(f[0])
	}
	if _, _, err := domainOne(t, "THC", 200, "<html>busy</html>"); err == nil {
		t.Error("a wrong page looks empty")
	}
	got, _, err = one(t, IPSources(), "THC", ipSeed, 200, "shop.test,www.shop.test,,US,,1,X,1.1.1.1\nshop.test,shop.test,,US,,1,X,1.1.1.1\n")
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "seen_site=shop.test")
}

func TestAbuseContact(t *testing.T) {
	got, _, err := one(t, IPSources(), "Контакт для скарг", ipSeed, 200, `{"status":"ok","data":{"abuse_contacts":["abuse@example.net"]}}`)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "abuse=abuse@example.net")
}

func TestMicrosoft365(t *testing.T) {
	got, _, err := domainOne(t, "Microsoft 365", 200, `{"issuer":"https://sts.windows.net/x/"}`)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "service=Microsoft 365")
	if got, _, err := domainOne(t, "Microsoft 365", 400, `{"error":"invalid_tenant"}`); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	if _, _, err := domainOne(t, "Microsoft 365", 400, `{"error":"other"}`); err == nil {
		t.Error("an error looks clean")
	}
}

func TestServicesFromDNS(t *testing.T) {
	env := &Env{DNS: fakeDNS{mx: []*net.MX{{Host: "aspmx.l.google.com."}}, txt: map[string][]string{"example.com": {
		"v=spf1 include:_spf.google.com include:mail.zendesk.com -all", "atlassian-domain-verification=abc", "note: zendesk.com is not used"}}}}
	got, err := domainRun(t, "Сервіси за DNS", "example.com", env)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "service=Atlassian", "service=Google Workspace", "service=Zendesk")
}

func TestSOAandCAA(t *testing.T) {
	answers := map[string]string{
		"SOA": `{"Status":0,"Answer":[{"type":6,"data":"ns.example.com. john\\.doe.example.com. 1 2 3 4 5"}]}`,
		"CAA": `{"Status":0,"Answer":[{"type":257,"data":"0 issue \"letsencrypt.org\""},{"type":257,"data":"0 iodef \"mailto:sec@example.com\""},{"type":257,"data":"0 issue \";\""}]}`}
	env := &Env{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		return reply(200, answers[r.URL.Query().Get("type")]), nil
	})}
	got, err := domainRun(t, "DNS SOA і CAA", "example.com", env)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "email=john.doe@example.com", "caa=letsencrypt.org", "email=sec@example.com")
	// The address of a DNS company says nothing about the owner.
	answers["SOA"] = `{"Status":0,"Answer":[{"type":6,"data":"a.ns.cloudflare.com. dns.cloudflare.com. 1 2 3 4 5"}]}`
	answers["CAA"] = `{"Status":0}`
	if got, err = domainRun(t, "DNS SOA і CAA", "example.com", env); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	answers["SOA"] = `{"Status":2}`
	if _, err = domainRun(t, "DNS SOA і CAA", "example.com", env); err == nil {
		t.Error("a server failure looks clean")
	}
}

func TestSearchDomainAndIP(t *testing.T) {
	var asked []string
	body := `{"organic":[{"title":"Контакти","link":"https://other.test/1","snippet":"Пишіть: hr@example.com, me@gmail.com"},{"title":"x","link":"https://evil-example.com/"}]}`
	got, _, err := runSource(t, builtInSources(domainSeed), searchName, searchEnv("NYSHKA_SERPER_KEY", 200, body, &asked), domainSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "mention=Контакти: Пишіть: hr@example.com, me@gmail.com", "email=hr@example.com")
	all := strings.ReplaceAll(strings.Join(asked, "\n"), `\"`, `"`)
	for _, want := range []string{`"@example.com"`, "-site:example.com", "site:example.com (filetype:pdf"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %s in\n%s", want, all)
		}
	}
	m := seedMatcher(ipSeed)
	if !m.MatchString("host 1.1.1.1:80") || m.MatchString("1.1.1.10") || m.MatchString("11.1.1.1") || m.MatchString("1.1.1.1.5") {
		t.Error("IP matcher")
	}
	if len(searchQueries(ipSeed)) != 1 {
		t.Error(searchQueries(ipSeed))
	}
}

func TestCallFilter(t *testing.T) {
	page := func(number, body string) string {
		return `<h1>Хто дзвонив з номера <bdi dir="ltr">+` + number + `</bdi>?</h1>` + body + `<h3>Номери в тренді</h3> Телефонне шахрайство`
	}
	body := `<ul> <li class='active '>2x негативні</li> </ul><ul><li class='active '>2x телефонне шахрайство</li><li class=''>0x компанія</li></ul>
	<div class="review" data-reviewid="1"><span class="review_time" title="16.06.2026"> 5 місяців</span><span itemprop="author" title="через сайт (x.x.38.145)">Анонім</span><span class="review_comment" itemprop="description">Просили код <i>(робот)</i></span></div>`
	got, _, err := one(t, PhoneSources(), "CallFilter", phoneSeed, 200, page(phoneSeed.Value[1:], body))
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "rating=CallFilter: 2x негативні, 2x телефонне шахрайство", "review=Просили код (робот) (16.06.2026)")
	if got, _, err := one(t, PhoneSources(), "CallFilter", phoneSeed, 200, page(phoneSeed.Value[1:], `<li class=' '>0x немає рейтингу</li>`)); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	if _, _, err := one(t, PhoneSources(), "CallFilter", phoneSeed, 200, page("380000000000", body)); err == nil {
		t.Error("another number was accepted")
	}
}

func TestPhoneDirectory(t *testing.T) {
	digits := phoneSeed.Value[1:]
	body := `<h1>Телефонний номер: <strong><span>+` + digits + `</span></strong></h1><div id="company-profile"><h2><span>Цей номер належить компанії: ПРИКЛАД</span></h2>
	<div class="meta address">Київ</div><a href="mailto:info@example.com"></a></div><span id="progress-bar-inner-text">33 %</span><span id="count-comments">3</span>
	<p class="comment-text">Довго мовчать</p><div class="flex-between"><span class="date"><i class="fa"></i>09.06.2020</span></div>`
	got, _, err := one(t, PhoneSources(), "Телефонний довідник", phoneSeed, 200, body)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "org=ПРИКЛАД", "address=Київ", "email=info@example.com", "rating=Телефонний довідник: небезпека 33 %, оцінок 3", "review=Довго мовчать (09.06.2020)")
	_, _, err = one(t, PhoneSources(), "Телефонний довідник", phoneSeed, 404, "recaptcha")
	link := "https://www.telefonnyjdovidnyk.com.ua/nomer/" + digits
	if !errors.Is(err, errRobot) || !strings.HasSuffix(err.Error(), link) {
		t.Fatalf("a robot check must stay a skip and point to the page to open by hand: %v", err)
	}
	for _, lang := range []string{"uk", "en"} {
		if got := friendlyReason(lang, err.Error()); !strings.HasSuffix(got, link) || got == link {
			t.Errorf("%s: %q", lang, got)
		}
	}
	if got := friendlyReason("en", errRobot.Error()); got == errRobot.Error() {
		t.Error("the robot check reason is not translated")
	}
}

func TestGitHubUsersByEmail(t *testing.T) {
	got, f, err := one(t, EmailSources(), "GitHub, профілі", mailSeed, 200, `{"items":[{"login":"bobdev","html_url":"https://github.com/bobdev"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "account=GitHub", "nick=bobdev")
	if f[0].Level != Hypothesis || f[0].Evidence[0].URL != "https://github.com/bobdev" {
		t.Error(f[0])
	}
}

func TestPhoneIsALead(t *testing.T) {
	leads := NextSeeds(domainSeed, []Finding{guess("phone", "+380 44 209 00 70", "")})
	if len(leads) != 1 || leads[0].Seed != (Seed{KindPhone, "+380442090070"}) {
		t.Error(leads)
	}
}

func TestProfilePageDetails(t *testing.T) {
	page := `<a rel="me nofollow" href="https://bob.example.org/">x</a><a rel="me" href="https://social.test/@site">ours</a>
	<a rel="me" href="/login">login</a><a href="https://ads.example.com/">ad</a>
	<script type="application/ld+json">{"@type":"ProfilePage","mainEntity":{"@type":"Person","name":"Bob Smith","alternateName":"bob","description":"Dev, bob@example.org","sameAs":["https://github.com/bobdev"]}}</script>
	<script type="application/ld+json">{"@type":"Person","name":"Someone Else","url":"https://s.test/alice"}</script>`
	control := `<a rel="me" href="https://social.test/@site">ours</a>`
	var got []string
	for _, f := range pageDetails([]byte(page), []byte(control), "bob", "https://s.test/bob") {
		got = append(got, f.Type+"="+f.Value)
		if f.Level != Hypothesis || f.Evidence[0].URL != "https://s.test/bob" {
			t.Error(f)
		}
	}
	wantList(t, got, "name=Bob Smith", "bio=Dev, bob@example.org", "email=bob@example.org", "link=https://github.com/bobdev", "link=https://bob.example.org/", "nick=bobdev")
}

func TestMoreSites(t *testing.T) {
	if len(moreSites) < 300 || len(moreSensitive) == 0 {
		t.Fatal(len(moreSites), len(moreSensitive))
	}
	seen := map[string]bool{}
	for _, s := range wmnSites {
		seen[s.Check] = true
	}
	for _, s := range append(moreSites, moreSensitive...) {
		if seen[s.Check] || !s.allowed() {
			t.Error(s.Name, s.Check)
		}
		seen[s.Check] = true
		if u, err := url.Parse(s.profile("bob")); err != nil || u.Host == "" {
			t.Error(s.Name)
		}
		// Equal answers for real and made-up nicks need a mark on both sides.
		if s.FoundCode == s.AbsentCode && (s.Absent == "" || s.Found == "{account}") {
			t.Error(s.Name, "cannot tell a real nick")
		}
	}
	if _, err := json.Marshal(moreSites); err != nil {
		t.Error(err)
	}
}

// The free Serper plan refuses some queries; the others must still run.
func TestSearchFreePlan(t *testing.T) {
	env := &Env{Getenv: withKey("NYSHKA_SERPER_KEY"), Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), `"q":"site:`) {
			return reply(200, `{"organic":[{"title":"Звіт","link":"https://example.com/a.pdf"}]}`), nil
		}
		return reply(400, `{"message":"Query pattern not allowed for free accounts.","statusCode":400}`), nil
	})}
	got, _, err := runSource(t, []Source{SearchSource()}, searchName, env, domainSeed)
	wantList(t, got, "mention=Звіт")
	if err != errPlan {
		t.Error(err)
	}
}

func TestSiteOwnLinksAreNotTheOwners(t *testing.T) {
	page := `<a rel="me" href="https://social.test/@asciinema">a</a><a rel="me" href="https://short.test/podcast">b</a>`
	if f := pageDetails([]byte(page), nil, "bob", "https://asciinema.org/~bob"); len(f) != 0 {
		t.Error(f)
	}
}

// A domain that is gone says so first, so empty DNS and WHOIS read as a cause, not a failure.
func TestSOASaysDomainIsGone(t *testing.T) {
	env := &Env{Client: fakeClient(func(r *http.Request) (*http.Response, error) { return reply(200, `{"Status":3}`), nil })}
	got, err := domainRun(t, "DNS SOA і CAA", "example.com", env)
	if err != nil || len(got) != 1 || !strings.HasPrefix(got[0], "domain_status=такого імені немає в DNS") {
		t.Error(got, err)
	}
}

// Wikidata knows who owns a company, who leads it, where and since when, and its official codes.
func TestWikidataCompany(t *testing.T) {
	row := func(p, x, label string) string {
		return `{"i":{"value":"http://www.wikidata.org/entity/Q1"},"iLabel":{"value":"Приклад"},"p":{"value":"http://www.wikidata.org/prop/direct/` + p +
			`"},"x":{"value":"` + x + `"},"xLabel":{"value":"` + label + `"}}`
	}
	body := `{"results":{"bindings":[` + strings.Join([]string{row("P127", "http://www.wikidata.org/entity/Q2", "VEON"),
		row("P169", "http://www.wikidata.org/entity/Q3", "Олександр Комаров"), row("P159", "http://www.wikidata.org/entity/Q4", "Київ"),
		row("P571", "1994-12-01T00:00:00Z", "1994-12-01T00:00:00Z"), row("P3125", "21673832", "21673832"), row("P1278", "2549001ABCDEF", "2549001ABCDEF")}, ",") + `]}}`
	got, _, err := domainOne(t, "Wikidata", 200, body)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "org=Приклад", "company_info=власник: VEON", "company_info=керівник у різні роки: Олександр Комаров", "company_info=штаб-квартира: Київ",
		"company_info=заснована: 1994-12-01", "company_code=21673832", "lei=2549001ABCDEF")
}
