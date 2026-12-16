package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func ok(body string) Response { return Response{200, []byte(body)} }

func stubRun(t *testing.T, sources []Source, name string, seed Seed, routes map[string]Response) ([]string, []Finding, error) {
	t.Helper()
	return runSource(t, sources, name, &Env{Client: stubClient(t, routes), DNS: fakeDNS{}}, seed)
}

const whoisGov = `% This is the Ukrainian Whois query server #GOV9.

domain:           rada.gov.ua
status:           ok
remark:           Directorate on general services and finance of the Verkhovna Rada of Ukraine
created:          2001-01-01 00:00:00+02
expires:          2027-07-22 05:45:17+03

% Administrative Contacts:
% =======================
organization:     Directorate on general services and finance of the Verkhovna Rada of Ukraine
organization:     Управління справами Верховної Ради України
address:          HRUSHEVSKIY STR. 5 BUILDING
address:          01008 KYIV
phone:            +380.442554279
e-mail:           admin@rada.gov.ua
org-id:           20064120
`

func TestWhoisUA(t *testing.T) {
	got := flat(parseWhoisUA(whoisGov))
	wantList(t, got, "registered=2001-01-01", "expires=2027-07-22",
		"site_owner=Directorate on general services and finance of the Verkhovna Rada of Ukraine",
		"site_owner=Управління справами Верховної Ради України", "address=HRUSHEVSKIY STR. 5 BUILDING, 01008 KYIV",
		"email=admin@rada.gov.ua", "phone=+380442554279", "company_code=20064120")
	// A private domain without a registrant block tells nothing about the owner.
	private := "domain: bob.com.ua\ncreated: 2010-01-01 00:00:00+02\n\n% Administrative Contacts:\norganization: Bob\n"
	wantList(t, flat(parseWhoisUA(private)), "registered=2010-01-01")
	if f := parseWhoisUA("% Registrant:\norganization: not published\n"); len(f) != 0 {
		t.Error(f)
	}
}

func TestGLEIF(t *testing.T) {
	body := `{"data":[{"attributes":{"lei":"8945005WHA3OZKWIGJ69","entity":{"legalName":{"name":"АТ КБ \"ПРИВАТБАНК\""}}}}]}`
	env := &Env{Client: fakeClient(func(*http.Request) (*http.Response, error) { return reply(200, body), nil })}
	f, err := gleif(context.Background(), env, "entity.registeredAs", "14360570", true)
	if err != nil || len(f) != 2 || f[0].Value != "8945005WHA3OZKWIGJ69" || f[1].Value != `АТ КБ "ПРИВАТБАНК"` || f[0].Level != Fact {
		t.Fatal(f, err)
	}
	if f, _ := gleif(context.Background(), env, "fulltext", "Privat", false); f[0].Level != Hypothesis {
		t.Error("a match by name must stay a hypothesis")
	}
}

func TestAnalytics(t *testing.T) {
	got, f, err := stubRun(t, DomainSources("example.com"), "HackerTarget, аналітика", domainSeed, map[string]Response{
		"https://api.hackertarget.com/analyticslookup/?q=example.com": ok("www.example.com\tgtm\tGTM-AB12\nshop.example.com\tgtm\tGTM-AB12"),
		"https://api.hackertarget.com/analyticslookup/?q=GTM-AB12":    ok("www.example.com\tgtm\nother.test\tgtm"),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "analytics_id=GTM-AB12", "related_domain=other.test (GTM-AB12)")
	if f[0].Level != Fact || f[1].Level != Hypothesis { // an agency may put one ID on many clients
		t.Error(f)
	}
	if _, _, err := one(t, DomainSources("example.com"), "HackerTarget, аналітика", domainSeed, 200, "API count exceeded - Increase Quota"); err == nil {
		t.Error("spent limit looks like nothing found")
	}
}

func TestMnemonic(t *testing.T) {
	body := `{"responseCode":200,"count":1,"data":[{"query":"example.com","answer":"93.184.216.34","rrtype":"a","firstSeenTimestamp":1632413437813,"lastSeenTimestamp":1790943263068}]}`
	got, _, err := one(t, DomainSources("example.com"), "Mnemonic PDNS", domainSeed, 200, body)
	wantList(t, got, "dns_history=A 93.184.216.34 (2021-09-23 – 2026-10-02)")
	if err != nil {
		t.Error(err)
	}
	got, _, _ = one(t, IPSources(), "Mnemonic PDNS", ipSeed, 200, body)
	wantList(t, got, "dns_history=A example.com (2021-09-23 – 2026-10-02)")
	if got, _, err := one(t, IPSources(), "Mnemonic PDNS", ipSeed, 404, `{"responseCode":404,"messages":[{"message":"object.not.found"}]}`); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
}

func TestHIBPDomain(t *testing.T) {
	body := `[{"Name":"Example","Title":"Example","BreachDate":"2012-05-05","PwnCount":1000,"DataClasses":["Email addresses","Passwords"],"IsVerified":true}]`
	got, f, err := one(t, DomainSources("example.com"), "HIBP, витоки сайту", domainSeed, 200, body)
	wantList(t, got, "breach=Example (2012-05-05, записів: 1000)", "leaked=Example: Email addresses, Passwords")
	if err != nil || pageLink(f[0]) != "https://haveibeenpwned.com/Breach/Example" {
		t.Error(err, f)
	}
}

func TestBlueskyDomain(t *testing.T) {
	got, f, err := stubRun(t, DomainSources("example.com"), "Bluesky (домен)", domainSeed, map[string]Response{
		"https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle?handle=example.com": ok(`{"did":"did:plc:abc"}`),
		"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=did%3Aplc%3Aabc":       ok(`{"displayName":"Example Inc","description":"We make things"}`),
	})
	wantList(t, got, "account=Bluesky", "name=Example Inc", "bio=We make things")
	if err != nil || f[0].Level != Fact || pageLink(f[0]) != "https://bsky.app/profile/example.com" {
		t.Error(err, f)
	}
	if got, _, err := one(t, DomainSources("example.com"), "Bluesky (домен)", domainSeed, 400, `{"error":"InvalidRequest","message":"Unable to resolve handle"}`); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
}

func TestRapidDNSAndArquivo(t *testing.T) {
	got, _, err := one(t, DomainSources("example.com"), "RapidDNS", domainSeed, 200, `Found 2 subdomains <td>b.example.com</td><td>a.example.com</td><td>evil.test</td><td>a.example.com</td>`)
	wantList(t, got, "subdomain=a.example.com", "subdomain=b.example.com")
	if err != nil {
		t.Error(err)
	}
	body := `{"url": "https://example.com/", "timestamp": "20180720123730"}` + "\n" + `{"url": "https://example.com/", "timestamp": "20190116153354"}` + "\n" + `{"url": "http://old.example.com/a", "timestamp": "20190116153354"}`
	got, f, err := one(t, DomainSources("example.com"), "Arquivo.pt", domainSeed, 200, body)
	wantList(t, got, "subdomain=old.example.com", "archived_url=https://example.com/", "archived_url=http://old.example.com/a")
	if err != nil || f[1].Evidence[0].URL != "https://arquivo.pt/wayback/20180720123730/https://example.com/" {
		t.Error(err, f)
	}
}

func TestSharedDNS(t *testing.T) {
	env := &Env{Client: stubClient(t, map[string]Response{
		"https://api.hackertarget.com/findshareddns/?q=ns1.example.net": ok("example.com\nexample.org\nshop.example.com"),
	}), DNS: fakeDNS{ns: []*net.NS{{Host: "ns1.example.net."}, {Host: "ns.cloudflare.com."}}}}
	got, _, err := runSource(t, DomainSources("example.com"), "HackerTarget, спільні DNS", env, domainSeed)
	wantList(t, got, "related_domain=example.org (ns1.example.net)")
	if err != nil {
		t.Error(err)
	}
}

func TestIPLists(t *testing.T) {
	routes := map[string]Response{
		"https://www.spamhaus.org/drop/drop_v4.json":                                              ok(`{"cidr":"1.1.0.0/16","sblid":"SBL1","rir":"apnic"}` + "\n" + `{"type":"metadata","timestamp":1}`),
		"https://feodotracker.abuse.ch/downloads/ipblocklist.json":                                ok(`[{"ip_address":"1.1.1.1","malware":"Emotet","status":"offline","last_online":"2026-03-07"}]`),
		"https://ip-ranges.amazonaws.com/ip-ranges.json":                                          ok(`{"prefixes":[{"ip_prefix":"1.1.1.0/24","region":"eu-west-1","service":"AMAZON"},{"ip_prefix":"1.1.1.0/24","region":"eu-west-1","service":"EC2"}],"ipv6_prefixes":[]}`),
		"https://www.cloudflare.com/ips-v4":                                                       ok("1.1.0.0/20\n"),
		"https://stat.ripe.net/data/network-info/data.json?sourceapp=nyshka&resource=1.1.1.1":     ok(`{"data":{"asns":["13335"],"prefix":"1.1.1.0/24"}}`),
		"https://www.peeringdb.com/api/net?asn=13335":                                             ok(`{"data":[{"id":4224,"name":"Cloudflare","website":"https://www.cloudflare.com","info_type":"Content"}]}`),
		"https://stat.ripe.net/data/maxmind-geo-lite/data.json?sourceapp=nyshka&resource=1.1.1.1": ok(`{"data":{"located_resources":[{"locations":[{"country":"AU","city":"Sydney"},{"country":"?","city":""}]}]}}`),
	}
	for name, want := range map[string][]string{
		"Spamhaus DROP":        {"blocklist=Spamhaus DROP: 1.1.0.0/16 (SBL1)"},
		"Feodo Tracker":        {"blocklist=Feodo Tracker: Emotet, offline, остання активність 2026-03-07"},
		"Хмари":                {"cloud=AWS eu-west-1 (AMAZON, EC2)", "cloud=Cloudflare"},
		"PeeringDB":            {"org=Cloudflare", "link=https://www.cloudflare.com", "tag=PeeringDB: Content"},
		"RIPEstat, геолокація": {"location=Sydney, AU"},
	} {
		got, _, err := stubRun(t, IPSources(), name, ipSeed, routes)
		if err != nil {
			t.Error(name, err)
		}
		wantList(t, got, want...)
	}
	env := &Env{DNS: fakeDNS{ip: []netip.Addr{netip.MustParseAddr("127.0.0.2")}}}
	got, _, err := runSource(t, IPSources(), "Списки спаму", env, ipSeed)
	wantList(t, got, "blocklist=SpamCop", "blocklist=DroneBL")
	// 127.255.255.x is a refusal of the list, not a listing.
	env.DNS = fakeDNS{ip: []netip.Addr{netip.MustParseAddr("127.255.255.254")}}
	if got, _, _ := runSource(t, IPSources(), "Списки спаму", env, ipSeed); len(got) != 0 || err != nil {
		t.Error(got, err)
	}
}

func TestListCache(t *testing.T) {
	n := 0
	c := fakeClient(func(*http.Request) (*http.Response, error) { n++; return reply(200, "x"), nil })
	for range 2 {
		c.GetList(context.Background(), "https://a.test/list")
	}
	if n != 1 {
		t.Error(n, "downloads")
	}
}

func TestGitHubKeys(t *testing.T) {
	uid := "Bob Stone <bob@example.com>"
	packet := append([]byte{0xC0 | 13, byte(len(uid))}, uid...)
	armored := "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: x\n\n" + base64.StdEncoding.EncodeToString(packet) + "\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n"
	got, f, err := stubRun(t, builtInSources(Seed{KindNick, "bob"}), "GitHub, ключі", Seed{KindNick, "bob"}, map[string]Response{
		"https://github.com/bob.keys": ok("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"),
		"https://github.com/bob.gpg":  ok(armored),
	})
	wantList(t, got, "ssh_key=SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU (ssh-ed25519)", "name=Bob Stone", "email=bob@example.com")
	if err != nil || f[0].Level != Hypothesis {
		t.Error(err)
	}
	if uids := gpgUserIDs([]byte("garbage")); len(uids) != 0 {
		t.Error(uids)
	}
}

func TestPostSitesAndVerifiedLinks(t *testing.T) {
	leet := site(t, "LeetCode")
	env := &Env{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		var b bytes.Buffer
		b.ReadFrom(r.Body)
		if r.Method != "POST" || !strings.Contains(b.String(), `"u":"bob"`) {
			t.Error(r.Method, b.String())
		}
		return reply(200, `{"data":{"matchedUser":{"username":"bob","profile":{"realName":"Bob Stone","countryName":"Ukraine","websites":["https://bob.dev"],"aboutMe":""}}}}`), nil
	})}
	found, details, err := leet.lookup(context.Background(), env, "bob")
	if err != nil || !found {
		t.Fatal(found, err)
	}
	wantList(t, flat(details), "name=Bob Stone", "country=Ukraine", "link=https://bob.dev")

	masto := site(t, "Mastodon.social")
	body := `{"acct":"bob","fields":[{"value":"<a href=\"https://bob.dev\" rel=\"me\">bob.dev</a>","verified_at":"2024-01-01T00:00:00Z"},{"value":"<a href=\"https://x.com/bob\">x</a>","verified_at":null}]}`
	f := masto.extract([]byte(body), "bob")
	i := slices.IndexFunc(f, func(f Finding) bool { return f.Type == "cross_link" })
	if i < 0 || f[i].Value != "Mastodon.social ↔ https://bob.dev" || f[i].Level != Fact || strings.Count(strings.Join(flat(f), " "), "cross_link") != 1 {
		t.Error(flat(f))
	}
	for _, name := range []string{"Roblox", "Minecraft"} { // children and strict limits: only on request
		if slices.ContainsFunc(NickSources(), func(s Source) bool { return s.Name == name }) ||
			!slices.ContainsFunc(extendedSources(Seed{KindNick, "bob"}), func(s Source) bool { return s.Name == name }) {
			t.Error(name, "is not behind the extended flag")
		}
	}
}

func TestEmailAndPhoneSources(t *testing.T) {
	got, f, err := one(t, EmailSources(), "mail-archive", mailSeed, 200, `48 matches <a href="/dri-devel@lists.freedesktop.org/msg73179.html">x</a><a href="/dri-devel@lists.freedesktop.org/msg1.html">y</a><a href="/users@lists.fedoraproject.org/msg75344.html">z</a>`)
	wantList(t, got, "mention=48 листів у публічних розсилках", "mention=dri-devel@lists.freedesktop.org", "mention=users@lists.fedoraproject.org")
	if err != nil || f[0].Level != Hypothesis {
		t.Error(err)
	}
	if got, _, err := one(t, EmailSources(), "mail-archive", mailSeed, 200, "No matches were found for"); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	got, _, err = one(t, EmailSources(), "ORCID", mailSeed, 200, `{"expanded-result":[{"orcid-id":"0000-0001","given-names":"Bob","family-names":"Stone","institution-name":["Example University"]}],"num-found":1}`)
	wantList(t, got, "account=ORCID", "name=Bob Stone", "org=Example University")
	if err != nil {
		t.Error(err)
	}
	got, _, err = one(t, phoneSourcesFor(phoneSeed), "ShouldIAnswer", phoneSeed, 200, "Положительных оценок: 8 из 9, 1 отрицательная.")
	wantList(t, got, "rating=ShouldIAnswer: 8 позитивних оцінок із 9")
	if err != nil {
		t.Error(err)
	}
	if got, _, err := one(t, phoneSourcesFor(phoneSeed), "ShouldIAnswer", phoneSeed, 200, "Оценок пока нет."); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	if slices.ContainsFunc(phoneSourcesFor(Seed{KindPhone, "+14155550100"}), func(s Source) bool { return s.Name == "ShouldIAnswer" }) {
		t.Error("the Ukrainian page is asked for a foreign number")
	}
}

func flat(f []Finding) (out []string) {
	for _, x := range f {
		out = append(out, x.Type+"="+x.Value)
	}
	return out
}

func TestSimilarNicks(t *testing.T) {
	seed := Seed{KindNick, "Bob_Stone"}
	got, f, err := stubRun(t, builtInSources(seed), "Схожі ніки", seed, map[string]Response{
		"https://api.github.com/search/users?per_page=100&q=bobstone+in%3Alogin":                     ok(`{"items":[{"login":"bob_stone","html_url":"https://github.com/bob_stone"},{"login":"BobStone99","html_url":"https://github.com/BobStone99"},{"login":"bobstonefan","html_url":"https://github.com/bobstonefan"}]}`),
		"https://public.api.bsky.app/xrpc/app.bsky.actor.searchActorsTypeahead?limit=100&q=bobstone": ok(`{"actors":[{"handle":"bob.stone.bsky.social"},{"handle":"bobstone99.bsky.social"},{"handle":"bobstone.dev"}]}`),
		"https://mastodon.social/api/v2/search?type=accounts&limit=40&q=bobstone":                    ok(`{"accounts":[{"acct":"bob-stone@example.social","username":"bob-stone","url":"https://example.social/@bob-stone"}]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	// The same nick in another spelling, with a number, or on its own domain; never a longer word.
	wantList(t, got, "nick=BobStone99", "nick=bob.stone", "nick=bobstone99", "nick=bobstone", "nick=bob-stone")
	if f[0].Level != Hypothesis || pageLink(f[0]) != "https://github.com/BobStone99" {
		t.Error(f[0])
	}
	if baseNick("Te.st_123") != "test" || baseNick("123") != "123" {
		t.Error(baseNick("Te.st_123"), baseNick("123"))
	}
}

func TestLeakCheckPhone(t *testing.T) {
	got, _, err := stubRun(t, phoneSourcesFor(phoneSeed), "LeakCheck", phoneSeed, map[string]Response{
		"https://leakcheck.io/api/public?check=380445550100": ok(`{"success":true,"found":2,"fields":["phone","city"],"sources":[{"name":"Questel.com","date":"2026-07"}]}`),
		"https://api.xposedornot.com/v1/breaches":            ok(`{"exposedBreaches":[]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "breach=Questel.com (2026-07)", "leaked=phone, city")
}

func TestTelegramPosts(t *testing.T) {
	seed := Seed{KindNick, "bob_stone"}
	post := func(link, text string) string {
		return `<li class="search-result"><p class="search-result-descr"><a href="` + link + `" target="_blank"> ` + text + ` </a></p></li>`
	}
	page := `<p class="is-size-6"> 3 results </p><ul class="search-results">` +
		post("https://t.me/chat_ua/15", "Пишіть @<em>bob_stone</em> щодо обміну") +
		post("https://t.me/news/7", "bob stones fell down the hill") + // a fuzzy match, not the nick
		post("https://evil.test/1", "@bob_stone") + `</ul>`
	got, f, err := stubRun(t, builtInSources(seed), "Telegram, пости", seed, map[string]Response{
		"https://lyzem.com/search?f=messages&per-page=50&q=bob_stone": ok(page),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "mention=t.me/chat_ua/15: Пишіть @bob_stone щодо обміну")
	if f[0].Level != Hypothesis || pageLink(f[0]) != "https://t.me/chat_ua/15" {
		t.Error(f[0])
	}
	if got, _, err := one(t, builtInSources(seed), "Telegram, пости", seed, 200, `<p class="is-size-6"> 0 results </p>`); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	if _, _, err := one(t, builtInSources(seed), "Telegram, пости", seed, 200, `<html>changed</html>`); err == nil {
		t.Error("a changed page looks like nothing found")
	}
}
