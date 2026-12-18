package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const maxPerType = 20 // terminal only; files always hold everything

// labels name the types of findings: {Ukrainian, English}.
var labels = map[string][2]string{
	"ip": {"IP", "IP"}, "mx": {"Пошта (MX)", "Mail (MX)"}, "ns": {"DNS-сервер", "DNS server"}, "txt": {"TXT", "TXT"}, "subdomain": {"Піддомен", "Subdomain"},
	"archived_url": {"Адреса в архіві", "Archived address"}, "registered_domain": {"Основний домен", "Registered domain"}, "registrar": {"Реєстратор", "Registrar"},
	"registered": {"Зареєстровано", "Registered"}, "expires": {"Діє до", "Expires"}, "domain_status": {"Статус домену", "Domain status"},
	"network": {"Мережа", "Network"}, "owner": {"Власник мережі", "Network owner"}, "country": {"Країна", "Country"}, "host": {"Хост", "Host"}, "port": {"Порт", "Port"},
	"tag": {"Мітка", "Tag"}, "org": {"Організація", "Organization"}, "os": {"ОС", "OS"}, "vuln": {"Вразливість", "Vulnerability"}, "spf": {"SPF", "SPF"}, "dmarc": {"DMARC", "DMARC"},
	"name": {"Ім'я", "Name"}, "profile": {"Профіль", "Profile"}, "location": {"Місце", "Location"}, "job_title": {"Посада", "Job title"}, "account": {"Акаунт", "Account"},
	"mail_domain": {"Домен пошти", "Mail domain"}, "nick": {"Нік", "Nick"}, "breach": {"Витік", "Breach"}, "spam": {"Спам", "Spam"}, "signed_up": {"Пошта зареєстрована", "Email signed up"},
	"leaked": {"Типи даних у витоках", "Data types in leaks"}, "infected": {"Комп'ютер заражено викрадачем паролів", "Computer infected by a password stealer"}, "line_type": {"Тип номера", "Line type"},
	"phone": {"Телефон", "Phone"}, "service": {"Сервіс", "Service"}, "site_owner": {"Власник сайту", "Site owner"}, "company_code": {"Код ЄДРПОУ", "EDRPOU code"},
	"repo": {"Репозиторій із комітами", "Repository with commits"}, "caa": {"Дозволений центр сертифікатів", "Allowed certificate authority"}, "abuse": {"Скарги на мережу", "Network abuse contact"},
	"format": {"Формат", "Format"}, "carrier": {"Оператор", "Carrier"}, "mention": {"Згадка", "Mention"},
	"related_domain": {"Пов'язаний домен", "Related domain"}, "seen_ip": {"IP за сканами", "IP seen by scans"}, "page_title": {"Заголовок сайту", "Page title"}, "server": {"Сервер", "Server"},
	"seen_site": {"Сайт за сканами", "Site seen by scans"}, "asn": {"Провайдер (AS)", "Provider (AS)"}, "prefix": {"Підмережа", "Prefix"}, "pgp_key": {"Ключ OpenPGP", "OpenPGP key"},
	"cross_link": {"Зв'язок акаунтів", "Account link"}, "refers_to": {"Посилається на", "Refers to"}, "bio": {"Опис", "Bio"}, "link": {"Посилання", "Link"}, "email": {"Email", "Email"},
	"joined": {"Створено", "Joined"}, "linked": {"Прив'язані входи", "Linked logins"}, "owns_email": {"Акаунт цієї пошти", "Account of this email"}, "avatar_hash": {"Хеш аватара", "Avatar hash"},
	"region": {"Регіон", "Region"}, "address": {"Адреса", "Address"}, "activity": {"Діяльність", "Activity"}, "phone_name": {"Підпис номера", "Number caption"},
	"rating": {"Оцінка номера", "Number rating"}, "review": {"Відгук", "Review"}, "last_seen": {"Остання активність", "Last seen"}, "age": {"Вік", "Age"}, "company_info": {"Про компанію", "About the company"},
	"analytics_id": {"ID аналітики", "Analytics ID"}, "dns_history": {"Історія DNS", "DNS history"}, "blocklist": {"У чорному списку", "Blocklisted"}, "cloud": {"Хмара", "Cloud"},
	"ssh_key": {"Ключ SSH", "SSH key"}, "audience": {"Аудиторія", "Audience"}, "lei": {"LEI (міжнародний код юрособи)", "LEI (legal entity identifier)"}, "wallet": {"Гаманець", "Wallet"},
	"ens": {"Ім'я ENS", "ENS name"}, "chain": {"Мережа", "Chain"}, "balance": {"Баланс", "Balance"}, "tx_count": {"Транзакцій", "Transactions"}, "received": {"Отримано всього", "Received in total"},
	"breach_summary": {"Підсумок витоків", "Breach summary"},
}

func kindName(lang string, k Kind) string {
	if k == "" {
		return ""
	}
	return tr(lang, "kind."+string(k))
}

func label(lang, typ string) string {
	if l, ok := labels[typ]; ok {
		return pick(lang, l)
	}
	return Clean(typ)
}

// Clean makes untrusted text safe to print: no escape codes, no invisible direction marks.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
}

// webURL returns a cleaned link, or "" unless it is plain http(s).
func webURL(s string) string {
	s = Clean(s)
	if u, err := url.Parse(s); err != nil || u.Scheme != "http" && u.Scheme != "https" {
		return ""
	}
	return s
}

func byLevel(r Report, l Level) (out []Finding) {
	for _, f := range r.Findings {
		if f.Level == l {
			out = append(out, f)
		}
	}
	return out
}

func byStatus(r Report, s Status) (out []SourceResult) {
	for _, x := range r.Sources {
		if x.Status == s {
			out = append(out, x)
		}
	}
	return out
}

func pad(s string, n int) string {
	return s + strings.Repeat(" ", max(0, n-utf8.RuneCountInString(s)))
}

func RenderText(w io.Writer, r Report) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s (%s)\n", Clean(r.Seed.Value), kindName("uk", r.Seed.Kind))
	if r.From != nil {
		fmt.Fprintf(&b, "%s\n", origin("uk", r.From))
	}
	textFindings(&b, "ФАКТИ", byLevel(r, Fact), false)
	textFindings(&b, "ГІПОТЕЗИ", byLevel(r, Hypothesis), true)
	for _, block := range []struct {
		title  string
		status Status
	}{{"НЕ ВДАЛОСЯ ПЕРЕВІРИТИ", Failed}, {"ПРОПУЩЕНО", Skipped}} {
		if list := byStatus(r, block.status); len(list) > 0 {
			fmt.Fprintf(&b, "\n%s\n", block.title)
			for _, s := range list {
				fmt.Fprintf(&b, "  %s %s\n", pad(s.Name, 18), Clean(s.Reason))
			}
		}
	}
	if list := byStatus(r, Empty); len(list) > 0 {
		var names []string
		for _, s := range list {
			if s.Reason != "" {
				s.Name += " (" + Clean(s.Reason) + ")"
			}
			names = append(names, s.Name)
		}
		fmt.Fprintf(&b, "\nНІЧОГО НЕ ЗНАЙДЕНО\n  %s\n", strings.Join(names, ", "))
	}
	if len(r.Next) > 0 {
		b.WriteString("\nДАЛІ\n")
		for _, n := range r.Next {
			fmt.Fprintf(&b, "  %s\n", Clean(n))
		}
	}
	if _, err := w.Write(b.Bytes()); err != nil {
		return err
	}
	for _, d := range r.Deeper {
		if _, err := fmt.Fprintf(w, "\n%s\n\n", strings.Repeat("─", 60)); err != nil {
			return err
		}
		if err := RenderText(w, d); err != nil {
			return err
		}
	}
	return nil
}

// origin explains why a nested report exists and how sure its link to the first seed is.
func origin(lang string, f *Finding) string {
	var names []string
	for _, e := range f.Evidence {
		names = append(names, e.Source)
	}
	level := tr(lang, "lvl.fact")
	if f.Level == Hypothesis {
		level = tr(lang, "lvl.guess")
	}
	s := fmt.Sprintf(tr(lang, "o.foundAs"), label(lang, f.Type), level, strings.Join(names, ", "))
	if f.Level == Hypothesis {
		s += tr(lang, "o.maybe")
	}
	return s
}

func textFindings(b *bytes.Buffer, title string, list []Finding, links bool) {
	fmt.Fprintf(b, "\n%s\n", title)
	if len(list) == 0 {
		b.WriteString("  (немає)\n")
	}
	var order []string
	groups := map[string][]Finding{}
	for _, f := range list {
		if groups[f.Type] == nil {
			order = append(order, f.Type)
		}
		groups[f.Type] = append(groups[f.Type], f)
	}
	for _, typ := range order {
		group := groups[typ]
		for _, f := range group[:min(len(group), maxPerType)] {
			var names []string
			link := ""
			for _, e := range f.Evidence {
				names = append(names, e.Source)
				if link == "" {
					link = webURL(e.URL)
				}
			}
			fmt.Fprintf(b, "  %s %s  [%s]", pad(label("uk", typ), 18), pad(Clean(f.Value), 30), strings.Join(names, ", "))
			if link != "" && (links || typ == "account") {
				b.WriteString("  " + link)
			}
			b.WriteString("\n")
		}
		if extra := len(group) - maxPerType; extra > 0 {
			fmt.Fprintf(b, "  %s ще %d, дивись -o або --json\n", pad("", 18), extra)
		}
	}
}

func RenderJSON(w io.Writer, r Report) error {
	// Scripts should always get lists, never null.
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	if r.Sources == nil {
		r.Sources = []SourceResult{}
	}
	if r.Next == nil {
		r.Next = []string{}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return err
	}
	_, err := io.WriteString(w, escapeControls(b.String()))
	return err
}

// escapeControls writes invisible characters that encoding/json leaves raw as \\u escapes,
// so the data is intact but printing it cannot drive the terminal.
func escapeControls(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r != '\n' && unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			for _, u := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&b, "\\u%04x", u)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

//go:embed report.html.tmpl
var reportHTML string

//go:embed style.css
var reportCSS string

//go:embed report.js
var reportJS string

// reportJSHash lets the report's Content-Security-Policy run our script and nothing else.
var reportJSHash = func() string {
	sum := sha256.Sum256([]byte(reportJS))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}()

// pageLink returns the address of a found page: for these types it is the finding itself.
func pageLink(f Finding) string {
	switch {
	case f.Type == "link" || f.Type == "profile":
		return webURL(f.Value)
	case slices.Contains([]string{"account", "mention", "signed_up", "repo", "nick"}, f.Type) && len(f.Evidence) > 0:
		return webURL(f.Evidence[0].URL)
	case f.Type == "company_code": // the public register card
		return "https://opendatabot.ua/c/" + url.PathEscape(f.Value)
	case f.Type == "breach": // a home page of a leak service explains nothing
		for _, e := range f.Evidence {
			if strings.Contains(strings.ToLower(e.URL), "/breach/") {
				return webURL(e.URL)
			}
		}
	}
	return ""
}

// langFuncs give templates the words of one language: shared parts like rows have no .Lang.
func langFuncs(lang string) template.FuncMap {
	return template.FuncMap{
		"w":      func(key string) template.HTML { return template.HTML(tr(lang, key)) }, // words are ours, never data
		"wf":     func(key string, args ...any) string { return fmt.Sprintf(tr(lang, key), args...) },
		"pick":   func(w [2]string) string { return pick(lang, w) },
		"label":  func(typ string) string { return label(lang, typ) },
		"kind":   func(k Kind) string { return kindName(lang, k) },
		"origin": func(f *Finding) string { return origin(lang, f) },
		"badge": func(m string) string {
			if _, ok := words["m."+m]; !ok {
				return ""
			}
			return tr(lang, "m."+m)
		},
	}
}

var reportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"t":     func(lang any, key string) string { l, _ := lang.(string); return tr(l, key) }, // lang may be missing in bare template tests
	"clean": Clean, "web": webURL, "pageLink": pageLink,
	"host": func(link string) string {
		u, err := url.Parse(link)
		if err != nil {
			return link
		}
		return strings.TrimPrefix(u.Hostname(), "www.")
	},
}).Funcs(langFuncs("uk")).Parse(reportHTML))

// inLangs makes a copy of t that speaks English; the original stays Ukrainian.
func inLangs(t *template.Template) map[string]*template.Template {
	return map[string]*template.Template{"uk": t, "en": template.Must(t.Clone()).Funcs(langFuncs("en"))}
}

var reportTmpls = inLangs(reportTmpl)

// reportJSEN is the report script in English; the saved file keeps the Ukrainian one.
var reportJSEN, reportJSENHash = func() (string, string) {
	var pairs []string
	for _, k := range []string{"r.other", "p.restore", "r.markedSame", "r.markedOther", "r.shown"} {
		pairs = append(pairs, tr("uk", k), tr("en", k))
	}
	js := strings.NewReplacer(pairs...).Replace(reportJS)
	sum := sha256.Sum256([]byte(js))
	return js, "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}()

func RenderHTML(w io.Writer, r Report) error { return renderHTML(w, r, "", nil) }

// uiExtra is what the web interface knows beyond the report: the language and the project with its leads.
type uiExtra struct {
	Lang    string
	Project *Project
	Leads   []leadState
}

// renderHTML adds navigation and the leads panel when the report is shown in the web interface under this ID.
func renderHTML(w io.Writer, r Report, id string, ui *uiExtra) error {
	if id != "" && ui == nil {
		ui = &uiExtra{}
	}
	lang := "uk"
	if ui != nil && ui.Lang == "en" {
		lang = "en"
	}
	view := htmlView(r, id, lang)
	view["Lang"] = lang // the export is always Ukrainian
	css := reportCSS
	if id != "" {
		view["Page"], view["Back"], view["Extra"] = "report", "/report/"+id, ui
		view["Cards"] = nil // the leads panel replaces the cards
		lead := &view["Tiles"].([]tile)[1]
		lead.N, lead.Note = len(ui.Leads), tr(lang, "r.tile")
		css += uiCSS
	}
	js, hash := reportJS, reportJSHash
	if lang == "en" {
		js, hash = reportJSEN, reportJSENHash
	}
	view["Script"], view["ScriptHash"], view["CSS"] = template.JS(js), hash, template.CSS(css)
	return reportTmpls[lang].Execute(w, view)
}

// tableRow is a finding with a seed that the interface can dig in one click.
type tableRow struct {
	Finding
	Dig        *rowDig
	Match, Svc string // see matchOf; the sources, joined by "|"
}

// rowDig is the form that digs a row's value from report From.
type rowDig struct{ From, Key, Lang string }

// sectionNames order the report by meaning; a type not listed here goes to "other".
// Their titles are the words "sec.<name>".
var sectionNames = []string{"wallet", "person", "accounts", "contacts", "leaks", "infra", "mentions", "other"}

var sectionOfType = map[string]string{}

func init() {
	for section, types := range map[string]string{
		"person":   "name nick age job_title org site_owner company_info company_code lei address activity",
		"accounts": "account profile repo signed_up cross_link refers_to link bio joined last_seen audience linked owns_email",
		"contacts": "email phone pgp_key ssh_key mail_domain carrier line_type format phone_name rating review",
		"leaks":    "breach_summary breach leaked infected spam blocklist",
		"infra": `ip mx ns txt subdomain registered_domain registrar registered expires domain_status network owner host port tag os
			vuln spf dmarc caa abuse related_domain seen_ip page_title server seen_site asn prefix service
			analytics_id dns_history cloud`,
		"mentions": "mention archived_url",
		"wallet":   "chain wallet ens balance received tx_count",
	} {
		for _, t := range strings.Fields(types) {
			sectionOfType[t] = section
		}
	}
}

// sectionOf places a finding; a place belongs to the network for an IP or a site, to the person otherwise.
func sectionOf(seed Kind, typ string) string {
	switch {
	case seed == KindWallet && slices.Contains([]string{"tag", "joined", "last_seen"}, typ):
		return "wallet"
	case sectionOfType[typ] != "":
		return sectionOfType[typ]
	case !slices.Contains([]string{"country", "location", "region"}, typ):
		return "other"
	case seed == KindIP || seed == KindDomain:
		return "infra"
	case seed == KindPhone:
		return "contacts"
	}
	return "person"
}

const bigGroup = 20 // more rows of one type fold into their own closed list

type rowGroup struct {
	Label        string
	Rows         []tableRow
	Facts, Total int
}

type reportSection struct {
	Services              []serviceCount // mentions: a filter by source
	ID, Title             string
	Facts, Guesses, Total int
	Chips                 []tableRow // accounts: one link each
	Rows                  []tableRow
	Big                   []rowGroup
}

type summaryItem struct {
	Value, Link string
	Fact        bool
}

type summaryLine struct {
	Title string
	Items []summaryItem
	More  int
}

// summaryTypes are the identifiers worth seeing first, in this order.
var summaryTypes = []struct{ title, types string }{{"sum.names", "name"}, {"sum.orgs", "site_owner org"}, {"sum.nicks", "nick"},
	{"sum.emails", "email"}, {"sum.phones", "phone"}, {"sum.links", "profile link"}}

func summarize(lang string, findings []Finding) (out []summaryLine) {
	for _, s := range summaryTypes {
		line := summaryLine{Title: tr(lang, s.title)}
		seen := map[string]int{}
		for _, f := range findings {
			if !slices.Contains(strings.Fields(s.types), f.Type) {
				continue
			}
			key := strings.ToLower(f.Value)
			if i, ok := seen[key]; ok {
				line.Items[i].Fact = line.Items[i].Fact || f.Level == Fact
				continue
			}
			seen[key] = len(line.Items)
			line.Items = append(line.Items, summaryItem{f.Value, pageLink(f), f.Level == Fact})
		}
		slices.SortStableFunc(line.Items, func(a, b summaryItem) int { return boolOrder(a.Fact, b.Fact) })
		if len(line.Items) > 8 {
			line.Items, line.More = line.Items[:8], len(line.Items)-8
		}
		if len(line.Items) > 0 {
			out = append(out, line)
		}
	}
	return out
}

// boolOrder puts true first.
func boolOrder(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// friendlyReason says in plain words why a source gave nothing.
// The reasons are saved in Ukrainian, so they are matched in Ukrainian.
func friendlyReason(lang, reason string) string {
	var code int
	switch {
	case reason == "тайм-аут":
		return tr(lang, "fr.timeout")
	case reason == "перервано":
		return tr(lang, "fr.stopped")
	case reason == ErrNoKey.Error():
		return tr(lang, "fr.noKey")
	case reason == errRobot.Error():
		return tr(lang, "fr.robot")
	case strings.HasPrefix(reason, noPageSays):
		return tr(lang, "fr.noPage") + strings.TrimPrefix(reason, noPageSays)
	case strings.HasPrefix(reason, "без надійної відповіді сайтів: "):
		return fmt.Sprintf(tr(lang, "fr.unsure"), strings.TrimPrefix(reason, "без надійної відповіді сайтів: "))
	}
	if _, err := fmt.Sscanf(reason, "HTTP %d", &code); err == nil {
		switch {
		case code == 429:
			return tr(lang, "fr.429")
		case code == 401 || code == 403:
			return fmt.Sprintf(tr(lang, "fr.denied"), code)
		case code >= 500:
			return fmt.Sprintf(tr(lang, "fr.down"), code)
		}
	}
	return Clean(reason)
}

type sourceLine struct{ Name, Reason string }

func htmlView(r Report, id, lang string) map[string]any {
	var deeper []map[string]any
	var prefixes []string
	for i, d := range r.Deeper {
		v := htmlView(d, "", lang) // its rows are not leads of report id
		v["P"] = fmt.Sprintf("d%d-", i+1)
		v["Key"], v["Match"] = leadKey(d.Seed), underOf(d)
		prefixes = append(prefixes, v["P"].(string))
		deeper = append(deeper, v)
	}
	under := underOf(r)
	cards, rest := []leadCard(nil), r.Findings
	if under == "" { // cards belong to the top of the report only
		cards, rest = leadCards(lang, r, prefixes)
	}
	checks := map[string]Seed{}
	for _, l := range NextSeeds(r.Seed, r.Findings) {
		checks[l.From.Type+" "+l.From.Value] = l.Seed
	}
	// Facts first, then rows of one type together, in the order the types were found.
	findings := slices.Clone(rest)
	typeOrder := map[string]int{}
	for _, f := range findings {
		if _, ok := typeOrder[f.Type]; !ok {
			typeOrder[f.Type] = len(typeOrder)
		}
	}
	slices.SortStableFunc(findings, func(a, b Finding) int {
		if a.Type != b.Type {
			return typeOrder[a.Type] - typeOrder[b.Type]
		}
		return boolOrder(a.Level == Fact, b.Level == Fact)
	})
	byID := map[string]*reportSection{}
	byType := map[string][]tableRow{}
	facts := 0
	for _, f := range findings {
		row := tableRow{Finding: f, Match: matchOf(f, under), Svc: sourcesOf(f)}
		if s, ok := checks[f.Type+" "+f.Value]; ok && id != "" { // a saved file has no server
			row.Dig = &rowDig{id, leadKey(s), lang}
		}
		byType[f.Type] = append(byType[f.Type], row)
		if f.Level == Fact {
			facts++
		}
	}
	for _, f := range findings {
		rows := byType[f.Type]
		if rows == nil {
			continue
		}
		delete(byType, f.Type)
		key := sectionOf(r.Seed.Kind, f.Type)
		sec := byID[key]
		if sec == nil {
			sec = &reportSection{ID: key}
			byID[key] = sec
		}
		group := rowGroup{Label: label(lang, f.Type), Rows: rows, Total: len(rows)}
		for _, row := range rows {
			if row.Level == Fact {
				group.Facts++
			}
		}
		sec.Facts += group.Facts
		sec.Guesses += group.Total - group.Facts
		switch {
		case f.Type == "account" && slices.ContainsFunc(rows, func(r tableRow) bool { return pageLink(r.Finding) != "" }):
			sec.Chips = rows
		case len(rows) > bigGroup:
			sec.Big = append(sec.Big, group)
		default:
			sec.Rows = append(sec.Rows, rows...)
		}
	}
	var sections []*reportSection
	for _, n := range sectionNames {
		if sec := byID[n]; sec != nil {
			sec.Title, sec.Total = tr(lang, "sec."+n), sec.Facts+sec.Guesses
			if sec.ID == "accounts" && r.Seed.Kind == KindNick && under == "" {
				sec.Title = tr(lang, "sec.exact")
			}
			if sec.ID == "mentions" {
				all := slices.Clone(sec.Rows)
				for _, g := range sec.Big {
					all = append(all, g.Rows...)
				}
				if s := serviceCounts(all); len(s) > 1 {
					sec.Services = s
				}
			}
			sections = append(sections, sec)
		}
	}
	statuses := []struct {
		Title, Class, Note string
		List               []sourceLine
	}{{tr(lang, "st.failed"), "fail", "", nil}, {tr(lang, "st.skipped"), "", "", nil}, {tr(lang, "st.empty"), "", "", nil},
		{tr(lang, "st.noKey"), "", tr(lang, "st.noKeyNote"), nil}}
	found := 0
	for _, s := range r.Sources {
		i := slices.Index([]Status{Failed, Skipped, Empty}, s.Status)
		if i < 0 {
			found++
			continue
		}
		if s.Status == Skipped && s.Reason == ErrNoKey.Error() {
			i = 3
		}
		reason := ""
		if s.Reason != "" && i != 3 {
			reason = friendlyReason(lang, s.Reason)
		}
		statuses[i].List = append(statuses[i].List, sourceLine{s.Name, reason})
	}
	return map[string]any{
		"UI": id, "P": "",
		"R": r, "Deeper": deeper, "Facts": facts, "Guesses": len(r.Findings) - facts,
		"Summary": summarize(lang, rest), "Sections": sections,
		"Statuses": statuses, "Found": found, "Failed": len(statuses[0].List),
		"Cards": cards, "Tiles": tiles(lang, r, cards, rest, ""), "Top": r.From == nil, "Under": under,
		"Key": leadKey(r.Seed) + "@" + r.StartedAt.UTC().Format("20060102T150405"),
	}
}

// WriteReport saves an owner-only HTML file and refuses to replace an existing one.
func WriteReport(path string, r Report) error {
	var b bytes.Buffer
	if err := RenderHTML(&b, r); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b.Bytes())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}
