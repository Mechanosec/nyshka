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

var labels = map[string]string{
	"ip": "IP", "mx": "Пошта (MX)", "ns": "DNS-сервер", "txt": "TXT", "subdomain": "Піддомен",
	"archived_url": "Адреса в архіві", "registered_domain": "Основний домен", "registrar": "Реєстратор",
	"registered": "Зареєстровано", "expires": "Діє до", "domain_status": "Статус домену",
	"network": "Мережа", "owner": "Власник мережі", "country": "Країна", "host": "Хост", "port": "Порт",
	"tag": "Мітка", "org": "Організація", "os": "ОС", "vuln": "Вразливість", "spf": "SPF", "dmarc": "DMARC",
	"name": "Ім'я", "profile": "Профіль", "location": "Місце", "job_title": "Посада", "account": "Акаунт",
	"mail_domain": "Домен пошти", "nick": "Нік", "breach": "Витік", "spam": "Спам", "signed_up": "Пошта зареєстрована", "leaked": "Типи даних у витоках", "infected": "Комп'ютер заражено викрадачем паролів", "line_type": "Тип номера", "phone": "Телефон", "service": "Сервіс", "site_owner": "Власник сайту", "company_code": "Код ЄДРПОУ", "repo": "Репозиторій із комітами", "caa": "Дозволений центр сертифікатів", "abuse": "Скарги на мережу",
	"format": "Формат", "carrier": "Оператор", "mention": "Згадка",
	"related_domain": "Пов'язаний домен", "seen_ip": "IP за сканами", "page_title": "Заголовок сайту", "server": "Сервер",
	"seen_site": "Сайт за сканами", "asn": "Провайдер (AS)", "prefix": "Підмережа", "pgp_key": "Ключ OpenPGP",
	"cross_link": "Зв'язок акаунтів", "refers_to": "Посилається на", "bio": "Опис", "link": "Посилання", "email": "Email", "joined": "Створено", "linked": "Прив'язані входи", "owns_email": "Акаунт цієї пошти", "avatar_hash": "Хеш аватара", "region": "Регіон", "address": "Адреса", "activity": "Діяльність", "phone_name": "Підпис номера", "rating": "Оцінка номера", "review": "Відгук", "last_seen": "Остання активність", "age": "Вік", "company_info": "Про компанію",
	"analytics_id": "ID аналітики", "dns_history": "Історія DNS", "blocklist": "У чорному списку", "cloud": "Хмара", "ssh_key": "Ключ SSH", "audience": "Аудиторія", "lei": "LEI (міжнародний код юрособи)", "wallet": "Гаманець", "ens": "Ім'я ENS", "chain": "Мережа", "balance": "Баланс", "tx_count": "Транзакцій", "received": "Отримано всього", "breach_summary": "Підсумок витоків",
}

var kindNames = map[Kind]string{KindDomain: "домен", KindIP: "IP", KindNick: "нік", KindEmail: "email", KindPhone: "телефон", KindWallet: "гаманець"}

func label(typ string) string {
	if l := labels[typ]; l != "" {
		return l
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
	fmt.Fprintf(&b, "%s (%s)\n", Clean(r.Seed.Value), kindNames[r.Seed.Kind])
	if r.From != nil {
		fmt.Fprintf(&b, "%s\n", origin(r.From))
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
func origin(f *Finding) string {
	var names []string
	for _, e := range f.Evidence {
		names = append(names, e.Source)
	}
	level := "факт"
	if f.Level == Hypothesis {
		level = "гіпотеза"
	}
	s := fmt.Sprintf("Знайдено як: %s, %s [%s].", label(f.Type), level, strings.Join(names, ", "))
	if f.Level == Hypothesis {
		s += " Може стосуватися когось іншого."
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
			fmt.Fprintf(b, "  %s %s  [%s]", pad(label(typ), 18), pad(Clean(f.Value), 30), strings.Join(names, ", "))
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

var reportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"t":     func(lang any, key string) string { l, _ := lang.(string); return tr(l, key) }, // lang may be missing in bare template tests
	"clean": Clean, "label": label, "web": webURL, "pageLink": pageLink, "origin": origin,
	"kind":  func(k Kind) string { return kindNames[k] },
	"badge": func(m string) string { return matchBadges[m] },
	"host": func(link string) string {
		u, err := url.Parse(link)
		if err != nil {
			return link
		}
		return strings.TrimPrefix(u.Hostname(), "www.")
	},
}).Parse(reportHTML))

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
	view["Script"], view["ScriptHash"], view["CSS"] = template.JS(reportJS), reportJSHash, template.CSS(css)
	return reportTmpl.Execute(w, view)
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
var sectionNames = [][2]string{{"wallet", "Гаманець"}, {"person", "Особа й організація"}, {"accounts", "Акаунти"}, {"contacts", "Контакти"},
	{"leaks", "Витоки й репутація"}, {"infra", "Інфраструктура"}, {"mentions", "Згадки"}, {"other", "Інше"}}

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
var summaryTypes = []struct{ title, types string }{{"Імена", "name"}, {"Організації", "site_owner org"}, {"Ніки", "nick"},
	{"Пошти", "email"}, {"Телефони", "phone"}, {"Посилання", "profile link"}}

func summarize(findings []Finding) (out []summaryLine) {
	for _, s := range summaryTypes {
		line := summaryLine{Title: s.title}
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
func friendlyReason(reason string) string {
	var code int
	switch {
	case reason == "тайм-аут":
		return "не відповіло вчасно"
	case reason == "перервано":
		return "перевірку зупинено"
	case reason == ErrNoKey.Error():
		return "потрібен необов'язковий ключ, його можна додати на сторінці «Сервіси»"
	case strings.HasPrefix(reason, "без надійної відповіді сайтів: "):
		return strings.TrimPrefix(reason, "без надійної відповіді сайтів: ") + " сайтів не дали чіткої відповіді; решту перевірено"
	}
	if _, err := fmt.Sscanf(reason, "HTTP %d", &code); err == nil {
		switch {
		case code == 429:
			return "сайт просить зачекати: забагато запитів (HTTP 429)"
		case code == 401 || code == 403:
			return fmt.Sprintf("сайт не пустив (HTTP %d)", code)
		case code >= 500:
			return fmt.Sprintf("сайт тимчасово не працює (HTTP %d)", code)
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
		cards, rest = leadCards(r, prefixes)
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
		group := rowGroup{Label: label(f.Type), Rows: rows, Total: len(rows)}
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
		if sec := byID[n[0]]; sec != nil {
			sec.Title, sec.Total = n[1], sec.Facts+sec.Guesses
			if sec.ID == "accounts" && r.Seed.Kind == KindNick && under == "" {
				sec.Title = "Акаунти: точний нік"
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
	}{{"Не відповіли", "fail", "", nil}, {"Пропущено", "", "", nil}, {"Нічого не знайшли", "", "", nil},
		{"Без ключа", "", "Ці джерела необов'язкові: ключ до них можна додати на сторінці «Сервіси».", nil}}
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
			reason = friendlyReason(s.Reason)
		}
		statuses[i].List = append(statuses[i].List, sourceLine{s.Name, reason})
	}
	return map[string]any{
		"UI": id, "P": "",
		"R": r, "Deeper": deeper, "Facts": facts, "Guesses": len(r.Findings) - facts,
		"Summary": summarize(rest), "Sections": sections,
		"Statuses": statuses, "Found": found, "Failed": len(statuses[0].List),
		"Cards": cards, "Tiles": tiles(r, cards, rest, ""), "Top": r.From == nil, "Under": under,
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
