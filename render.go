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
	"cross_link": "Зв'язок акаунтів", "refers_to": "Посилається на", "bio": "Опис", "link": "Посилання", "email": "Email", "joined": "Створено", "region": "Регіон", "address": "Адреса", "activity": "Діяльність", "phone_name": "Підпис номера", "rating": "Оцінка номера", "review": "Відгук", "last_seen": "Остання активність",
}

var kindNames = map[Kind]string{KindDomain: "домен", KindIP: "IP", KindNick: "нік", KindEmail: "email", KindPhone: "телефон"}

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
	case slices.Contains([]string{"account", "mention", "signed_up", "repo"}, f.Type) && len(f.Evidence) > 0:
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
	"clean": Clean, "label": label, "web": webURL, "pageLink": pageLink, "origin": origin,
	"kind": func(k Kind) string { return kindNames[k] },
}).Parse(reportHTML))

func RenderHTML(w io.Writer, r Report) error { return renderHTML(w, r, "") }

// renderHTML adds navigation when the report is shown in the web interface under this ID.
func renderHTML(w io.Writer, r Report, id string) error {
	view := htmlView(r, id)
	view["Script"], view["ScriptHash"], view["CSS"] = template.JS(reportJS), reportJSHash, template.CSS(reportCSS)
	return reportTmpl.Execute(w, view)
}

// tableRow is a finding with a seed that the interface can check in one click.
type tableRow struct {
	Finding
	Check *Seed
}

func htmlView(r Report, id string) map[string]any {
	var deeper []map[string]any
	for _, d := range r.Deeper {
		deeper = append(deeper, htmlView(d, id))
	}
	leads := []Seed{}
	checks := map[string]Seed{}
	for _, l := range NextSeeds(r.Seed, r.Findings) {
		leads = append(leads, l.Seed)
		checks[l.From.Type+" "+l.From.Value] = l.Seed
	}
	rows := func(level Level) (out []tableRow) {
		for _, f := range byLevel(r, level) {
			row := tableRow{Finding: f}
			if s, ok := checks[f.Type+" "+f.Value]; ok && id != "" { // a saved file has no server
				row.Check = &s
			}
			out = append(out, row)
		}
		return out
	}
	return map[string]any{
		"UI": id, "Leads": leads[:min(len(leads), 2*maxNext)],
		"R": r, "Deeper": deeper, "Facts": rows(Fact), "Guesses": rows(Hypothesis),
		"Failed": byStatus(r, Failed), "Skipped": byStatus(r, Skipped), "Empty": byStatus(r, Empty),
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
