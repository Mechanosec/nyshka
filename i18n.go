package main

import (
	"net/http"
	"net/url"
	"strings"
)

// words holds every UI string once: key -> {Ukrainian, English}.
var words = map[string][2]string{
	"nav.label":    {"Розділи nyshka", "nyshka sections"},
	"nav.search":   {"Пошук", "Search"},
	"nav.history":  {"Історія", "History"},
	"nav.services": {"Сервіси", "Services"},
	"nav.projects": {"Проєкти", "Projects"},
	"nav.lang":     {"Мова", "Language"},

	"project.untitled": {"Без назви", "Untitled"},

	// the projects list, the history column and the search page button
	"pl.title":   {"Проєкти", "Projects"},
	"pl.new":     {"Новий проєкт", "New project"},
	"pl.name":    {"Назва проєкту", "Project name"},
	"pl.create":  {"Створити", "Create"},
	"pl.scans":   {"Сканів", "Scans"},
	"pl.created": {"Створено", "Created"},
	"pl.delete":  {"Видалити", "Delete"},
	"pl.confirm": {"Видалити проєкт? Звіти лишаться в історії.", "Delete the project? Its reports stay in the history."},
	"pl.deleted": {"Проєкт видалено, звіти лишились в історії.", "Project deleted, its reports stay in the history."},
	"pl.empty":   {"Ще немає жодного проєкту.", "No projects yet."},
	"pl.hint":    {"Проєкт збирає скани в дерево: який скан виріс з якої зачіпки. Звіти лежать лише на цьому комп'ютері.", "A project gathers scans into a tree: which scan grew from which lead. Reports stay on this computer only."},
	"pl.project": {"Проєкт", "Project"},
	"pl.move":    {"Перенести", "Move"},
	"pl.moveTo":  {"Перенести звіт у проєкт", "Move the report into a project"},
	"pl.inNew":   {"у новий проєкт", "into a new project"},
	"pl.taken":   {"цей звіт уже в проєкті", "this report is already in a project"},

	// errors of the project routes
	"e.noProject":     {"Проєкт не знайдено", "Project not found"},
	"e.noReport":      {"Звіт не знайдено", "Report not found"},
	"e.noParent":      {"Батьківський звіт не знайдено", "Parent report not found"},
	"e.foreignParent": {"Батьківський скан не з цього проєкту", "The parent scan is not in this project"},
	"e.notInProject":  {"Звіт збережено, але не в проєкт: ", "The report is saved, but not in the project: "},
	"e.projects":      {"Не вдалося прочитати проєкти: ", "Could not read the projects: "},
	"e.badLead":       {"Неправильна зачіпка", "Invalid lead"},
	"e.save":          {"Не вдалося зберегти звіт: ", "Could not save the report: "},
	"e.badNode":       {"Неправильний вузол", "Invalid node"},

	// the leads panel of the report page
	"r.leads":     {"Зачіпки", "Leads"},
	"r.inProject": {"У проєкті", "In the project"},
	"r.dig":       {"Копати →", "Dig →"},
	"r.notmine":   {"не моє", "not mine"},
	"r.restore":   {"повернути", "restore"},
	"r.checked":   {"перевірено", "checked"},
	"r.findings":  {"знахідок", "findings"},
	"r.open":      {"відкрити", "open"},
	"r.also":      {"збіг: є ще в", "match: also in"},
	"r.tile":      {"що можна копати далі", "what you can dig further"},

	// the project page; its script gets them through /project/{id}/graph
	"p.tree":      {"Дерево", "Tree"},
	"p.graph":     {"Граф", "Graph"},
	"p.inspect":   {"Інспектор", "Inspector"},
	"p.search":    {"Скан у проєкті", "Scan in the project"},
	"p.dig":       {"Копати", "Dig"},
	"p.digging":   {"Копаю…", "Digging…"},
	"p.open":      {"не перевірено", "not checked"},
	"p.checked":   {"перевірено", "checked"},
	"p.match":     {"збіг", "match"},
	"p.notmine":   {"Не моє", "Not mine"},
	"p.restore":   {"Повернути", "Restore"},
	"p.note":      {"Нотатка", "Note"},
	"p.save":      {"Зберегти", "Save"},
	"p.report":    {"Повний звіт", "Full report"},
	"p.findings":  {"знахідок", "findings"},
	"p.leads":     {"Зачіпки", "Leads"},
	"p.legacy":    {"зі старого звіту, лише для читання", "from an old report, read only"},
	"p.missing":   {"звіт видалено з історії", "the report was deleted from the history"},
	"p.empty":     {"У проєкті ще немає сканів. Почни з пошуку вище.", "The project has no scans yet. Start with the search above."},
	"p.serper":    {"Serper цього місяця", "Serper this month"},
	"p.error":     {"Помилка", "Error"},
	"p.project":   {"проєкт", "project"},
	"p.scans":     {"сканів", "scans"},
	"p.openLeads": {"зачіпок", "leads"},
	"p.matches":   {"збігів", "matches"},
	"p.hint":      {"колесо: масштаб · тягни: рухати", "wheel: zoom · drag: move"},
	"p.kSearch":   {"пошук", "search"},
	"p.kGraph":    {"граф", "graph"},
	"p.kDig":      {"копати", "dig"},
	"p.kClear":    {"зняти", "clear"},
	"p.typeLabel": {"Тип зачіпки", "Lead type"},
	"p.auto":      {"тип: сам", "type: auto"},
	"p.start":     {"Скан", "Scan"},
	"p.pick":      {"Вибери вузол у дереві або на графі.", "Pick a node in the tree or on the graph."},
	"p.from":      {"з", "from"},
	"p.scan":      {"скан", "scan"},
	"p.also":      {"також у", "also in"},
	"p.k.domain":  {"домен", "domain"},
	"p.k.ip":      {"IP", "IP"},
	"p.k.nick":    {"нік", "nick"},
	"p.k.email":   {"пошта", "email"},
	"p.k.phone":   {"номер", "phone"},
	"p.k.wallet":  {"гаманець", "wallet"},
	"p.k.open":    {"зачіпка, не перевірено", "lead, not checked"},
	"p.k.cross":   {"одне значення у двох сканах", "one value in two scans"},
}

// langOf is "en" only when the visitor chose it; Ukrainian otherwise.
func langOf(r *http.Request) string {
	if c, err := r.Cookie("nyshka_lang"); err == nil && c.Value == "en" {
		return "en"
	}
	return "uk"
}

// tr falls back to Ukrainian, then to the key, so a missing word is visible but harmless.
func tr(lang, key string) string {
	w, ok := words[key]
	if !ok {
		return key
	}
	if lang == "en" && w[1] != "" {
		return w[1]
	}
	if w[0] != "" {
		return w[0]
	}
	return key
}

// wordsFor gives every key under a prefix, for page scripts.
func wordsFor(lang, prefix string) map[string]string {
	out := map[string]string{}
	for k := range words {
		if strings.HasPrefix(k, prefix) {
			out[k] = tr(lang, k)
		}
	}
	return out
}

// setLang remembers the choice and returns to a local page only.
func setLang(w http.ResponseWriter, r *http.Request) {
	lang := "uk"
	if r.FormValue("to") == "en" {
		lang = "en"
	}
	http.SetCookie(w, &http.Cookie{Name: "nyshka_lang", Value: lang, Path: "/", MaxAge: 365 * 24 * 3600, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, localPath(r.FormValue("back")), http.StatusSeeOther)
}

// localPath keeps a return address on this site and drops the parameters that would start a scan again.
func localPath(back string) string {
	if back == "" || back[0] != '/' || len(back) > 1 && (back[1] == '/' || back[1] == '\\') {
		back = "/"
	}
	u, err := url.ParseRequestURI(back)
	if err != nil {
		u, _ = url.Parse("/")
	}
	q := u.Query() // ponytail: re-encodes the query; the scan must not restart on a language switch
	for _, k := range []string{"go", "run", "dig", "from"} {
		q.Del(k)
	}
	u.RawQuery = q.Encode()
	return u.String()
}
