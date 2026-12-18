package main

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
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
	"p.notmine":   {"Не моє", "Not mine"},
	"p.restore":   {"Повернути", "Restore"},
	"p.note":      {"Нотатка", "Note"},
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
	// kinds of a lead, match badges, levels and counts
	"kind.domain":  {"домен", "domain"},
	"kind.ip":      {"IP", "IP"},
	"kind.nick":    {"нік", "nick"},
	"kind.email":   {"email", "email"},
	"kind.phone":   {"телефон", "phone"},
	"kind.wallet":  {"гаманець", "wallet"},
	"m.variant":    {"≈ варіант", "≈ variant"},
	"m.lead":       {"→ через зачіпку", "→ via a lead"},
	"m.mention":    {"~ згадка", "~ mention"},
	"lvl.fact":     {"факт", "fact"},
	"lvl.guess":    {"гіпотеза", "hypothesis"},
	"c.facts":      {"фактів", "facts"},
	"c.guesses":    {"гіпотез", "hypotheses"},
	"t.type":       {"Тип", "Type"},
	"t.value":      {"Значення", "Value"},
	"t.level":      {"Певність", "Certainty"},
	"t.source":     {"Джерело", "Source"},
	"t.sourceAt":   {"Джерело й час", "Source and time"},
	"sec.wallet":   {"Гаманець", "Wallet"},
	"sec.person":   {"Особа й організація", "Person and organization"},
	"sec.accounts": {"Акаунти", "Accounts"},
	"sec.contacts": {"Контакти", "Contacts"},
	"sec.leaks":    {"Витоки й репутація", "Leaks and reputation"},
	"sec.infra":    {"Інфраструктура", "Infrastructure"},
	"sec.mentions": {"Згадки", "Mentions"},
	"sec.other":    {"Інше", "Other"},
	"sec.exact":    {"Акаунти: точний нік", "Accounts: exact nick"},

	// the search page and its script (u.: the script gets them on the page; {} is a value)
	"s.what":        {"Що перевірити", "What to check"},
	"s.placeholder": {"Домен, IP, нік, email або телефон", "Domain, IP, nick, email or phone"},
	"s.auto":        {"Тип: визначити самому", "Type: detect it"},
	"s.start":       {"Перевірити", "Check"},
	"s.stop":        {"Зупинити", "Stop"},
	"s.examples":    {"Приклади:", "Examples:"},
	"s.eth":         {"Гаманець Ethereum Foundation", "Ethereum Foundation wallet"},
	"s.more":        {"Додатково", "Options"},
	"s.exact":       {"Лише точний нік", "Exact nick only"},
	"s.exactHint":   {"Шукати нік рівно так, як введено. Без цього nyshka ще шукає схожі ніки (bob, bob_29, bob.dev) і нік без цифр із пошти: знайдеш більше, але частина може належати іншим людям.", "Search for the nick exactly as typed. Without this nyshka also looks for similar nicks (bob, bob_29, bob.dev) and the nick without digits from an email: you find more, but some of it may belong to other people."},
	"s.ext":         {"Розширено", "Extended"},
	"s.extHint":     {"Email: на яких сайтах зайнята адреса, без листів людині. Нік: Roblox, Minecraft, інші сервери Fediverse, а також сайти для дорослих, знайомств, про здоров'я, релігію та політику.", "Email: on which sites the address is taken, without mailing the person. Nick: Roblox, Minecraft, other Fediverse servers, and also adult, dating, health, religion and politics sites."},
	"s.extWarn":     {"Чутливо: сам акаунт на таких сайтах може розкрити здоров'я, орієнтацію чи переконання людини. Вмикай лише із законною метою й не поширюй такі результати.", "Sensitive: an account on such a site alone may reveal a person's health, orientation or beliefs. Turn it on only for a lawful purpose and do not share such results."},
	"s.progress":    {"Перевірено джерел", "Sources checked"},
	"s.leg0":        {"Без позначки - прямо про введене значення.", "No mark: directly about the entered value."},
	"s.legVariant":  {"схоже написання ніка,", "a similar spelling of the nick,"},
	"s.legLead":     {"знайдено під час перевірки іншої знахідки,", "found while checking another finding,"},
	"s.legMention":  {"трапилось у чужому тексті.", "occurs in someone else's text."},
	"u.chosen":      {"Тип: {} (вибрано вручну)", "Type: {} (chosen by hand)"},
	"u.guessed":     {"Тип: {} (визначено автоматично, можна змінити)", "Type: {} (detected, you can change it)"},
	"u.unknown":     {"Тип не визначено: номер почни з +, для ніка вибери тип «нік»", "Type not detected: start a number with +, for a nick choose the type “nick”"},
	"u.done":        {"готово {} із {} · минуло {} с", "done {} of {} · {} s passed"},
	"u.about":       {"орієнтовно ще", "about"},
	"u.atMost":      {"ще не довше ніж", "at most"},
	"u.min":         {"{} хв", "{} min"},
	"u.sec":         {"{} с", "{} s"},
	"u.slow":        {"Довго відповідають: ", "Slow to answer: "},
	"u.andMore":     {" і ще {}", " and {} more"},
	"u.for":         {"для", "for"},
	"u.checking":    {"Перевіряю: {} ({})", "Checking: {} ({})"},
	"u.failed":      {"Не відповіли: {}. Причини будуть у звіті, у «Стан джерел».", "No answer: {}. The reasons will be in the report, under “Source status”."},
	"u.starting":    {"Починаю…", "Starting…"},
	"u.died":        {"nyshka зупинилася, перевірку не завершено", "nyshka stopped, the check did not finish"},
	"u.stopped":     {"Зупинено, звіт не збережено.", "Stopped, the report is not saved."},
	"u.error":       {"Помилка: {}", "Error: {}"},
	"u.noAnswer":    {"nyshka не відповіла", "nyshka did not answer"},
	"u.labelFor":    {"Підпис для {}", "Label for {}"},

	// the history
	"h.where":      {"Звіти зберігаються лише на цьому комп'ютері:", "Reports are stored on this computer only:"},
	"h.broken":     {"Пошкоджених звітів, які не вдалося прочитати:", "Damaged reports that could not be read:"},
	"h.lead":       {"Зачіпка", "Lead"},
	"h.when":       {"Коли", "When"},
	"h.found":      {"Знайдено", "Found"},
	"h.confirm":    {"Видалити цей звіт? Повернути його не можна.", "Delete this report? It cannot be brought back."},
	"h.deleteOne":  {"Видалити звіт", "Delete the report"},
	"h.confirmAll": {"Видалити всі звіти? Повернути їх не можна.", "Delete all reports? They cannot be brought back."},
	"h.deleteAll":  {"Видалити всі", "Delete all"},
	"h.empty":      {"Ще немає жодного звіту.", "No reports yet."},
	"h.try":        {"Перевірити щось", "Check something"},
	"h.deleted":    {"Звіт видалено.", "Report deleted."},
	"h.cleared":    {"Історію очищено.", "History cleared."},
	"e.history":    {"Не вдалося прочитати історію: ", "Could not read the history: "},

	// the services page
	"sv.intro1":     {"Без ключів nyshka теж працює, але з ними знаходить більше. Ключі лежать у", "nyshka works without keys too, but finds more with them. The keys are in"},
	"sv.intro2":     {", прочитати файл може лише твій користувач. Він не зашифрований.", ", only your user can read the file. It is not encrypted."},
	"sv.get":        {"Отримати ключ", "Get a key"},
	"sv.free":       {"Є безкоштовний ліміт.", "Has a free tier."},
	"sv.paid":       {"Платно.", "Paid."},
	"sv.spent":      {"Цього місяця nyshka зробила запитів:", "Requests nyshka made this month:"},
	"sv.balance":    {"За даними сервісу:", "The service says:"},
	"sv.unknown":    {"Залишок у сервісу не вдалося дізнатися:", "Could not get the balance from the service:"},
	"sv.noBalance":  {"Залишку сервіс не повідомляє, дивись у його кабінеті.", "The service does not report a balance, see its dashboard."},
	"sv.env1":       {"Ключ", "Key"},
	"sv.env2":       {"задано змінною", "is set by the variable"},
	"sv.env3":       {"Вона важливіша за ключ, збережений тут.", "It overrides the key saved here."},
	"sv.has":        {"Ключ є:", "Key:"},
	"sv.key":        {"Ключ", "Key"},
	"sv.new":        {"Новий ключ", "New key"},
	"sv.paste":      {"Встав ключ", "Paste the key"},
	"sv.replace":    {"Замінити", "Replace"},
	"sv.add":        {"Додати", "Add"},
	"sv.own":        {"Свої сервіси", "Your services"},
	"sv.checks":     {"Перевіряє:", "Checks:"},
	"sv.noKey":      {"Немає ключа", "No key"},
	"sv.shows":      {"Показує:", "Shows:"},
	"sv.confirm":    {"Видалити сервіс разом із ключем?", "Delete the service with its key?"},
	"sv.addOwn":     {"Додати свій сервіс", "Add your own service"},
	"sv.addHint":    {"Підходять сервіси, які на звичайний запит (GET) відповідають у форматі JSON. Адресу й спосіб передати ключ шукай у документації сервісу.", "Services that answer a plain request (GET) in JSON fit. Look for the address and the way to pass the key in the service's documentation."},
	"sv.name":       {"Назва", "Name"},
	"sv.what":       {"Що перевіряє", "What it checks"},
	"sv.url":        {"Адреса:", "Address:"},
	"sv.urlValue":   {"- значення,", "is the value,"},
	"sv.urlDigits":  {"- лише його цифри (для номерів),", "only its digits (for numbers),"},
	"sv.urlKey":     {"- ключ", "the key"},
	"sv.header":     {"Заголовок, якщо потрібен", "Header, if needed"},
	"sv.keyIf":      {"Ключ, якщо потрібен", "Key, if needed"},
	"sv.test":       {"Значення для проби", "Value to try"},
	"sv.testHint":   {"Те, про що сервіс точно щось знає", "Something the service surely knows about"},
	"sv.try":        {"Спробувати", "Try"},
	"sv.pick":       {"Що показувати", "What to show"},
	"sv.pickHint":   {"Це відповідь сервісу. Підпиши потрібні рядки, решту лиши порожніми. Показано до 100 полів; поля з крапкою в назві пропущено. «Нік», «Email», «IP», «Хост» і «Посилання» nyshka зможе перевіряти далі.", "This is the service's answer. Label the lines you need, leave the rest empty. Up to 100 fields are shown; fields with a dot in the name are skipped. nyshka can check “Nick”, “Email”, “IP”, “Host” and “Link” further."},
	"sv.field":      {"Поле", "Field"},
	"sv.sample":     {"Приклад", "Sample"},
	"sv.label":      {"Підпис", "Label"},
	"sv.save":       {"Зберегти сервіс", "Save the service"},
	"sv.deleted":    {"Сервіс видалено.", "Service deleted."},
	"sv.keyDeleted": {"Ключ видалено.", "Key deleted."},
	"sv.badKey":     {"порожній або неправильний ключ", "empty or invalid key"},
	"sv.wrongKey":   {"неправильний ключ", "invalid key"},
	"sv.keySaved":   {"Ключ збережено. Чи він працює, покаже наступна перевірка.", "Key saved. The next check will show whether it works."},
	"sv.refused":    {"%s відхилив цей ключ, його не збережено", "%s refused this key, it is not saved"},
	"sv.works":      {"%s: ключ працює і збережений.", "%s: the key works and is saved."},
	"sv.unchecked":  {"%s: ключ збережено, але перевірити його не вдалося: %s.", "%s: the key is saved, but it could not be checked: %s."},
	"sv.added":      {"Сервіс «%s» додано.", "Service “%s” added."},
	"sv.noReply":    {"сервіс не відповів", "the service did not answer"},
	"sv.odd":        {"неочікувана відповідь, HTTP %d", "unexpected answer, HTTP %d"},
	"sv.testWrong":  {"значення для проби не схоже на те, що перевіряє сервіс", "the value to try does not look like what the service checks"},
	"sv.needKey":    {"в адресі чи заголовку є {key}, але ключ не вказано", "the address or the header has {key}, but no key is given"},
	"sv.slow":       {"сервіс не відповів вчасно", "the service did not answer in time"},
	"sv.404":        {"сервіс відповів 404: адреса неправильна або про це значення нічого немає, спробуй інше", "the service answered 404: the address is wrong or it knows nothing about this value, try another"},
	"sv.noFields":   {"сервіс відповів, але придатних полів у відповіді немає, спробуй інше значення", "the service answered, but its answer has no usable fields, try another value"},
	"e.settings":    {"Помилка налаштувань: ", "Settings error: "},
	"bal.ipqs":      {"лишилось кредитів: %d · витрачено за цикл: %d, з них на номери: %d", "credits left: %d · spent this cycle: %d, on numbers: %d"},
	"bal.shodan":    {"план %s · запитів лишилось: %v · сканувань лишилось: %v", "plan %s · queries left: %v · scans left: %v"},
	"bal.hibp":      {"план %s до %s · до %d запитів на хвилину", "plan %s until %s · up to %d requests a minute"},
	"bal.serper":    {"лишилось запитів: %d", "requests left: %d"},
	"bal.github":    {"лишилось запитів цієї години: %d із %d", "requests left this hour: %d of %d"},
	"bal.intelx":    {"лишилось пошуків: %d із %d", "searches left: %d of %d"},
	"bal.of":        {"%d із %d", "%d of %d"},
	"bal.none":      {"сервіс не сказав залишку", "the service did not tell the balance"},
	"bal.noSearch":  {"ключ не дає пошуку", "the key gives no search"},

	// errors nyshka writes itself
	"seed.empty":     {"порожня зачіпка", "empty lead"},
	"seed.url":       {"некоректний URL", "invalid URL"},
	"seed.guess":     {"не схоже на домен, IP, email, телефон чи нік: %q. Номер почни з +, для ніка додай --type nick", "does not look like a domain, IP, email, phone or nick: %q. Start a number with +, for a nick choose the type nick"},
	"seed.kind":      {"невідомий тип %q: domain, ip, nick, email, phone, wallet", "unknown type %q: domain, ip, nick, email, phone, wallet"},
	"seed.ip":        {"некоректна IP-адреса: %q", "invalid IP address: %q"},
	"seed.private":   {"%s - внутрішня адреса, у відкритих джерелах про неї нічого немає", "%s is an internal address, open sources know nothing about it"},
	"seed.idn":       {"домен %q треба записати латиницею у формі xn--…", "write the domain %q in Latin letters, as xn--…"},
	"seed.domain":    {"некоректний домен: %q", "invalid domain: %q"},
	"seed.email":     {"некоректний email: %q", "invalid email: %q"},
	"seed.phone":     {"некоректний номер телефону: %q", "invalid phone number: %q"},
	"store.noFolder": {"немає домашньої папки, зберігати нікуди", "no home folder, nowhere to save"},
	"store.broken":   {"файл %s пошкоджено", "file %s is damaged"},
	"store.taken":    {"сервіс із такою назвою вже є", "a service with this name already exists"},
	"cu.noField":     {"вибери хоча б одне поле з відповіді", "pick at least one field of the answer"},
	"cu.fieldName":   {"у кожного поля має бути назва", "every field needs a name"},
	"cu.name":        {"вкажи назву, до 40 літер", "give a name, up to 40 letters"},
	"cu.builtin":     {"ця назва зайнята вбудованим джерелом", "a built-in source has this name"},
	"cu.kinds":       {"вибери, що перевіряє сервіс", "choose what the service checks"},
	"cu.value":       {"в адресі має бути {} або {digits} на місці значення", "the address needs {} or {digits} in place of the value"},
	"cu.header":      {"заголовок має вигляд «Назва: значення»", "a header looks like “Name: value”"},
	"cu.https":       {"адреса має починатися з https:// і справжнього домену", "the address must start with https:// and a real domain"},
	"cu.json":        {"відповідь не у форматі JSON", "the answer is not JSON"},
	"cu.404":         {"HTTP 404: про це немає даних або адреса вже не працює", "HTTP 404: no data about it or the address no longer works"},
	"cu.noPicked":    {"у відповіді немає вибраних полів", "the answer has none of the chosen fields"},
	"cl.redirects":   {"забагато перенаправлень", "too many redirects"},
	"cl.insecure":    {"перенаправлення на незахищену адресу", "redirect to an insecure address"},
	"cl.big":         {"відповідь завелика", "the answer is too big"},
	"cl.badURL":      {"некоректна адреса запиту", "invalid request address"},
	"cl.badRedirect": {"некоректне перенаправлення", "invalid redirect"},
	"g.link":         {"Відкрий посилання, яке nyshka показала в терміналі.", "Open the link nyshka showed in the terminal."},
	"g.cross":        {"Запит з іншого сайту відхилено.", "A request from another site was refused."},
	"g.noAccess":     {"Немає доступу. Відкрий посилання, яке nyshka показала в терміналі.", "No access. Open the link nyshka showed in the terminal."},
	"g.open":         {"Відкрити nyshka", "Open nyshka"},

	// the report: its page and, in Ukrainian, the saved file
	"r.save":         {"Зберегти HTML", "Save HTML"},
	"r.typeIs":       {"Тип:", "Type:"},
	"r.at":           {"Перевірено:", "Checked:"},
	"r.facts":        {"Фактів:", "Facts:"},
	"r.guesses":      {"Гіпотез:", "Hypotheses:"},
	"r.leg0":         {"Без позначки - знайдено прямо про", "No mark: found directly about"},
	"r.legVariant":   {"схоже написання ніка.", "a similar spelling of the nick."},
	"r.legLead":      {"знайдено, коли перевіряли іншу знахідку.", "found while checking another finding."},
	"r.legMention":   {"значення трапилось у чужому тексті.", "the value occurs in someone else's text."},
	"r.filter":       {"Фільтр", "Filter"},
	"r.filterHint":   {"сайт, значення чи джерело", "site, value or source"},
	"r.views":        {"Що показати", "What to show"},
	"r.all":          {"Усе", "All"},
	"r.direct":       {"Лише прямі", "Direct only"},
	"r.noMentions":   {"Без згадок", "No mentions"},
	"r.summary":      {"Зведення", "Summary"},
	"r.andMore":      {"і ще %d", "and %d more"},
	"r.noSummary":    {"Імен, ніків, пошт, телефонів і посилань не знайдено.", "No names, nicks, emails, phones or links found."},
	"r.srcChecked":   {"Джерела: перевірено", "Sources: checked"},
	"r.found":        {"знайшли", "found"},
	"r.empty":        {"нічого не знайшли", "found nothing"},
	"r.skipped":      {"пропущено", "skipped"},
	"r.noKey":        {"без ключа", "no key"},
	"r.failed":       {"не відповіли", "no answer"},
	"r.svcFilter":    {"Показати згадки з сервісу", "Show mentions from a service"},
	"r.ofThem":       {"з них фактів", "facts among them"},
	"r.leadsHint":    {"Що знайшлося на шляху: схожі ніки, пошти, домени. Кожна може належати іншій людині, тож познач, що твоє, а що ні: вибір запам'ятається в цьому браузері.", "What turned up on the way: similar nicks, emails, domains. Each may belong to another person, so mark what is yours and what is not: the choice is kept in this browser."},
	"r.next":         {"Що перевірити далі", "What to check next"},
	"r.sources":      {"Стан джерел", "Source status"},
	"r.failedNote":   {"«Не відповіли» не означає «нічого немає». Спробуй пізніше.", "“No answer” does not mean “nothing there”. Try later."},
	"r.seenOn":       {"Є на:", "Seen on:"},
	"r.allFound":     {"Усе знайдене:", "All found:"},
	"r.notChecked":   {"Не перевірено: за один раз глибше йдуть до 5 зачіпок.", "Not checked: one run goes deeper into at most 5 leads."},
	"r.same":         {"Це той самий", "Same person"},
	"r.other":        {"Не той", "Not them"},
	"r.markedSame":   {" ✓ ти позначив: той самий", " ✓ you marked: same person"},
	"r.markedOther":  {" ✕ ти позначив: не той", " ✕ you marked: not them"},
	"r.shown":        {"Показано ${shown} із ${items.length}", "Showing ${shown} of ${items.length}"},
	"st.failed":      {"Не відповіли", "No answer"},
	"st.skipped":     {"Пропущено", "Skipped"},
	"st.empty":       {"Нічого не знайшли", "Found nothing"},
	"st.noKey":       {"Без ключа", "No key"},
	"st.noKeyNote":   {"Ці джерела необов'язкові: ключ до них можна додати на сторінці «Сервіси».", "These sources are optional: you can add a key for them on the Services page."},
	"sum.names":      {"Імена", "Names"},
	"sum.orgs":       {"Організації", "Organizations"},
	"sum.nicks":      {"Ніки", "Nicks"},
	"sum.emails":     {"Пошти", "Emails"},
	"sum.phones":     {"Телефони", "Phones"},
	"sum.links":      {"Посилання", "Links"},
	"tile.direct":    {"Прямо про «%s»", "Directly about “%s”"},
	"tile.exact":     {"Точний нік «%s»", "Exact nick “%s”"},
	"tile.directIs":  {"знайдено саме про це значення", "found about this very value"},
	"tile.leads":     {"Через зачіпки", "Through leads"},
	"tile.leadsIs":   {"%d зачіпок, у них знахідок: %d", "%d leads, %d findings in them"},
	"tile.mentions":  {"Згадки в тексті", "Mentions in text"},
	"tile.mentionIs": {"значення трапилось у чужому тексті", "the value occurs in someone else's text"},
	"o.foundAs":      {"Знайдено як: %s, %s [%s].", "Found as: %s, %s [%s]."},
	"o.maybe":        {" Може стосуватися когось іншого.", " May be about someone else."},
	"v.case":         {"інший регістр", "different case"},
	"v.seps":         {"інші роздільники", "different separators"},
	"v.without":      {"без «%s»", "without “%s”"},
	"v.with":         {"з «%s»", "with “%s”"},
	"v.instead":      {"«%s» замість «%s»", "“%s” instead of “%s”"},
	"v.why":          {"Схоже написання: %s. Може бути інша людина.", "Similar spelling: %s. May be another person."},
	"fr.timeout":     {"не відповіло вчасно", "did not answer in time"},
	"fr.stopped":     {"перевірку зупинено", "the check was stopped"},
	"fr.noKey":       {"потрібен необов'язковий ключ, його можна додати на сторінці «Сервіси»", "needs an optional key, you can add it on the Services page"},
	"fr.unsure":      {"%s сайтів не дали чіткої відповіді; решту перевірено", "%s sites gave no clear answer; the rest were checked"},
	"fr.robot":       {"сайт закрився перевіркою на бота, а nyshka її не обходить", "the site put up a bot check, and nyshka does not get around it"},
	"fr.noPage":      {noPageSays, "the directory seems to have no page for this number yet: it opens new ones only to a person who passes a captcha, and nyshka does not get around it. Open it yourself: "},
	"fr.429":         {"сайт просить зачекати: забагато запитів (HTTP 429)", "the site asks to wait: too many requests (HTTP 429)"},
	"fr.denied":      {"сайт не пустив (HTTP %d)", "the site refused access (HTTP %d)"},
	"fr.down":        {"сайт тимчасово не працює (HTTP %d)", "the site is temporarily down (HTTP %d)"},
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

// wordsFor gives every key under the prefixes, for page scripts.
func wordsFor(lang string, prefixes ...string) map[string]string {
	out := map[string]string{}
	for k := range words {
		for _, p := range prefixes {
			if strings.HasPrefix(k, p) {
				out[k] = tr(lang, k)
			}
		}
	}
	return out
}

// pick is the text of a pair in the language.
func pick(lang string, w [2]string) string {
	if lang == "en" {
		return w[1]
	}
	return w[0]
}

// msg is a text of words with its values. As an error it reads in Ukrainian, like the terminal.
type msg struct {
	key  string
	args []any
}

func says(key string, args ...any) *msg { return &msg{key, args} }

func (m *msg) in(lang string) string {
	args := slices.Clone(m.args)
	for i, a := range args {
		if inner, ok := a.(*msg); ok {
			args[i] = inner.in(lang)
		}
	}
	return fmt.Sprintf(tr(lang, m.key), args...)
}

func (m *msg) Error() string { return m.in("uk") }

// errText shows an error in the reader's language when nyshka wrote it.
func errText(lang string, err error) string {
	if m, ok := err.(*msg); ok {
		return m.in(lang)
	}
	return err.Error()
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
