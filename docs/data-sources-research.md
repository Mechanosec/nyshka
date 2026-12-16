# Нові джерела даних: дослідження

Дата: 2026-12-16. Статус: впроваджено 2026-12-16, крім позначеного нижче.

**Не впроваджено свідомо:** AniList, Speedrun.com і Tranco (`robots.txt` забороняє їхні API, а nyshka поважає `robots.txt`); Kick, ip-api.com, ipapi.is, НАЗК, ID аналітики з архіву Wayback (не перевірено наживо); зв'язок акаунтів за хешем аватарки (багато хибних збігів через стандартні аватарки); Prozorro і ЄДР (потрібен власний індекс). Відбитки SSH-ключів показуються, але автоматичного зіставлення між сайтами ще немає. Mnemonic для IP, спільної для понад 200 доменів (CDN), пропускається з поясненням: інакше це сотні випадкових сайтів.

Вибіркова повторна перевірка 2026-12-16, окремо від дослідження: LeetCode, HackerTarget `analyticslookup`, Mnemonic PDNS, GLEIF і HIBP за доменом. На справжній і вигаданій цілі результат збігся з описаним нижче.

Усі запити зроблено з `curl -A 'nyshka/0.1'`, без ключів і входу, лише на нейтральних цілях: `kyivstar.ua`, нік `nasa`, `torvalds@linux-foundation.org` (і нік `torvalds`, виведений із неї), `+380800300466`, `1.1.1.1`, `test@gmail.com`. Вигадані цілі: нік і поштова скринька `zq7xk2vnyshka9`, домен `zq7xk2vnyshka9.com.ua`, IP `203.0.113.77` (документаційна мережа), номер `+380440000000`. Кілька джерел перевірено ще й на публічних організаціях зі списку вимог (`rada.gov.ua`, ЄДРПОУ ПриватБанку) та на `bsky.app` і `linkedin.com`, бо нейтральні цілі з контексту там просто відсутні.

Запити йшли з адреси за спільним проксі (`104.28.x.x`, `2a09:bac1:…`). Через це Codeberg заблокував адресу, ipinfo.io й GitHub API повернули перевищення ліміту, а ip-api.com і web.archive.org не відповіли. З домашньої адреси результат може бути іншим. Такі рядки позначено «не перевірено».

Що вже є в nyshka (`src_*.go`, `sites.json`, `wmn.json`, `more.json`, `emails.json`), сюди не потрапило. Зокрема вже є DOU, Habr (наявність акаунта), Steam (наявність), Codeforces, Keybase із доказами, Bluesky (`*.bsky.social`), Mastodon.social, Telegram, Docker Hub, RubyGems, Kaggle, AtCoder, Lichess, Chess.com, пошук комітів GitHub за email, Gravatar, OpenPGP, npm, RIPEstat, Tor (Onionoo), GreyNoise, StopForumSpam.

## 1. Підсумок: найкращі доповнення

| # | Джерело | Зачіпка | Що дає | Рекомендація |
|---|---|---|---|---|
| 1 | WHOIS `whois.ua:43` | домен `.gov.ua` (і запасний варіант для `.ua`) | назва установи й адреса, `admin-c`, дати; RDAP для `.gov.ua` віддає 501 | брати |
| 2 | GLEIF LEI API | ЄДРПОУ, назва компанії | LEI, юридична назва, адреса, материнські компанії | брати |
| 3 | HackerTarget `analyticslookup` | домен, ID аналітики | ID GTM/GA на сайті та інші сайти з тим самим ID | брати (у спільному ліміті HackerTarget) |
| 4 | Mnemonic Passive DNS | домен, IP | історія A/AAAA/CNAME з датами першої й останньої появи | брати |
| 5 | HIBP: каталог витоків за доменом | домен | чи був сам сайт джерелом витоку: назва, дата, типи даних | брати |
| 6 | Bluesky `resolveHandle` | домен | чи є домен підтвердженим ніком у Bluesky, DID → профіль | брати |
| 7 | Mastodon: `verified_at` у полях профілю | нік | посилання, яке Mastodon сам перевірив через `rel=me`: двобічний зв'язок акаунтів | брати (зміна правила, а не нове джерело) |
| 8 | Списки блокувань: Spamhaus DROP, Feodo Tracker, SpamCop і DroneBL через DoH | IP | IP або мережа в чорному списку, причина й дата | брати |
| 9 | Діапазони хмар (AWS, Cloudflare; GCP, Azure не перевірено) | IP | «IP належить AWS eu-west-1» | брати |
| 10 | PeeringDB | ASN з RIPEstat | назва мережі, сайт, тип, політика | брати |
| 11 | LeetCode GraphQL | нік | ім'я, країна, сайти, опис | брати |
| 12 | Habr API (`/kek/v2/users/{nick}/card`) | нік | ім'я, місто, дата реєстрації й останньої активності | брати, без дати народження |
| 13 | Steam `?xml=1` | нік (уже знайдений акаунт) | steamID64, ім'я, місто, дата створення | брати (поглибити наявне правило) |
| 14 | mail-archive.com | email | кількість листів у публічних розсилках, назви розсилок | брати як гіпотезу |
| 15 | ShouldIAnswer (`ua.shouldianswer.net`) | телефон | кількість відгуків і оцінок | брати як гіпотезу |

Інші знахідки нижчого пріоритету: RapidDNS (піддомени), Roblox і AniList (нік), Telegram-канали (`t.me/s/`), GitHub `.keys`/`.gpg` для зв'язку акаунтів, пошук Mastodon по федерації, LastPass (за `--extended`), Tranco (популярність домену).

## 2. Таблиці за напрямками

Легенда. **Ключ:** ні / безкоштовний / платно. **Наживо:** так, дата, або ні з причиною. **Рівень:** Ф - факт, Г - гіпотеза. **Шум:** низький / середній / високий. **Складність:** S - до пів дня, M - 1-2 дні, L - більше.

### 2.1 Нік

| Джерело | Дані | Ендпойнт | Ключ | Наживо | «є» / «немає» | Рівень | Шум | Застереження | Скл. | Рекомендація |
|---|---|---|---|---|---|---|---|---|---|---|
| LeetCode | ім'я, країна, сайти, «про себе» | `POST https://leetcode.com/graphql`, тіло `{"query":"query($u:String!){matchedUser(username:$u){username profile{realName countryName websites aboutMe}}}","variables":{"u":"…"}}` | ні | так, 2026-12-16 | `"matchedUser":{` / `"matchedUser":null` і `"That user does not exist."` | Ф для профілю; власник - Г | низький | API недокументований, може змінитися; `robots.txt` забороняє `/api/`, але не `/graphql` | S | брати |
| Habr API | ім'я, стать, місто, країна, дати реєстрації й активності, дата народження | `GET https://habr.com/kek/v2/users/{nick}/card?fl=ru&hl=ru` | ні | так, 2026-12-16 | 200 і `"alias":` / 404 `"errorCode":"NOT_FOUND"` | Ф | низький | дата народження - особисті дані: не показувати або лише за прапорцем; Habr уже перевіряє наявність акаунта, тут додаються дані | S | брати |
| Steam XML | steamID64, ім'я, `realname`, місто, дата створення, приватність | `GET https://steamcommunity.com/id/{nick}/?xml=1` | ні | так, 2026-12-16 | `<steamID64>` / `<error>The specified profile could not be found.` | Ф | низький | лише для публічних профілів; `robots.txt` не забороняє `/id/` | S | брати (дані до наявного правила Steam) |
| Mastodon `verified_at` | підтверджені Mastodon посилання з профілю | `GET https://mastodon.social/api/v1/accounts/lookup?acct={nick}`, поле `fields[].verified_at` | ні | так, 2026-12-16 (на `Gargron`, `known` із `sites.json`) | `verified_at` не `null` → сайт за посиланням має `rel=me` на цей профіль | Ф (зв'язок перевірив сервер) | низький | - | S | брати: показувати як `↔` |
| Пошук Mastodon по федерації | акаунти з таким ніком на інших інстансах, які знає mastodon.social | `GET https://mastodon.social/api/v2/search?q={nick}&type=accounts&limit=20` | ні | так, 2026-12-16 | масив `accounts`, брати лише точний збіг `username` | Г | високий: боти, неофіційні копії | шукає по відомих серверу акаунтах, не по всій мережі | S | за прапорцем |
| Roblox | ID, ім'я, відображуване ім'я | `POST https://users.roblox.com/v1/usernames/users`, тіло `{"usernames":["…"],"excludeBannedUsers":false}` | ні | так, 2026-12-16 | `"data":[{` / `"data":[]` | Ф | середній: дитяча платформа | обережно з висновками про неповнолітніх | S | за прапорцем |
| AniList | ID, ім'я, опис, дата створення | `POST https://graphql.anilist.co`, `{User(name:"…"){id name about siteUrl createdAt}}` | ні | так, 2026-12-16 | `"User":{` / 404 і `"User":null` | Ф | низький | офіційний публічний API, але `robots.txt` забороняє `/graphql` | S | за прапорцем |
| Speedrun.com | ім'я, країна, дата реєстрації, посилання на Twitch/YouTube | `GET https://www.speedrun.com/api/v1/users?lookup={nick}` | ні | так, 2026-12-16 | `"data":[{` / `"data":[]` | Ф | низький | документований API, але `robots.txt` забороняє `/api/` | S | за прапорцем |
| Minecraft (Mojang) | UUID і точне написання ніка | `GET https://api.mojang.com/users/profiles/minecraft/{nick}` | ні | так, 2026-12-16; часто 429 | 200 `"id"` / 404 `Couldn't find any profile` | Ф | середній | жорсткий ліміт; 429 має бути «не вдалося перевірити» | S | за прапорцем |
| Kick | канал, ID, бан | `GET https://kick.com/api/v2/channels/{nick}` | ні | так, лише справжній нік | 200 з `"slug"`; «немає» не перевірено | Ф | низький | `robots.txt` не забороняє шлях; незадокументовано | S | не перевірено до кінця |
| Telegram-канали | кількість підписників, фото, відео, посилань; останні пости | `GET https://t.me/s/{nick}` | ні | так, 2026-12-16 (канал `telegram`) | 200 і `counter_type">subscribers` / 302 на `https://t.me/{nick}` | Ф | низький | пости - вміст; брати лише лічильники й зовнішні посилання з постів | S | брати (доповнити правило Telegram) |
| GitHub `.keys` / `.gpg` | публічні SSH-ключі, GPG-ключі (UID містять email) | `GET https://github.com/{nick}.keys`, `.gpg` | ні | так, 2026-12-16 | 200 і ключі / 404 `Not Found`; `.gpg` без ключів дає `hasn't uploaded any GPG keys` | Ф | низький | однаковий відбиток ключа на двох сайтах - сильний зв'язок; GitLab `.keys` тепер вимагає входу (302 на `sign_in`) | M | брати (для зв'язку акаунтів) |
| OpenDota | акаунти Steam з таким ім'ям у Dota 2 | `GET https://api.opendota.com/api/search?q={nick}` | ні | так, 2026-12-16 | масив; лише нечіткий пошук | Г | високий | ім'я в грі не нік | S | не брати |
| Gravatar за ніком | профіль за slug | `GET https://api.gravatar.com/v3/profiles/{nick}` | ні | так, 404 і для `nasa`, і для вигаданого | на нейтральних цілях «є» не підтверджено | - | - | - | S | не перевірено |

Методи зв'язку акаунтів (не окремі джерела):

| Метод | Що робить | Наживо | Рівень | Рекомендація |
|---|---|---|---|---|
| `rel=me` | Mastodon сам перевіряє і ставить `verified_at`; для інших профілів nyshka вже читає `rel="nofollow me"` (GitHub) | так, Mastodon | Ф, коли перевірив сервер | брати через `verified_at` |
| Хеш аватарки | SHA-256 файлу аватарки з різних профілів; однаковий файл - зв'язок | ні: це обробка вже завантажених даних | Г; стандартні аватарки дають хибні збіги, їх відсіювати за списком хешів | за прапорцем, M |
| Відбиток SSH/GPG-ключа | однаковий ключ на GitHub, Launchpad, keys.openpgp.org | частково: GitHub `.keys` так | Ф для збігу ключа, Г для «та сама людина» | брати, M |
| Крос-посилання | nyshka вже має `↔` і `→` | - | - | вже є |

### 2.2 Email

| Джерело | Дані | Ендпойнт | Ключ | Наживо | «є» / «немає» | Рівень | Шум | Застереження | Скл. | Рекомендація |
|---|---|---|---|---|---|---|---|---|---|---|
| mail-archive.com | кількість листів, назви розсилок, дати | `GET https://www.mail-archive.com/search?q="{email}"&l=all` | ні | так, 2026-12-16 | `N matches` / `No matches were found` | Г: пошук іде й по тексту листів, не лише по відправнику | середній | `robots.txt` дозволяє все; сторінки мають `NOINDEX` | S | брати |
| ORCID | ORCID iD, ім'я, установа | `GET https://pub.orcid.org/v3.0/expanded-search/?q=email:{email}`, `Accept: application/json` | ні | так, лише «немає»: `"num-found":0` для обох | `"num-found":N` | Ф | низький | шукає лише публічні адреси, яких мало | S | за прапорцем: на нейтральних цілях позитив не отримано |
| LastPass | чи зайнята адреса | `GET https://lastpass.com/create_account.php?check=avail&skipcontent=1&mistype=1&username={email}` | ні | так, 2026-12-16 | `no` (зайнята) / `ok` (вільна) | Г | низький | перевірка з форми реєстрації; листа не надсилає; показує, що людина користується менеджером паролів | S | за `--extended` |
| Duolingo | профіль за email | `GET https://www.duolingo.com/2017-06-30/users?email={email}` | ні | так: `{"users":[]}` і для `test@gmail.com`, і для вигаданої | не розрізняє | - | - | - | - | не брати: більше не працює |
| Libravatar | аватарка за MD5 | `https://seccdn.libravatar.org/avatar/{md5}?d=404` | ні | так | 200 / 404, але знайдене приходить через `/gravatarproxy/` | дублює Gravatar | - | - | - | не брати |
| lore.kernel.org | листи в розсилках ядра | `https://lore.kernel.org/all/?q=f:{email}&x=A` | ні | так, працює | Atom-стрічка / 404 | Ф | низький | `robots.txt`: `User-agent: * Disallow: /` | - | не брати |
| Debian DDPO | пакети, які веде адреса | `https://qa.debian.org/developer.php?login={email}` | ні | так, 404 для `torvalds@…` | позитив на нейтральних цілях не отримано | Ф | низький | - | S | не перевірено до кінця |
| OpenAlex | автори, праці | `https://api.openalex.org/authors?search=` | безкоштовний (без ключа - спільний денний бюджет) | так | email не індексує | - | - | відповідь містить текст для ШІ-агентів із пропозицією створити ключ на email користувача; проігноровано | - | не брати |
| GitLab пошук користувача за email | - | `https://gitlab.com/api/v4/users?search=` | потрібен вхід | так, 403 | - | - | - | уже відкинуто в `competitors.md`, нічого нового | - | не брати |
| Codeberg | - | `https://codeberg.org/api/v1/users/search?q=` | ні | ні: заблокував IP проксі (429) | - | - | - | Gitea шукає за email лише для адмінів | - | не брати |
| Витоки: XposedOrNot за доменом, BreachDirectory, Intelligence X, LeakIX | - | - | ключ | XposedOrNot `domain-breaches` так: потребує `x-api-key`; LeakIX так: 401 | - | - | - | Intelligence X віддає вміст | - | не брати |

### 2.3 Телефон

| Джерело | Дані | Ендпойнт | Ключ | Наживо | «є» / «немає» | Рівень | Шум | Застереження | Скл. | Рекомендація |
|---|---|---|---|---|---|---|---|---|---|---|
| ShouldIAnswer (українська версія) | відгуки, оцінки, категорія | `GET https://www.shouldianswer.net/phone-number/380XXXXXXXXX` → 302 на `https://ua.shouldianswer.net/nomer-telefona/{без 380}` | ні | так, 2026-12-16 | `Положительных оценок: N из M` / `пока нет` | Г: відгуки пишуть люди | середній | `robots.txt` на `ua.` без блоку для `*`, на `www.` блокує лише конкретних ботів; сайт російською | S | брати |
| kto-zvonil.com.ua | оператор за діапазоном, коментарі | `GET https://kto-zvonil.com.ua/number/{код}/{7 цифр}` | ні | так, 2026-12-16 | сторінка існує для будь-якого номера; коментарів не було ні в справжнього, ні у вигаданого | Г | високий: для `080` пише «Utel / Интертелеком» | `robots.txt` дозволяє | S | не брати: оператор уже є з libphonenumber, коментарів не видно |
| 800notes, WhoCallsMe | відгуки (США) | `https://800notes.com/Phone.aspx/1-…` | ні | так, 404 для українського номера | - | Г | - | лише Північна Америка | - | не брати для `+380` |
| neberitrubku.ru, zvonili.com | відгуки | - | ні | `robots.txt` прочитано | - | Г | - | російські сервіси з російськими номерами; neberitrubku блокує сотні ботів | - | не брати |
| ЄДР за номером телефону | - | відкритого API пошуку за телефоном немає; ЄДР на data.gov.ua - ZIP 327-481 МБ | ні | так: CKAN знайшов датасет `a1799820-…` | - | Ф | - | масове завантаження, не запит | L | не брати зараз |
| Месенджери (Telegram, Viber, WhatsApp) | чи прив'язаний номер | пасивного способу немає: потрібен акаунт і імпорт контакту або вебверсія з входом | - | ні | - | - | - | порушує принцип «без входу в акаунти» | - | не брати |

### 2.4 Домен і власник

| Джерело | Дані | Ендпойнт | Ключ | Наживо | «є» / «немає» | Рівень | Шум | Застереження | Скл. | Рекомендація |
|---|---|---|---|---|---|---|---|---|---|---|
| WHOIS `whois.ua` | для `.gov.ua`: `remark` з назвою й адресою установи, `admin-c`, NS, дати; для `.ua`/`.com.ua`: реєстратор, ліцензія, `dom-public` | TCP 43, `whois.ua`, запит `{domain}\r\n` (stdlib `net`) | ні | так, 2026-12-16 | блок `domain:` / `% No entries found for {domain}` | Ф | низький | RDAP `rdap.org` → `rdap.hostmaster.ua` віддає 501 для `rada.gov.ua`; умови: `https://hostmaster.ua/services/`, не перевірено | S | брати: запасний варіант при 501 від RDAP |
| GLEIF | LEI, юридична назва, адреса, статус, батьківська компанія | `GET https://api.gleif.org/api/v1/lei-records?filter[entity.registeredAs]={ЄДРПОУ}` або `filter[entity.legalName]=` | ні | так, 2026-12-16 | `"total":N` > 0 / `"total":0` | Ф | низький | ЄДРПОУ ПриватБанку `14360570` → LEI `8945005WHA3OZKWIGJ69`; для `21673832` (Київстар) LEI немає, але за назвою є 2 записи групи | S | брати: продовження «Власника сайту» |
| HackerTarget `analyticslookup` | ID Google Tag Manager / Analytics на сайті й інші домени з тим самим ID | `GET https://api.hackertarget.com/analyticslookup/?q={domain або ID}` | ні (спільний денний ліміт HackerTarget) | так, 2026-12-16 | `mnp.kyivstar.ua gtm GTM-NZB93N` / `no results found` | Ф: ID на сторінці; Г: «той самий власник» | середній: агенції ставлять один ID багатьом клієнтам | ліміт спільний із наявним `hostsearch` | S | брати |
| ID аналітики з архіву | GTM, GA4, UA, Meta Pixel, AdSense з архівної копії головної сторінки | `GET https://web.archive.org/web/{timestamp}id_/https://{domain}/` | ні | ні: web.archive.org не відповів за 180 с | - | Ф | середній | сам сайт цілі не відкриваємо, лише архів | M | брати після перевірки |
| Mnemonic Passive DNS | історія записів домену: відповідь, тип, перша й остання поява, кількість | `GET https://api.mnemonic.no/pdns/v3/{domain або IP}?limit=100` | ні (є ліміт без ключа, розмір не з'ясовано) | так, 2026-12-16 | `"count":N` > 0 / `"object.not.found"` і `"count":0` | Ф | низький | лише `tlp:white`; дати в мілісекундах | S | брати |
| HIBP: витоки за доменом | чи був сайт джерелом витоку: назва, дата, кількість, типи даних | `GET https://haveibeenpwned.com/api/v3/breaches?domain={domain}` | ні | так, 2026-12-16 | масив з об'єктами (`linkedin.com`) / `[]` (`kyivstar.ua`, вигаданий) | Ф | низький | лише назви й типи, без вмісту | S | брати |
| Bluesky handle | домен як підтверджений нік Bluesky, DID | `GET https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle?handle={domain}` | ні | так, 2026-12-16 | `{"did":"did:plc:…"}` (`bsky.app`) / 400 `Unable to resolve handle` | Ф | низький | далі `getProfile?actor={did}` дає профіль | S | брати |
| RapidDNS | піддомени й записи | `GET https://rapiddns.io/subdomain/{domain}?full=1` | ні | так, 2026-12-16 | `content="Found N subdomains` з N > 0 / `Found 0` | Ф: «бачено в DNS»; не «працює зараз» | низький | `robots.txt`: `Allow: /`; HTML-сторінка | M | брати |
| Tranco | місце в рейтингу популярності за останні 30 днів | `GET https://tranco-list.eu/api/ranks/domain/{domain}` | ні | так, 2026-12-16 | `"ranks":[{` / `"ranks":[]` | Ф | низький | документований API, але `robots.txt` забороняє `/api` | S | за прапорцем |
| HackerTarget `findshareddns` | домени на тих самих NS | `GET https://api.hackertarget.com/findshareddns/?q={ns}` | ні | так: `ns1.kyivstar.net` → `kyivstar.com.ua` | порожньо / список | Г | високий для NS хостингів | спільний ліміт; брати лише для власних NS домену (не `cloudflare.com`, не хостинги) | S | за прапорцем |
| Arquivo.pt | архівні копії (португальський веб-архів, індексує й інші зони) | `GET https://arquivo.pt/wayback/cdx?url={domain}&output=json` | ні | так, 2026-12-16 | NDJSON / порожньо | Ф | низький | копії `kyivstar.ua` з 2018 року | S | за прапорцем (запасний для Wayback) |
| Opendatabot, YouControl, Clarity Project | дані ЄДР | сторінки компаній | платно або ключ | так: усі три показують Cloudflare «Just a moment…» | - | - | - | обхід захисту заборонено | - | не брати; Opendatabot API з ключем можна додати як «Власний сервіс» |
| OpenCorporates | компанії | `https://api.opencorporates.com/v0.4/companies/search` | безкоштовний для некомерційного | так: 401 `Invalid Api Token` | - | - | - | - | S | за ключем, не за замовчуванням |
| urlscan.io: результат сканування | технології, ID, посилання сторінки | `https://urlscan.io/api/v1/result/{uuid}/` | безкоштовний | так: `"You're not logged in!"` | - | - | - | пошук без ключа вже використовується | - | не брати без ключа |
| AlienVault OTX, VirusTotal, SecurityTrails, BuiltWith | пасивний DNS, технології | - | ключ | OTX і VirusTotal так: 403 і 401 | - | - | - | уже відкинуто або платне | - | не брати |
| Cloudflare Radar | рейтинг | - | ключ | так: 403 | - | - | - | - | - | не брати |

Технології сайту без відкриття самого сайту: лише з архівної копії (заголовки `generator`, шляхи `/wp-content/`, `/_next/` тощо). Без ключа іншого джерела не знайдено.

### 2.5 IP

| Джерело | Дані | Ендпойнт | Ключ | Наживо | «є» / «немає» | Рівень | Шум | Застереження | Скл. | Рекомендація |
|---|---|---|---|---|---|---|---|---|---|---|
| Mnemonic Passive DNS | які домени вказували на IP і коли | `GET https://api.mnemonic.no/pdns/v3/{ip}?limit=100` | ні | так, 2026-12-16 | `"count":N`; для `203.0.113.77` теж знайдено 1 запис (сміттєвий SPF-домен) | Ф: «було в DNS» | середній: CDN і anycast дають тисячі доменів (`1.1.1.1` - `count` 1000+) | обрізати до N найсвіжіших | S | брати |
| Spamhaus DROP | мережа в списку «не маршрутизувати», ID SBL | `GET https://www.spamhaus.org/drop/drop_v4.json` (і `drop_v6.json`) | ні | так, 2026-12-16 | IP входить у `cidr` / не входить | Ф | низький | файл ~100 КБ; кешувати на добу | S | брати |
| Feodo Tracker (abuse.ch) | IP командних серверів ботнетів, назва шкідника, дати | `GET https://feodotracker.abuse.ch/downloads/ipblocklist.json` | ні | так, 2026-12-16 | є запис з `ip_address` / немає | Ф | низький | - | S | брати |
| SpamCop DNSBL | IP у списку спаму | `GET https://dns.google/resolve?name={зворотний IP}.bl.spamcop.net&type=A` | ні | так: тестова `127.0.0.2` → `127.0.0.2`, `1.1.1.1` → NXDOMAIN | `Status:0` з `Answer` / `Status:3` | Ф | низький | список короткочасний | S | брати |
| DroneBL | IP у списку зламаних хостів | те саме для `dnsbl.dronebl.org` | ні | так: тестова адреса повертає `127.0.0.1` | як вище | Ф | низький | - | S | брати |
| Spamhaus ZEN | - | DNS `zen.spamhaus.org` | безкоштовно лише через власний резолвер | так: через Google і системний резолвер повертає `127.255.255.254` (заборонено через публічні резолвери) | - | - | - | - | - | не брати |
| Діапазони хмар | провайдер, регіон, сервіс | `https://ip-ranges.amazonaws.com/ip-ranges.json` (2,8 МБ), `https://www.cloudflare.com/ips-v4` | ні | так, 2026-12-16 | IP у `ip_prefix` / ні | Ф | низький | кешувати; GCP (`gstatic.com/ipranges/cloud.json`) і Azure не перевірено | S | брати |
| PeeringDB | назва мережі, сайт, тип, IRR AS-SET, політика пірингу | `GET https://www.peeringdb.com/api/net?asn={asn}` | ні (ліміт без ключа) | так, 2026-12-16 | `"data":[{` / 404 `Entity not found` | Ф | низький | ASN брати з RIPEstat | S | брати |
| RIPEstat `maxmind-geo-lite` | країна й місто за GeoLite | `GET https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource={ip}` | ні | так, 2026-12-16 | `locations[]`; для anycast `country:"?"` | Г: геолокація приблизна | низький | постачальник уже використовується | S | брати |
| bgp.tools WHOIS | ASN, префікс, країна, назва AS | TCP 43 `bgp.tools`, запит ` -v {ip}` | ні | так, 2026-12-16 | рядок таблиці | Ф | низький | дублює RIPEstat | S | не брати |
| ip-api.com | геолокація, `proxy`, `hosting` | `http://ip-api.com/json/{ip}` | ні, лише HTTP і некомерційно | ні: тайм-аут з проксі | - | Г | - | лише HTTP | - | не перевірено |
| ipinfo.io | геолокація, ASN | `https://ipinfo.io/{ip}/json` | безкоштовний | так: 429 `Sign up at ipinfo.io` | - | - | - | без ключа ліміт вичерпано | - | не брати без ключа |
| ipapi.is | VPN, датацентр, проксі | `https://api.ipapi.is/?q={ip}` | ні (за документацією) | так: 403 з проксі | - | - | - | - | - | не перевірено |
| AbuseIPDB | скарги, оцінка | `https://api.abuseipdb.com/api/v2/check` | безкоштовний | так: 401 | - | Г | - | - | S | за ключем |
| Censys, ZoomEye, FOFA, Criminal IP, LeakIX | порти, сервіси | - | безкоштовний або платно | так: 403, 410 (`endpoint_retired`), «账号无效», 403, 401 | - | - | - | без ключа нічого | M | за ключем; Shodan уже є |
| HackerTarget `reverseiplookup` | домени на IP | `https://api.hackertarget.com/reverseiplookup/?q=` | ні | так | - | - | - | дублює THC | - | не брати |
| bgpview.io | - | - | - | так: домен не резолвиться (сервіс закрито) | - | - | - | - | - | не брати |
| Списки виходів Tor | - | `check.torproject.org/torbulkexitlist` | ні | так | - | - | - | Onionoo вже є | - | не брати |

### 2.6 Наскрізне

| Джерело | Дані | Ендпойнт | Ключ | Наживо | Рівень | Застереження | Рекомендація |
|---|---|---|---|---|---|---|---|
| Prozorro | закупівлі, учасники з ЄДРПОУ й контактами | `https://public-api.prozorro.gov.ua/api/2.5/tenders` | ні | так: працює лише стрічка змін; пошуку за ЄДРПОУ в публічному API немає; `prozorro.gov.ua/api/search/tenders` відповів 405 на GET | Ф | контакти в тендерах - робочі дані посадовців; дозволено законом про публічні закупівлі | не брати зараз: потрібен власний індекс (L) |
| ЄДРСР (судові рішення) | рішення за назвою або кодом | `reyestr.court.gov.ua` | ні | так: `robots.txt` відсутній (404); пошук - форма з POST | Ф | рішення знеособлені, пошук за людьми суперечить меті закону | не брати |
| Декларації НАЗК | декларації посадовців | `https://public-api.nazk.gov.ua/v2/documents/list?query=` | ні | так: 403 з проксі (ймовірно, обмеження за країною) | Ф | закон дозволяє публікацію, але це персональні дані; лише для публічних осіб | не перевірено; за прапорцем, якщо запрацює |
| ЄДР (data.gov.ua) | юрособи, ФОП, засновники, контакти | CKAN `package_search`, датасет `a1799820-195b-4982-8141-6e84f58103e7`, ZIP 327-481 МБ | ні | так, 2026-12-16 | Ф | ФОП - фізичні особи; лише масове завантаження | не брати в базу; можливий окремий режим з локальним індексом (L) |
| Пошукові оператори | `site:`, `intext:`, `filetype:` | через наявні Serper/Brave | ключ | вже є | Г | - | вже є; ідеї нижче |

Ідеї для пошукових запитів, яких ще немає (не перевірено, бо потрібен ключ): `"GTM-XXXX"` або `"UA-XXXX"` для зв'язку сайтів; `"{ЄДРПОУ}"` поза сайтом; `"{нік}" site:dou.ua OR site:djinni.co`; `"{email}" filetype:pdf`.

## 3. Відкинуте

| Джерело | Чому |
|---|---|
| Reddit (`/user/{nick}/about.json`) | 403 зі сторінкою захисту для обох ніків |
| PyPI (`/user/{nick}/`) | сторінка перевірки на бота (`_fs-ch-…`), однакова для справжнього й вигаданого ніка |
| Prom.ua (`{nick}.prom.ua`) | 429 «Bot protection» з reCAPTCHA |
| Freelancehunt, Opendatabot, YouControl, Clarity Project | Cloudflare «Just a moment…» |
| TryHackMe | «Vercel Security Checkpoint» |
| Djinni | профілі кандидатів не публічні; `robots.txt` забороняє `/q` і `/developers` |
| OLX-профілі | адреса профілю за числовим ID, не за ніком; оголошення вже шукає веб-пошук |
| Gitee | тайм-аут з'єднання |
| GitLab `.keys`, пошук користувачів | вимагають входу |
| Codeberg | 429, адресу проксі заблоковано |
| crates.io | 404 для обох ніків, позитив на нейтральних цілях не отримано |
| lore.kernel.org | `robots.txt` забороняє все для `*` |
| Libravatar | показує аватарки Gravatar через проксі, тобто дублює наявне |
| Duolingo за email і ніком | `{}` або `{"users":[]}` для всіх запитів |
| Pinterest `EmailExistsResource` | 403 `Invalid Resource Request` |
| Spamhaus ZEN | блокує запити через публічні резолвери |
| urlscan.io: результати | потрібен вхід |
| OpenAlex | не індексує email; без ключа - спільний бюджет на IP |
| kto-zvonil.com.ua | генерує сторінку для будь-якого номера, корисних даних немає |
| neberitrubku.ru, zvonili.com | російські сервіси; neberitrubku блокує сотні ботів у `robots.txt` |
| Перевірка месенджерів за номером | потребує акаунта |
| SMTP `RCPT TO` | прямий контакт із поштовим сервером цілі, тобто вже не пасивно |
| Microsoft `GetCredentialType` | частина форми входу |
| bgpview.io, timetravel.mementoweb.org, shrewdeye.app | домени не резолвляться |
| ZoomEye v1 | `endpoint_retired`; v2 потребує ключа |

Порівняння з утилітами (за документацією й пам'яттю, код цього разу не перевірено): SpiderFoot має модулі для Mnemonic, GLEIF, SpamCop, DroneBL, abuse.ch, HackerTarget, тобто ці джерела вже перевірені спільнотою. theHarvester бере піддомени з RapidDNS. Maigret витягує ID і посилання з профілів (`socid_extractor`), це схоже на наявні `details`. holehe і user-scanner здебільшого використовують форми відновлення пароля й реєстрації, тому з них можна брати лише перевірки на кшталт LastPass. Blackbird використовує дані WhatsMyName, які вже є.

## 4. Що з чого виводиться

```mermaid
flowchart LR
  D[Домен] -->|RDAP/WHOIS whois.ua| ORG[Організація, адреса]
  D -->|сторінки, пошук| EDR[ЄДРПОУ]
  EDR -->|GLEIF| LEI[LEI, юр. назва, материнська компанія]
  LEI --> ORG
  D -->|HackerTarget analyticslookup, архів| GA[ID GTM/GA/Pixel]
  GA -->|analyticslookup за ID| D2[Інші домени]
  D -->|Mnemonic pDNS, DNS| IP[IP]
  D -->|RapidDNS, crt.sh| SUB[Піддомени]
  D -->|resolveHandle| BSKY[Профіль Bluesky]
  D -->|HIBP за доменом| BR[Витік сайту]
  IP -->|Mnemonic pDNS| D2
  IP -->|RIPEstat| ASN[ASN]
  ASN -->|PeeringDB| NET[Мережа, сайт оператора]
  IP -->|DROP, Feodo, DNSBL, хмари| REP[Репутація, хмара]
  E[Email] -->|частина до @| N[Нік]
  E -->|mail-archive, ORCID| NAME[Ім'я, розсилки]
  E -->|домен| D
  N -->|LeetCode, Habr, Steam, Mastodon| NAME
  N -->|профілі| LINK[Посилання]
  LINK -->|verified_at, rel=me| N2[Пов'язаний акаунт ↔]
  N -->|GitHub .keys/.gpg| KEY[Відбиток ключа]
  KEY -->|той самий ключ| N2
  KEY -->|UID GPG| E
  P[Телефон] -->|ShouldIAnswer| REV[Відгуки]
  P -->|веб-пошук| D
```

Факт лишається фактом лише на першому кроці. Усе, що виведено через збіг ID аналітики, NS, ніка чи аватарки, - гіпотеза.

## 5. План впровадження

| Етап | Що | Файли | Зусилля |
|---|---|---|---|
| 1 | Нові правила для наявного механізму `sites.json`: LeetCode (потрібен POST з JSON, як у `emails.json`), Habr API, Steam XML, лічильники Telegram, `verified_at` Mastodon як `↔` | `sites.json`, `profile.go` (POST і `verified_at`) | M, 1 день |
| 2 | Домен: HIBP за доменом, Bluesky `resolveHandle`, Mnemonic pDNS, HackerTarget `analyticslookup` | `src_domain.go` або `src_more.go` | S кожне, разом 1 день |
| 3 | WHOIS `whois.ua:43` як запасний для RDAP 501 і GLEIF за ЄДРПОУ з «Власника сайту» | `src_domain.go`, `src_wide.go` | M, 1 день |
| 4 | IP: Mnemonic, PeeringDB (за ASN з RIPEstat), Spamhaus DROP, Feodo, SpamCop, DroneBL, діапазони AWS/Cloudflare з кешем на добу, RIPEstat GeoLite | `src_ip.go`, `src_more.go` | M, 1-1,5 дня |
| 5 | Email і телефон: mail-archive (гіпотеза), ShouldIAnswer (гіпотеза), LastPass у `emails.json` | `src_email.go`, `src_phone.go`, `emails.json` | S, пів дня |
| 6 | Прапорець або `--extended`: Roblox, AniList, Speedrun, Minecraft, пошук Mastodon по федерації, Tranco, Arquivo.pt, `findshareddns` | `src_extended.go` | M, 1 день |
| 7 | Зв'язок акаунтів за відбитком SSH/GPG-ключа й хешем аватарки (з відсіюванням стандартних) | `profile.go` | M-L, 2 дні |
| 8 | Перевірити з іншої адреси те, що тут не відповіло: ID аналітики з архіву Wayback, ip-api.com, ipapi.is, НАЗК | - | S |

Кожне джерело - з тестом розбору відповіді без мережі і з live-тестом на парі «справжнє / вигадане», як для наявних.
