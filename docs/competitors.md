# Порівняння з іншими утилітами

Перевірено 14.12.2026 за кодом проєктів, а джерела - живими запитами.

## Що в них узято

| Утиліта | Сильна сторона | Що взято в nyshka |
|---|---|---|
| [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) | 691 сайт із правилами «є» і «немає» | 267 сайтів, які пройшли відбір і живу перевірку |
| [Sherlock](https://github.com/sherlock-project/sherlock), [Maigret](https://github.com/soxoj/maigret) | сотні й тисячі сайтів для ніка | нічого: добрих правил WhatsMyName досить, а більший список без перевірки дає більше хибних збігів |
| [theHarvester](https://github.com/laramies/theHarvester), [subfinder](https://github.com/projectdiscovery/subfinder) | багато джерел піддоменів | Subdomain Center |
| [SpiderFoot](https://github.com/smicallef/spiderfoot) | найширший набір джерел; останній коміт у клоні 2023 року | ідея перевіряти репутацію: GreyNoise, StopForumSpam, вузли Tor |
| [PhoneInfoga](https://github.com/sundowndev/phoneinfoga) | розбір номера й пошукові запити | нічого: це вже є |
| [holehe](https://github.com/megadose/holehe), [user-scanner](https://github.com/kaifcodec/user-scanner) | показують, де зареєстровано email | нічого: питають форми реєстрації, входу й відновлення пароля |
| [GHunt](https://github.com/mxrch/GHunt) | дані акаунта Google | нічого: потрібен вхід у свій акаунт Google |

## Правила, за якими відбирали

- Джерело відкрите, відповідає без входу й відрізняє «немає» від помилки.
- Збіг ніка - це гіпотеза. Факт дає лише саме джерело, а не наш здогад.
- Кожне правило перевірено з двох боків: справжній нік і вигаданий.
- Помилку видно у звіті, вона не виглядає як «нічого немає».

## Відкинуто

| Джерело | Чому |
|---|---|
| AnubisDB | сміття для `example.com`, порожньо для справжнього домену |
| AlienVault OTX, URLhaus, пошук людей у GitLab | вимагають входу або ключа |
| Common Crawl, Columbus | не відповіли |
| LeakCheck, Hudson Rock | побудовані на самому вмісті витоків; для назв витоків досить XposedOrNot і Have I Been Pwned |

npm залишено, хоч він шукає за email неточно: порожня відповідь не означає, що акаунта немає. Зайвого він не додає, бо приймається лише точний збіг адреси.
