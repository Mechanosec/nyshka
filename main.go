// nyshka collects open-source data about a domain, IP, nickname, email or phone.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"slices"
	"sync"
)

const usage = `Використання: nyshka [прапорці] <домен | IP | нік | email | телефон>
               nyshka ui      відкрити в браузері: пошук, історія, ключі

  --type ТИП   domain, ip, nick, email, phone, wallet (якщо тип вгадано неправильно)
  -o ФАЙЛ      зберегти HTML-звіт
  --deep       перевірити й знайдені зачіпки: один крок, до 5 штук
  --extended   для email: чи зайнята адреса на сайтах; для ніка: ще й дорослі,
               дейтингові, медичні, релігійні та політичні сайти
  --exact      шукати лише нік, як його введено: без схожих ніків і ніка без цифр
  --json       вивести JSON

Приклади:
  nyshka example.com
  nyshka --type nick ivan.dev
  nyshka 0671234567 -o report.html
`

func main() {
	store := userStore()
	env := &Env{Client: NewClient(), DNS: net.DefaultResolver, Getenv: store.Getenv, Store: store}
	env.Client.Spend, env.Client.Getenv = store.Spend, store.Getenv
	if _, err := store.Keys(); err != nil {
		fmt.Fprintln(os.Stderr, "Увага: ключі не прочитано:", err)
	}
	if _, err := store.Services(); err != nil {
		fmt.Fprintln(os.Stderr, "Увага: свої сервіси не прочитано:", err)
	}
	os.Exit(run(os.Args[1:], env, os.Stdout, os.Stderr))
}

// sourcesFor lists built-in sources and the user's own services for this kind.
func sourcesFor(env *Env, seed Seed) []Source {
	out := builtInSources(seed)
	if env.Exact {
		out = slices.DeleteFunc(out, func(s Source) bool { return s.Name == similarName })
	}
	if env.Extended {
		out = append(out, extendedSources(seed)...)
	}
	custom, _ := env.Store.Services()
	for _, c := range custom {
		if slices.Contains(c.Kinds, seed.Kind) && c.validate() == nil {
			out = append(out, c.source())
		}
	}
	return out
}

func builtInSources(seed Seed) []Source {
	switch seed.Kind {
	case KindDomain:
		return append(DomainSources(seed.Value), SearchSource())
	case KindIP:
		return append(IPSources(), SearchSource())
	case KindEmail:
		return append(EmailSources(), SearchSource())
	case KindPhone:
		return append(phoneSourcesFor(seed), SearchSource())
	case KindWallet:
		return append(WalletSources(seed), Source{Name: "Telegram, пости", Run: telegramPosts}, SearchSource())
	default:
		return append(NickSources(), Source{Name: "GitHub, ключі", Run: githubKeys}, Source{Name: "GitHub, пошти з комітів", Run: githubCommitEmails}, Source{Name: "Схожі ніки", Run: similarNicks}, Source{Name: "Telegram, пости", Run: telegramPosts}, Source{Name: "Duolingo", Run: duolingo}, whatsMyName(wmnName, wmnSites), whatsMyName(moreName, moreSites), leakCheckSource, SearchSource())
	}
}

func investigate(ctx context.Context, env *Env, seed Seed) Report {
	return RunAll(ctx, env, seed, sourcesFor(env, seed))
}

// goDeeper checks the seeds in parallel under one common limit of requests.
func goDeeper(ctx context.Context, env *Env, leads []Lead) []Report {
	shared := *env
	shared.Extended = false // the leads are guesses
	shared.slots = make(chan struct{}, maxParallel)
	out := make([]Report, len(leads))
	var wg sync.WaitGroup
	for i, l := range leads {
		wg.Go(func() {
			out[i] = investigate(ctx, &shared, l.Seed)
			out[i].From = &l.From
		})
	}
	wg.Wait()
	return out
}

// parseArgs allows flags after the seed; package flag alone stops at the first argument.
func parseArgs(fs *flag.FlagSet, args []string) (rest []string, err error) {
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func run(args []string, env *Env, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if len(args) > 0 && args[0] == "ui" {
		return runUI(ctx, args[1:], env, stderr, browser())
	}
	return runCtx(ctx, args, env, stdout, stderr)
}

func runCtx(ctx context.Context, args []string, env *Env, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nyshka", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	kind := fs.String("type", "", "")
	out := fs.String("o", "", "")
	asJSON := fs.Bool("json", false, "")
	deep := fs.Bool("deep", false, "")
	fs.BoolVar(&env.Extended, "extended", false, "")
	fs.BoolVar(&env.Exact, "exact", false, "")
	rest, err := parseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		return 2
	}
	if len(rest) != 1 {
		fs.Usage()
		if len(rest) > 1 {
			fmt.Fprintln(stderr, "\nПотрібна одна зачіпка. Номер із пробілами візьми в лапки.")
		}
		return 2
	}
	seed, err := ParseSeed(rest[0], Kind(*kind))
	if err != nil {
		fmt.Fprintln(stderr, "Помилка:", err)
		return 2
	}
	if *out != "" {
		if _, err := os.Lstat(*out); err == nil {
			fmt.Fprintf(stderr, "Помилка: файл %s уже існує\n", *out)
			return 2
		}
	}

	sources := sourcesFor(env, seed)
	fmt.Fprintf(stderr, "Перевіряю %s (%s), джерел: %d…\n", seed.Value, kindName("uk", seed.Kind), len(sources))
	report := investigate(ctx, env, seed)
	if *deep && ctx.Err() == nil {
		next := pickDeep(NextSeeds(seed, report.Findings))
		fmt.Fprintf(stderr, "Перевіряю знайдені зачіпки: %d…\n", len(next))
		report.Deeper = goDeeper(ctx, env, next)
	}
	LinkAvatars(&report)

	code := 0
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "Перервано: результат неповний.")
		code = 1
	}
	if report.AllFailed(sources) {
		fmt.Fprintln(stderr, "Жодне мережеве джерело не відповіло.")
		code = 1
	}
	render := RenderText
	if *asJSON {
		render = RenderJSON
	}
	if err := render(stdout, report); err != nil {
		fmt.Fprintln(stderr, "Помилка виводу:", err)
		code = 1
	}
	if *out != "" {
		if err := WriteReport(*out, report); err != nil {
			fmt.Fprintln(stderr, "Не вдалося зберегти звіт:", err)
			return 1
		}
		fmt.Fprintln(stderr, "Звіт збережено:", *out)
	}
	return code
}
