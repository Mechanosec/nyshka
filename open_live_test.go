//go:build live

package main

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"
)

// TestLiveOpen runs each source from data-sources-research.md on a real and a made-up neutral target.
// Run: go test -tags live -run TestLiveOpen -v .
func TestLiveOpen(t *testing.T) {
	env := &Env{Client: NewClient(), DNS: net.DefaultResolver, Getenv: func(string) string { return "" }}
	all := func(s Seed) []Source { return slices.Concat(builtInSources(s), extendedSources(s)) }
	for _, c := range []struct {
		source     string
		real, fake Seed
	}{
		{"WHOIS .ua", Seed{KindDomain, "kyivstar.ua"}, Seed{KindDomain, "zq7xk2vnyshka9.com.ua"}},
		{"HackerTarget, аналітика", Seed{KindDomain, "kyivstar.ua"}, Seed{KindDomain, "zq7xk2vnyshka9.com.ua"}},
		{"Mnemonic PDNS", Seed{KindDomain, "kyivstar.ua"}, Seed{KindDomain, "zq7xk2vnyshka9.com.ua"}},
		{"HIBP, витоки сайту", Seed{KindDomain, "linkedin.com"}, Seed{KindDomain, "kyivstar.ua"}},
		{"Bluesky (домен)", Seed{KindDomain, "bsky.app"}, Seed{KindDomain, "kyivstar.ua"}},
		{"RapidDNS", Seed{KindDomain, "kyivstar.ua"}, Seed{KindDomain, "zq7xk2vnyshka9.com.ua"}},
		{"Arquivo.pt", Seed{KindDomain, "kyivstar.ua"}, Seed{KindDomain, "zq7xk2vnyshka9.com.ua"}},
		{"HackerTarget, спільні DNS", Seed{KindDomain, "kyivstar.ua"}, Seed{KindDomain, "zq7xk2vnyshka9.com.ua"}},
		{"Mnemonic PDNS", Seed{KindIP, "94.153.166.232"}, Seed{}}, // even documentation ranges have junk SPF records
		{"Spamhaus DROP", Seed{KindIP, "1.10.16.1"}, Seed{KindIP, "1.1.1.1"}},
		{"Списки спаму", Seed{KindIP, "127.0.0.2"}, Seed{KindIP, "1.1.1.1"}},
		{"Хмари", Seed{KindIP, "3.5.140.1"}, Seed{KindIP, "1.1.1.1"}},
		{"PeeringDB", Seed{KindIP, "1.1.1.1"}, Seed{KindIP, "203.0.113.77"}},
		{"RIPEstat, геолокація", Seed{KindIP, "94.153.166.232"}, Seed{KindIP, "203.0.113.77"}},
		{"Feodo Tracker", Seed{}, Seed{KindIP, "1.1.1.1"}},
		{"GitHub, ключі", Seed{KindNick, "torvalds"}, Seed{KindNick, "zq7xk2vnyshka9"}},
		{"Fediverse", Seed{KindNick, "nasa"}, Seed{KindNick, "zq7xk2vnyshka9"}},
		{"mail-archive", Seed{KindEmail, "torvalds@linux-foundation.org"}, Seed{KindEmail, "zq7xk2vnyshka9@gmail.com"}},
		{"ORCID", Seed{}, Seed{KindEmail, "zq7xk2vnyshka9@gmail.com"}},
		{"XposedOrNot", Seed{KindEmail, "test@gmail.com"}, Seed{KindEmail, "zq7xk2vnyshka9@gmail.com"}},
		{"LeakCheck", Seed{KindEmail, "test@gmail.com"}, Seed{KindEmail, "zq7xk2vnyshka9@gmail.com"}},
		{"Схожі ніки", Seed{KindNick, "nasa"}, Seed{KindNick, "zq7xk2vnyshka9"}},
		{"Telegram, пости", Seed{KindNick, "nasa"}, Seed{KindNick, "zq7xk2vnyshka9"}},
		{"LeakCheck", Seed{KindPhone, "+380800300466"}, Seed{KindPhone, "+380445550100"}},
		{"mempool.space", Seed{KindWallet, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"}, Seed{}}, // a made-up address fails its checksum
		{"Blockscout", Seed{KindWallet, "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"}, Seed{}},
		{"ENS", Seed{KindWallet, "ens.eth"}, Seed{KindWallet, "zq7xk2vnyshka9.eth"}},
		{"TronGrid", Seed{KindWallet, "TA3rH2A7iHnm6pKH8gr9cK1EZnShnmZdFg"}, Seed{}},
		{"Санкції OFAC", Seed{KindWallet, "TA3rH2A7iHnm6pKH8gr9cK1EZnShnmZdFg"}, Seed{KindWallet, "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"}},
		{"ShouldIAnswer", Seed{KindPhone, "+380800300466"}, Seed{KindPhone, "+380440000000"}},
	} {
		t.Run(c.source+" "+c.real.Value, func(t *testing.T) {
			for _, seed := range []Seed{c.real, c.fake} {
				if seed.Value == "" { // no neutral target is listed there
					continue
				}
				i := slices.IndexFunc(all(seed), func(s Source) bool { return s.Name == c.source })
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				f, err := all(seed)[i].Run(ctx, env, seed)
				cancel()
				for _, x := range f[:min(5, len(f))] {
					t.Logf("%s: %s = %s", seed.Value, x.Type, x.Value)
				}
				if err != nil || (len(f) > 0) != (seed == c.real) {
					t.Errorf("%s: %d findings, err %v", seed.Value, len(f), err)
				}
			}
		})
	}
}
