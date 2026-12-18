package main

import (
	"slices"
	"strings"
	"testing"
)

var (
	btcSeed  = Seed{KindWallet, "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"}
	ethSeed  = Seed{KindWallet, "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"}
	ensSeed  = Seed{KindWallet, "bob.eth"}
	tronSeed = Seed{KindWallet, "TNaRAoLUyYEV2uF7GUrzSjRQTU8v5ZJ5VR"}
)

func TestParseWallet(t *testing.T) {
	for raw, want := range map[string]string{
		"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa":         "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
		"BC1QXY2KGDYGJRSQTZQ2N0YRF2493P83KKFJHX0WLH": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
		"0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe": "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe",
		"Bob.ETH":                            "bob.eth",
		"TNaRAoLUyYEV2uF7GUrzSjRQTU8v5ZJ5VR": "TNaRAoLUyYEV2uF7GUrzSjRQTU8v5ZJ5VR",
	} {
		s, err := ParseSeed(raw, "")
		if err != nil || s != (Seed{KindWallet, want}) {
			t.Errorf("%s: %v %v", raw, s, err)
		}
	}
	if _, err := ParseSeed("0x123", KindWallet); err == nil {
		t.Error("a short address is accepted")
	}
	if s, _ := ParseSeed("bob", ""); s.Kind != KindNick {
		t.Error("a nick became a wallet")
	}
}

func TestBitcoin(t *testing.T) {
	got, f, err := stubRun(t, WalletSources(btcSeed), "mempool.space", btcSeed, map[string]Response{
		"https://mempool.space/api/address/" + btcSeed.Value:          ok(`{"chain_stats":{"funded_txo_sum":150000000,"spent_txo_sum":50000000,"tx_count":3},"mempool_stats":{"tx_count":0}}`),
		"https://mempool.space/api/address/" + btcSeed.Value + "/txs": ok(`[{"status":{"confirmed":true,"block_time":1700000000}},{"status":{"confirmed":true,"block_time":1600000000}}]`),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "tx_count=3", "received=1.5 BTC", "balance=1 BTC", "last_seen=2023-11-14")
	if f[0].Level != Fact || f[0].Evidence[0].URL != "https://mempool.space/address/"+btcSeed.Value {
		t.Error(f[0])
	}
	// An address that never received anything is empty, not a finding.
	if got, _, _ := one(t, WalletSources(btcSeed), "mempool.space", btcSeed, 200, `{"chain_stats":{"tx_count":0}}`); len(got) != 0 {
		t.Error(got)
	}
	if _, _, err := one(t, WalletSources(btcSeed), "mempool.space", btcSeed, 400, `Invalid Bitcoin address`); err == nil || !strings.Contains(err.Error(), "скопійовано") {
		t.Error("a bad checksum is not explained", err)
	}
	if slices.ContainsFunc(WalletSources(ethSeed), func(s Source) bool { return s.Name == "mempool.space" || s.Name == "TronGrid" }) {
		t.Error("asked about another chain")
	}
}

func TestEthereum(t *testing.T) {
	a := ethSeed.Value
	got, _, err := stubRun(t, WalletSources(ethSeed), "Blockscout", ethSeed, map[string]Response{
		"https://eth.blockscout.com/api/v2/addresses/" + a:               ok(`{"coin_balance":"1500000000123456789","ens_domain_name":"ef.eth","is_contract":false,"is_scam":true,"name":null,"public_tags":[{"display_name":"Ethereum Foundation"}]}`),
		"https://eth.blockscout.com/api/v2/addresses/" + a + "/counters": ok(`{"transactions_count":"42"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "ens=ef.eth", "tag=Ethereum Foundation", "blocklist=Blockscout: позначено як шахрайство", "balance=1.5 ETH", "tx_count=42")

	// An ENS name is resolved first; its records are set by the owner.
	routes := map[string]Response{
		"https://enstate.rs/n/bob.eth": ok(`{"name":"bob.eth","address":"` + a + `","records":{"com.github":"bobby","com.twitter":"bob_x","url":"https://bob.dev","email":"bob@example.com","description":"builder"}}`),
	}
	got, f, err := stubRun(t, WalletSources(ensSeed), "ENS", ensSeed, routes)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "wallet="+a, "nick=bobby", "link=https://x.com/bob_x", "link=https://bob.dev", "email=bob@example.com", "bio=builder")
	if f[1].Level != Fact || pageLink(f[1]) != "https://github.com/bobby" {
		t.Error(f[1])
	}
	if leads := NextSeeds(ensSeed, f); !slices.ContainsFunc(leads, func(l Lead) bool { return l.Seed == Seed{KindWallet, a} }) {
		t.Error("the address is not a lead", leads)
	}
}

func TestTron(t *testing.T) {
	got, _, err := stubRun(t, WalletSources(tronSeed), "TronGrid", tronSeed, map[string]Response{
		"https://api.trongrid.io/v1/accounts/" + tronSeed.Value: ok(`{"data":[{"balance":2500000,"create_time":1530168237000,"latest_opration_time":1781299806000,"trc20":[{"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t":"12345678"}]}],"success":true}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "balance=2.5 TRX", "balance=12.345678 USDT", "joined=2018-06-28", "last_seen=2026-06-12")
	if got, _, _ := one(t, WalletSources(tronSeed), "TronGrid", tronSeed, 200, `{"data":[],"success":true}`); len(got) != 0 {
		t.Error(got)
	}
}

func TestSanctions(t *testing.T) {
	got, _, err := stubRun(t, WalletSources(ethSeed), "Санкції OFAC", ethSeed, map[string]Response{
		"https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_ETH.txt": ok("0x0330070FD38Ec3bB94F58FA55D40368271E9e54A\n0xDE0B295669A9FD93D5F28D9EC85E40F4CB697BAE\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "blocklist=OFAC SDN: адреса в санкційному списку США")
}

func TestWalletKindEverywhere(t *testing.T) {
	if kindName("uk", KindWallet) != "гаманець" || !slices.Contains(allKinds, KindWallet) || sectionOf(KindWallet, "balance") != "wallet" || sectionOf(KindWallet, "tag") != "wallet" {
		t.Error("wallet is not wired in")
	}
	names := []string{}
	for _, s := range builtInSources(ethSeed) {
		names = append(names, s.Name)
	}
	for _, want := range []string{"Розбір адреси", "Blockscout", "ENS", "Санкції OFAC", "Telegram, пости", "Пошук у вебі"} {
		if !slices.Contains(names, want) {
			t.Error("no", want, names)
		}
	}
	got, _, _ := runSource(t, builtInSources(ensSeed), "Розбір адреси", &Env{}, ensSeed)
	wantList(t, got, "chain=Ethereum (ім'я ENS)")
}

func TestENSAnswerIsChecked(t *testing.T) {
	// The ENS service is not trusted: a bad address must not reach other requests or the report.
	got, _, _ := stubRun(t, WalletSources(ensSeed), "Blockscout", ensSeed, map[string]Response{
		"https://enstate.rs/n/bob.eth": ok(`{"name":"bob.eth","address":"../../admin?x=1"}`),
	})
	if len(got) != 0 {
		t.Error(got)
	}
	got, _, _ = stubRun(t, WalletSources(ensSeed), "ENS", ensSeed, map[string]Response{
		"https://enstate.rs/n/bob.eth": ok(`{"name":"bob.eth","address":"../../admin?x=1","records":{"com.github":"bobby"}}`),
	})
	if len(got) != 0 {
		t.Error(got)
	}
}
