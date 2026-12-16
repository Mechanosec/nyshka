package main

// Crypto wallets: public blockchain explorers, ENS records and sanctions lists. No keys.

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

var (
	btcRe  = regexp.MustCompile(`^([13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[ac-hj-np-z02-9]{11,71})$`)
	ethRe  = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)
	tronRe = regexp.MustCompile(`^T[1-9A-HJ-NP-Za-km-z]{33}$`)
	ensRe  = regexp.MustCompile(`^([a-z0-9-]+\.)+eth$`)
)

// chainOf names the network of a normalized wallet: btc, eth, ens or tron; "" if it is none.
func chainOf(s string) string {
	switch {
	case btcRe.MatchString(s):
		return "btc"
	case ethRe.MatchString(s):
		return "eth"
	case ensRe.MatchString(s):
		return "ens"
	case tronRe.MatchString(s):
		return "tron"
	}
	return ""
}

func parseWallet(s string) (string, error) {
	if low := strings.ToLower(s); strings.HasPrefix(low, "bc1") || strings.HasSuffix(low, ".eth") {
		s = low
	}
	if chainOf(s) == "" {
		return "", fmt.Errorf("не схоже на адресу Bitcoin, Ethereum (0x… чи ім'я .eth) або Tron: %q", s)
	}
	return s, nil
}

var chainNames = map[string]string{"btc": "Bitcoin", "eth": "Ethereum", "ens": "Ethereum (ім'я ENS)", "tron": "Tron"}

func explorer(s string) string {
	switch chainOf(s) {
	case "btc":
		return "https://mempool.space/address/" + s
	case "eth":
		return "https://eth.blockscout.com/address/" + s
	case "ens":
		return "https://app.ens.domains/" + s
	}
	return "https://tronscan.org/#/address/" + s
}

// amount writes an integer amount of the smallest units as a decimal without trailing zeros.
func amount(units *big.Int, decimals int, coin string) string {
	s := new(big.Rat).SetFrac(units, new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(decimals)), nil)).FloatString(min(decimals, 8)) // 8 digits are enough to read
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return s + " " + coin
}

// WalletSources are the sources for the wallet's own network: the others would only add "nothing found".
func WalletSources(seed Seed) []Source {
	chain := chainOf(seed.Value)
	on := map[string]string{"mempool.space": "btc", "Blockscout": "eth ens", "ENS": "eth ens", "TronGrid": "tron"}
	return slices.DeleteFunc([]Source{
		{Name: "Розбір адреси", Local: true, Run: func(_ context.Context, _ *Env, seed Seed) ([]Finding, error) {
			return []Finding{fact("chain", chainNames[chainOf(seed.Value)], "")}, nil
		}},
		{Name: "mempool.space", Run: mempool},
		{Name: "Blockscout", Run: blockscout},
		{Name: "ENS", Run: ens},
		{Name: "TronGrid", Run: tronGrid},
		{Name: "Санкції OFAC", Run: sanctions},
	}, func(s Source) bool { return on[s.Name] != "" && !strings.Contains(on[s.Name], chain) })
}

func mempool(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	if chainOf(seed.Value) != "btc" {
		return nil, nil
	}
	api := "https://mempool.space/api/address/" + seed.Value
	r, err := env.Client.Get(ctx, api, nil)
	if err != nil {
		return nil, err
	}
	if r.Status == 400 { // the checksum is wrong: a typo or a cut address
		return nil, emptyNote("мережа не приймає цю адресу, перевір, чи її скопійовано повністю")
	}
	var a struct {
		Chain_Stats struct{ Funded_Txo_Sum, Spent_Txo_Sum, Tx_Count int64 }
	}
	if err := decode(r, &a); err != nil || a.Chain_Stats.Tx_Count == 0 {
		return nil, err
	}
	link, st := explorer(seed.Value), a.Chain_Stats
	out := []Finding{
		fact("tx_count", fmt.Sprint(st.Tx_Count), link),
		fact("received", amount(big.NewInt(st.Funded_Txo_Sum), 8, "BTC"), link),
		fact("balance", amount(big.NewInt(st.Funded_Txo_Sum-st.Spent_Txo_Sum), 8, "BTC"), link),
	}
	r, err = env.Client.Get(ctx, api+"/txs", nil)
	if err != nil {
		return out, err
	}
	var txs []struct{ Status struct{ Block_Time int64 } }
	if err := decode(r, &txs); err != nil {
		return out, err
	}
	if len(txs) > 0 && txs[0].Status.Block_Time > 0 {
		out = append(out, fact("last_seen", day(fmt.Sprint(txs[0].Status.Block_Time)), link))
	}
	return out, nil
}

// ensName resolves an ENS name, or reads the name of an address, with the records the owner set.
type ensProfile struct {
	Name, Address string
	Records       map[string]string
}

func ensLookup(ctx context.Context, env *Env, value string) (*ensProfile, error) {
	path := "a/"
	if chainOf(value) == "ens" {
		path = "n/"
	}
	r, err := env.Client.Get(ctx, "https://enstate.rs/"+path+url.PathEscape(value), nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	var p ensProfile
	if err := decode(r, &p); err != nil || !ethRe.MatchString(p.Address) { // the answer goes into other requests
		return nil, err
	}
	return &p, nil
}

// ethAddress is the address of an Ethereum wallet; an ENS name is resolved. "" when there is none.
func ethAddress(ctx context.Context, env *Env, seed Seed) (string, error) {
	switch chainOf(seed.Value) {
	case "eth":
		return seed.Value, nil
	case "ens":
		p, err := ensLookup(ctx, env, seed.Value)
		if p == nil {
			return "", err
		}
		return p.Address, nil
	}
	return "", nil
}

func ens(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	if c := chainOf(seed.Value); c != "eth" && c != "ens" {
		return nil, nil
	}
	p, err := ensLookup(ctx, env, seed.Value)
	if p == nil {
		return nil, err
	}
	link := "https://app.ens.domains/" + p.Name
	var out []Finding
	if chainOf(seed.Value) == "ens" {
		out = append(out, fact("wallet", p.Address, link))
	} else if p.Name != "" {
		out = append(out, fact("ens", p.Name, link))
	}
	rec := p.Records
	if nick := rec["com.github"]; nick != "" {
		out = append(out, fact("nick", nick, "https://github.com/"+url.PathEscape(nick)))
	}
	if x := rec["com.twitter"]; x != "" {
		out = append(out, fact("link", "https://x.com/"+url.PathEscape(x), link))
	}
	if u := webURL(rec["url"]); u != "" {
		out = append(out, fact("link", u, link))
	}
	if e := strings.ToLower(rec["email"]); realEmail(e) {
		out = append(out, fact("email", e, link))
	}
	if d := strings.TrimSpace(rec["description"]); d != "" {
		out = append(out, fact("bio", d, link))
	}
	return out, nil
}

func blockscout(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	addr, err := ethAddress(ctx, env, seed)
	if addr == "" {
		return nil, err
	}
	api := "https://eth.blockscout.com/api/v2/addresses/" + addr
	r, err := env.Client.Get(ctx, api, nil)
	if err != nil || r.Status == 404 {
		return nil, err
	}
	var a struct {
		Coin_Balance, Ens_Domain_Name, Name string
		Is_Contract, Is_Scam                bool
		Public_Tags                         []struct{ Display_Name string }
	}
	if err := decode(r, &a); err != nil {
		return nil, err
	}
	link := explorer(addr)
	var out []Finding
	if a.Ens_Domain_Name != "" && a.Ens_Domain_Name != seed.Value {
		out = append(out, fact("ens", a.Ens_Domain_Name, link))
	}
	if a.Name != "" {
		out = append(out, fact("tag", a.Name, link))
	}
	for _, t := range a.Public_Tags {
		out = append(out, fact("tag", t.Display_Name, link))
	}
	if a.Is_Contract {
		out = append(out, fact("tag", "смарт-контракт", link))
	}
	if a.Is_Scam {
		out = append(out, fact("blocklist", "Blockscout: позначено як шахрайство", link))
	}
	if b, ok := new(big.Int).SetString(a.Coin_Balance, 10); ok && b.Sign() > 0 {
		out = append(out, fact("balance", amount(b, 18, "ETH"), link))
	}
	r, err = env.Client.Get(ctx, api+"/counters", nil)
	if err != nil {
		return out, err
	}
	var c struct{ Transactions_Count string }
	if err := decode(r, &c); err != nil {
		return out, err
	}
	if c.Transactions_Count != "" && c.Transactions_Count != "0" {
		out = append(out, fact("tx_count", c.Transactions_Count, link))
	}
	return out, nil
}

const usdtTron = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"

func tronGrid(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	if chainOf(seed.Value) != "tron" {
		return nil, nil
	}
	r, err := env.Client.Get(ctx, "https://api.trongrid.io/v1/accounts/"+seed.Value, nil)
	if err != nil {
		return nil, err
	}
	var body struct {
		Data []struct {
			Balance                           int64
			Create_Time, Latest_Opration_Time int64
			TRC20                             []map[string]string
		}
	}
	if err := decode(r, &body); err != nil || len(body.Data) == 0 {
		return nil, err
	}
	a, link := body.Data[0], explorer(seed.Value)
	var out []Finding
	if a.Balance > 0 {
		out = append(out, fact("balance", amount(big.NewInt(a.Balance), 6, "TRX"), link))
	}
	for _, t := range a.TRC20 {
		if v, ok := new(big.Int).SetString(t[usdtTron], 10); ok && v.Sign() > 0 {
			out = append(out, fact("balance", amount(v, 6, "USDT"), link))
		}
	}
	for _, d := range [][2]any{{"joined", a.Create_Time}, {"last_seen", a.Latest_Opration_Time}} {
		if ms := d[1].(int64); ms > 0 {
			out = append(out, fact(d[0].(string), day(fmt.Sprint(ms)), link))
		}
	}
	return out, nil
}

// sanctions checks the OFAC SDN addresses, kept as plain lists by a public project.
func sanctions(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	addr, list := seed.Value, ""
	switch chainOf(addr) {
	case "btc":
		list = "XBT"
	case "tron":
		list = "TRX"
	default:
		var err error
		if addr, err = ethAddress(ctx, env, seed); addr == "" {
			return nil, err
		}
		list = "ETH"
	}
	r, err := env.Client.GetList(ctx, "https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_"+list+".txt")
	if err != nil {
		return nil, err
	}
	if err := r.Err(); err != nil {
		return nil, err
	}
	lines := bufio.NewScanner(bytes.NewReader(r.Body))
	for lines.Scan() {
		if strings.EqualFold(strings.TrimSpace(lines.Text()), addr) {
			return []Finding{fact("blocklist", "OFAC SDN: адреса в санкційному списку США", "https://sanctionssearch.ofac.treas.gov/")}, nil
		}
	}
	return nil, nil
}
