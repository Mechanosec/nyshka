package main

import (
	"fmt"
	"strings"
	"testing"
)

var ipSeed = Seed{KindIP, "1.1.1.1"}

func TestInternetDB(t *testing.T) {
	const u = "https://internetdb.shodan.io/1.1.1.1"
	body := `{"ports":[53],"vulns":["CVE-2020-0001"],"hostnames":["one.one.one.one"],"tags":["cdn"]}`
	got, f, err := runSource(t, IPSources(), "Shodan InternetDB", &Env{Client: stubClient(t, map[string]Response{u: {200, []byte(body)}})}, ipSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "port=53", "host=one.one.one.one", "tag=cdn", "vuln=CVE-2020-0001")
	if f[0].Level != Fact || f[3].Level != Hypothesis {
		t.Errorf("levels: %+v", f)
	}
	got, _, err = runSource(t, IPSources(), "Shodan InternetDB", &Env{Client: stubClient(t, map[string]Response{u: {404, nil}})}, ipSeed)
	if err != nil || len(got) != 0 {
		t.Error(got, err)
	}
}

func TestShodanKey(t *testing.T) {
	if _, _, err := runSource(t, IPSources(), "Shodan", &Env{Client: stubClient(t, nil)}, ipSeed); err != ErrNoKey {
		t.Fatal(err)
	}
	env := &Env{
		Client: stubClient(t, map[string]Response{"https://api.shodan.io/shodan/host/1.1.1.1?key=SEC+RET": {200,
			[]byte(`{"ports":[443],"org":"Cloudflare","os":null,"hostnames":["one.one.one.one"]}`)}}),
		Getenv: func(k string) string { return map[string]string{"NYSHKA_SHODAN_KEY": "SEC RET"}[k] },
	}
	got, f, err := runSource(t, IPSources(), "Shodan", env, ipSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "port=443", "host=one.one.one.one", "org=Cloudflare")
	if f[0].Evidence[0].URL != "https://www.shodan.io/host/1.1.1.1" || strings.Contains(fmt.Sprint(f), "SEC") {
		t.Errorf("%+v", f)
	}
}

// RIPE lists maintainers as registrants too; only an organization is an owner.
func TestIPOwnerIsOrganization(t *testing.T) {
	const person = `{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","mnt-x"],["kind",{},"text","individual"]]]}`
	const org = `{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","X LLC"],["kind",{},"text","org"]]]}`
	for entities, want := range map[string][]string{
		person + "," + org: {"network=N (a - b)", "owner=X LLC"},
		person:             {"network=N (a - b)"},
	} {
		body := `{"name":"N","startAddress":"a","endAddress":"b","entities":[` + entities + `]}`
		env := &Env{Client: stubClient(t, map[string]Response{"https://rdap.org/ip/1.1.1.1": {200, []byte(body)}})}
		got, _, err := runSource(t, IPSources(), "RDAP", env, ipSeed)
		if err != nil {
			t.Fatal(err)
		}
		wantList(t, got, want...)
	}
}

func TestIPRegistryAndPTR(t *testing.T) {
	body := `{"name":"APNIC-LABS","country":"AU","startAddress":"1.1.1.0","endAddress":"1.1.1.255",
"entities":[{"roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","Abuse"]]]},{"roles":["registrant"],"vcardArray":["vcard",[["kind",{},"text","org"],["fn",{},"text","APNIC Research"]]]}]}`
	env := &Env{Client: stubClient(t, map[string]Response{"https://rdap.org/ip/1.1.1.1": {200, []byte(body)}}), DNS: fakeDNS{ptr: []string{"one.one.one.one."}}}
	got, _, err := runSource(t, IPSources(), "RDAP", env, ipSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "network=APNIC-LABS (1.1.1.0 - 1.1.1.255)", "owner=APNIC Research", "country=AU")
	got, _, err = runSource(t, IPSources(), "Зворотний DNS", env, ipSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "host=one.one.one.one")
}
