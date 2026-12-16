package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestRDAPOwner(t *testing.T) {
	card := func(role, fn, org, email string) string {
		return `{"roles":["` + role + `"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","` + fn + `"],["org",{},"text","` + org + `"],
			["adr",{},"text",["","","Kreontos, 3","Nicosia","","1077","Cyprus"]],["email",{},"text","` + email + `"]]]}`
	}
	body := `{"entities":[` + card("registrar", "Reg LLC", "Reg LLC", "abuse@reg.test") + `,` + card("registrant", "not published", "ROZETKA LIMITED", "domains@example.com") + `,` +
		card("technical", "Bob", "Other", "tech@example.com") + `]}`
	env := &Env{Client: stubClient(t, map[string]Response{"https://rdap.org/domain/example.com": {200, []byte(body)}})}
	got, err := domainRun(t, "RDAP", "example.com", env)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "registrar=Reg LLC", "site_owner=ROZETKA LIMITED", "address=Kreontos, 3, Nicosia, 1077, Cyprus", "email=domains@example.com")
	// Privacy services hide the owner behind their own data.
	hidden := `{"entities":[` + card("registrant", "REDACTED FOR PRIVACY", "Privacy service provided by Withheld for Privacy ehf", "Redacted for privacy") + `]}`
	env = &Env{Client: stubClient(t, map[string]Response{"https://rdap.org/domain/example.com": {200, []byte(hidden)}})}
	if got, _ := domainRun(t, "RDAP", "example.com", env); len(got) != 0 {
		t.Error(got)
	}
}

func certDER(t *testing.T, org, name string) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name, Organization: []string{org}},
		DNSNames: []string{name}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestCertificateOwner(t *testing.T) {
	body := `[{"cert_der":"` + certDER(t, "PayPal, Inc.", "example.com") + `"},{"cert_der":"` + certDER(t, "Stranger Ltd", "other.test") + `"},{"cert_der":"bad"}]`
	got, f, err := domainOne(t, "Власник у сертифікаті", 200, body)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "site_owner=PayPal, Inc.")
	if f[0].Level != Fact {
		t.Error(f[0])
	}
}

func TestSearchFindsCompanyCode(t *testing.T) {
	var asked []string
	body := `{"organic":[{"title":"Публічна оферта","link":"https://example.com/oferta","snippet":"ТОВ «Приклад Груп», код ЄДРПОУ 12345678, Київ"},
		{"title":"Інше","link":"https://example.com/x","snippet":"номер замовлення 87654321"}]}`
	got, _, err := runSource(t, builtInSources(domainSeed), searchName, searchEnv("NYSHKA_SERPER_KEY", 200, body, &asked), domainSeed)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(got, "\n"), "company_code=12345678") || strings.Contains(strings.Join(got, "\n"), "company_code=87654321") {
		t.Error(got)
	}
	if !strings.Contains(strings.Join(got, "\n"), "site_owner=ТОВ «Приклад Груп»") {
		t.Error(got)
	}
	if !strings.Contains(strings.ReplaceAll(strings.Join(asked, "\n"), `\"`, `"`), "site:example.com (ЄДРПОУ") {
		t.Error(asked)
	}
	if l := pageLink(guess("company_code", "12345678", "https://example.com/oferta")); l != "https://opendatabot.ua/c/12345678" {
		t.Error(l)
	}
}
