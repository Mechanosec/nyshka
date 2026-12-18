package main

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

var usSeed = Seed{KindPhone, "+12015550123"}

func keyEnv(t *testing.T, name, key string, handle func(*http.Request) (int, string)) *Env {
	return &Env{
		Client: fakeClient(func(r *http.Request) (*http.Response, error) { return reply(handle(r)), nil }),
		Getenv: func(k string) string {
			if k == name {
				return key
			}
			return ""
		},
	}
}

func TestIPQS(t *testing.T) {
	if _, _, err := runSource(t, PhoneSources(), "IPQualityScore", &Env{Client: stubClient(t, nil)}, usSeed); err != ErrNoKey {
		t.Fatal(err)
	}
	body := `{"success":true,"valid":true,"fraud_score":88,"recent_abuse":true,"VOIP":false,"prepaid":true,"risky":true,"leaked":true,"spammer":false,
		"name":"Jane Roe, J Roe","carrier":"Verizon Wireless","line_type":"Wireless","city":"Hoboken","region":"NJ","active_status":"Active Line",
		"associated_email_addresses":{"status":"Associated emails found.","emails":["jane@example.com"]}}`
	var asked string
	env := keyEnv(t, "NYSHKA_IPQS_KEY", "k/1", func(r *http.Request) (int, string) { asked = r.URL.String(); return 200, body })
	got, f, err := runSource(t, PhoneSources(), "IPQualityScore", env, usSeed)
	if err != nil {
		t.Fatal(err)
	}
	if asked != "https://www.ipqualityscore.com/api/json/phone/k%2F1/12015550123" {
		t.Error(asked)
	}
	wantList(t, got, "name=Jane Roe", "name=J Roe", "email=jane@example.com", "carrier=Verizon Wireless", "line_type=Wireless",
		"location=Hoboken, NJ", "rating=ризик 88/100 (високий) · недавні зловживання · є у витоках · передплачений · лінія: Active Line")
	for _, x := range f {
		if x.Level != Hypothesis || strings.Contains(x.Evidence[0].URL, "k/1") || strings.Contains(x.Evidence[0].URL, "k%2F1") {
			t.Errorf("%+v", x)
		}
	}
	// A refusal says why, and never shows the key.
	env = keyEnv(t, "NYSHKA_IPQS_KEY", "k1secret99", func(*http.Request) (int, string) {
		return 200, `{"success":false,"message":"Invalid or unauthorized key k1secret99."}`
	})
	if _, _, err := runSource(t, PhoneSources(), "IPQualityScore", env, usSeed); err == nil || strings.Contains(err.Error(), "k1secret99") {
		t.Error(err)
	}
}

func TestTwilio(t *testing.T) {
	if _, _, err := runSource(t, PhoneSources(), "Twilio Lookup", &Env{Client: stubClient(t, nil)}, usSeed); err != ErrNoKey {
		t.Fatal(err)
	}
	body := `{"valid":true,"caller_name":{"caller_name":"ACME PLUMBING","caller_type":"BUSINESS","error_code":null},
		"line_type_intelligence":{"carrier_name":"T-Mobile USA, Inc.","type":"mobile","error_code":null}}`
	var asked, user, pass string
	env := keyEnv(t, "NYSHKA_TWILIO_KEY", "SK1:secret", func(r *http.Request) (int, string) {
		asked = r.URL.String()
		user, pass, _ = r.BasicAuth()
		return 200, body
	})
	got, _, err := runSource(t, PhoneSources(), "Twilio Lookup", env, usSeed)
	if err != nil {
		t.Fatal(err)
	}
	if asked != "https://lookups.twilio.com/v2/PhoneNumbers/%2B12015550123?Fields=caller_name%2Cline_type_intelligence" || user != "SK1" || pass != "secret" {
		t.Error(asked, user, pass)
	}
	wantList(t, got, "org=ACME PLUMBING", "carrier=T-Mobile USA, Inc.", "line_type=mobile")

	// Outside the US there is no caller name, so only the line type is asked for and paid.
	asked = ""
	if _, _, err := runSource(t, PhoneSources(), "Twilio Lookup", env, phoneSeed); err != nil || !strings.HasSuffix(asked, "?Fields=line_type_intelligence") {
		t.Error(asked, err)
	}
	env = keyEnv(t, "NYSHKA_TWILIO_KEY", "nocolon", func(*http.Request) (int, string) { return 200, body })
	if _, _, err := runSource(t, PhoneSources(), "Twilio Lookup", env, usSeed); err == nil {
		t.Error("a key without the secret was used")
	}
	env = keyEnv(t, "NYSHKA_TWILIO_KEY", "SK1:secret", func(*http.Request) (int, string) { return 401, `{"code":20003}` })
	if _, _, err := runSource(t, PhoneSources(), "Twilio Lookup", env, usSeed); err != errBadKey {
		t.Error(err)
	}
}

func TestBrokerKeysCheck(t *testing.T) {
	refused := keyEnv(t, "", "", func(*http.Request) (int, string) {
		return 200, `{"success":false,"message":"Invalid or unauthorized key. Please check the API key and try again."}`
	})
	if err := find(t, "NYSHKA_IPQS_KEY").checkKey(t.Context(), refused, "k"); err != errBadKey {
		t.Error(err)
	}
	// Any other refusal (no credits, a plan without this API) is not a bad key: say what the service said.
	limited := keyEnv(t, "", "", func(*http.Request) (int, string) {
		return 200, `{"success":false,"message":"You have insufficient credits to make this query."}`
	})
	if err := find(t, "NYSHKA_IPQS_KEY").checkKey(t.Context(), limited, "k"); err == nil || err == errBadKey || !strings.Contains(err.Error(), "insufficient credits") {
		t.Error(err)
	}
	var user string
	accepted := keyEnv(t, "", "", func(r *http.Request) (int, string) { user, _, _ = r.BasicAuth(); return 200, `{"valid":true}` })
	if err := find(t, "NYSHKA_TWILIO_KEY").checkKey(t.Context(), accepted, "SK1:s"); err != nil || user != "SK1" {
		t.Error(err, user)
	}
}

// Every built-in service says whether it costs money and what the free part gives.
func TestServicesSayThePrice(t *testing.T) {
	for _, s := range services {
		if s.Cost[0] == "" || s.Cost[1] == "" || s.What[1] == "" {
			t.Error(s.Name, "has no price")
		}
	}
	var b strings.Builder
	if err := uiTmpls["uk"].ExecuteTemplate(&b, "services", map[string]any{"Title": "Сервіси", "Data": map[string]any{"Built": []keyState{{Service: services[0]}}}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `class="cost free"`) || !strings.Contains(b.String(), "2500") {
		t.Error(b.String())
	}
}

// Run out of credits is not a failure of the service: the source is skipped and says why, in Ukrainian.
func TestIPQSOutOfCredits(t *testing.T) {
	env := keyEnv(t, "NYSHKA_IPQS_KEY", "k", func(*http.Request) (int, string) {
		return 200, `{"success":false,"message":"You have insufficient credits to make this query. Please contact IPQualityScore support if this error persists."}`
	})
	i := slices.IndexFunc(PhoneSources(), func(s Source) bool { return s.Name == "IPQualityScore" })
	_, res := runOne(t.Context(), env, usSeed, PhoneSources()[i])
	if res.Status != Skipped || !strings.Contains(res.Reason, "кредит") {
		t.Errorf("%+v", res)
	}
}

// Sources without a key are not a problem to look into: they get their own quiet line.
func TestKeylessSourcesApart(t *testing.T) {
	r := Report{Seed: phoneSeed, Sources: []SourceResult{{"Twilio Lookup", Skipped, ErrNoKey.Error()}, {"Довідник", Skipped, errRobot.Error()}}}
	var b strings.Builder
	if err := renderHTML(&b, r, "", nil); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	if !strings.Contains(page, "Без ключа") || strings.Contains(page, "відкрий сторінку") {
		t.Error(page[strings.Index(page, `id="sources"`):])
	}
	skipped := page[strings.Index(page, "<h3>Пропущено</h3>"):]
	if strings.Contains(skipped[:strings.Index(skipped, "</ul>")], "Twilio") {
		t.Error("a keyless source is among the skipped")
	}
}

func TestIPQSBadKey(t *testing.T) {
	env := keyEnv(t, "NYSHKA_IPQS_KEY", "k", func(*http.Request) (int, string) {
		return 200, `{"success":false,"message":"Invalid or unauthorized key. Please check the API key and try again."}`
	})
	if _, _, err := runSource(t, PhoneSources(), "IPQualityScore", env, usSeed); err != errBadKey {
		t.Error(err)
	}
}
