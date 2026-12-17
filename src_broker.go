package main

// Phone data brokers with an official API. Both work only with the user's own key.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/nyaruka/phonenumbers"
)

const ipqsPage = "https://www.ipqualityscore.com/free-phone-number-lookup"

// errNoCredits: the key works, but its paid or free requests are used up.
var errNoCredits = errors.New("на ключі закінчились кредити, залишок видно на сторінці «Сервіси»")

// hideKey takes a key out of a service's message. A short test key would cut words, and real keys are long.
func hideKey(message, key string) string {
	if len(key) < 8 {
		return message
	}
	return strings.ReplaceAll(message, key, "…")
}

func notNA(s string) bool { return s != "" && s != "N/A" }

// ipqs reads IPQualityScore: names and emails tied to the number, the carrier and a fraud score.
func ipqs(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	key := env.Getenv("NYSHKA_IPQS_KEY")
	if key == "" {
		return nil, ErrNoKey
	}
	r, err := env.Client.Get(ctx, "https://www.ipqualityscore.com/api/json/phone/"+url.PathEscape(key)+"/"+strings.TrimPrefix(seed.Value, "+"), nil)
	if err != nil {
		return nil, err
	}
	var v struct {
		Success                     bool
		Message                     string
		FraudScore                  int   `json:"fraud_score"`
		Abuse                       *bool `json:"recent_abuse"`
		Leak                        *bool `json:"leaked"`
		Spam                        *bool `json:"spammer"`
		VOIP, Prepaid               *bool
		Name, Carrier, City, Region string
		LineType                    string                    `json:"line_type"`
		ActiveStatus                string                    `json:"active_status"`
		Emails                      struct{ Emails []string } `json:"associated_email_addresses"`
	}
	if err := json.Unmarshal(r.Body, &v); err != nil {
		return nil, fmt.Errorf("HTTP %d", r.Status)
	}
	if !v.Success {
		if strings.Contains(v.Message, "insufficient credits") {
			return nil, errNoCredits
		}
		if strings.Contains(strings.ToLower(v.Message), "invalid or unauthorized key") {
			return nil, errBadKey
		}
		return nil, errors.New(hideKey(Clean(v.Message), key))
	}
	var out []Finding
	if notNA(v.Name) {
		for _, n := range strings.Split(v.Name, ",") {
			if n = strings.TrimSpace(n); n != "" {
				out = append(out, guess("name", n, ipqsPage))
			}
		}
	}
	for _, e := range v.Emails.Emails {
		out = append(out, guess("email", e, ipqsPage))
	}
	if notNA(v.Carrier) {
		out = append(out, guess("carrier", v.Carrier, ipqsPage))
	}
	if notNA(v.LineType) {
		out = append(out, guess("line_type", v.LineType, ipqsPage))
	}
	var place []string
	for _, p := range []string{v.City, v.Region} {
		if notNA(p) {
			place = append(place, p)
		}
	}
	if len(place) > 0 {
		out = append(out, guess("location", strings.Join(place, ", "), ipqsPage))
	}
	level := "низький"
	switch {
	case v.FraudScore >= 85:
		level = "високий"
	case v.FraudScore >= 75:
		level = "підозрілий"
	}
	risk := []string{fmt.Sprintf("ризик %d/100 (%s)", v.FraudScore, level)}
	for _, x := range []struct {
		on   *bool
		text string
	}{{v.Abuse, "недавні зловживання"}, {v.Spam, "спамер"}, {v.Leak, "є у витоках"}, {v.VOIP, "VOIP"}, {v.Prepaid, "передплачений"}} {
		if x.on != nil && *x.on {
			risk = append(risk, x.text)
		}
	}
	if notNA(v.ActiveStatus) {
		risk = append(risk, "лінія: "+v.ActiveStatus)
	}
	return append(out, guess("rating", strings.Join(risk, " · "), ipqsPage)), nil
}

// twilio reads Twilio Lookup: the registered caller name (only in the US) and the current carrier.
// The key is "SID:secret" of an API key or of the account.
func twilio(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	key := env.Getenv("NYSHKA_TWILIO_KEY")
	if key == "" {
		return nil, ErrNoKey
	}
	if !strings.Contains(key, ":") {
		return nil, errors.New("потрібен ключ у вигляді SID:секрет")
	}
	fields := "line_type_intelligence"
	if n, err := phonenumbers.Parse(seed.Value, ""); err == nil && phonenumbers.GetRegionCodeForNumber(n) == "US" {
		fields = "caller_name," + fields // paid even when empty, and empty outside the US
	}
	auth := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(key))}
	r, err := env.Client.Get(ctx, "https://lookups.twilio.com/v2/PhoneNumbers/"+strings.ReplaceAll(url.PathEscape(seed.Value), "+", "%2B")+"?Fields="+url.QueryEscape(fields), auth)
	if err != nil {
		return nil, err
	}
	if r.Status == 401 || r.Status == 403 {
		return nil, errBadKey
	}
	var v struct {
		Caller *struct {
			Name string `json:"caller_name"`
			Type string `json:"caller_type"`
		} `json:"caller_name"`
		Line *struct {
			Carrier string `json:"carrier_name"`
			Type    string
		} `json:"line_type_intelligence"`
	}
	if r.Status != 200 || json.Unmarshal(r.Body, &v) != nil {
		return nil, fmt.Errorf("HTTP %d", r.Status)
	}
	link := "https://www.twilio.com/docs/lookup/v2-api"
	var out []Finding
	if c := v.Caller; c != nil && c.Name != "" {
		typ := "name"
		if c.Type == "BUSINESS" {
			typ = "org"
		}
		out = append(out, guess(typ, c.Name, link))
	}
	if l := v.Line; l != nil {
		if l.Carrier != "" {
			out = append(out, guess("carrier", l.Carrier, link))
		}
		if l.Type != "" {
			out = append(out, guess("line_type", l.Type, link))
		}
	}
	return out, nil
}
