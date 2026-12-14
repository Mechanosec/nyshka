package main

import (
	"context"

	"github.com/nyaruka/phonenumbers"
)

var lineTypes = map[phonenumbers.PhoneNumberType]string{
	phonenumbers.FIXED_LINE:           "стаціонарний",
	phonenumbers.MOBILE:               "мобільний",
	phonenumbers.FIXED_LINE_OR_MOBILE: "стаціонарний або мобільний",
	phonenumbers.TOLL_FREE:            "безкоштовна лінія",
	phonenumbers.PREMIUM_RATE:         "платна лінія",
	phonenumbers.VOIP:                 "VoIP",
}

func PhoneSources() []Source {
	return []Source{{Name: "Розбір номера", Local: true, Run: func(_ context.Context, _ *Env, seed Seed) ([]Finding, error) {
		n, err := phonenumbers.Parse(seed.Value, "")
		if err != nil {
			return nil, err
		}
		out := []Finding{fact("country", phonenumbers.GetRegionCodeForNumber(n), "")}
		if t := lineTypes[phonenumbers.GetNumberType(n)]; t != "" {
			out = append(out, fact("line_type", t, ""))
		}
		for _, f := range phoneFormats(n) {
			out = append(out, fact("format", f, ""))
		}
		// The prefix shows who issued the number; it may have been ported since.
		if c, err := phonenumbers.GetCarrierForNumber(n, "en"); err == nil && c != "" {
			out = append(out, guess("carrier", c, ""))
		}
		return out, nil
	}}}
}

func phoneFormats(n *phonenumbers.PhoneNumber) []string {
	return []string{phonenumbers.Format(n, phonenumbers.INTERNATIONAL), phonenumbers.Format(n, phonenumbers.NATIONAL)}
}
