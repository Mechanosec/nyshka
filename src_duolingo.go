package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// duolingo reads the public user lookup of Duolingo by nick or by email: the profile, its age,
// the languages and which logins are tied to it. It sends nothing to the person.
func duolingo(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	by := "username"
	if seed.Kind == KindEmail {
		by = "email"
	}
	r, err := env.Client.Get(ctx, "https://www.duolingo.com/2017-06-30/users?"+by+"="+url.QueryEscape(seed.Value), nil)
	if err != nil {
		return nil, err
	}
	var v struct {
		Users []struct {
			Username, Name, Bio, FromLanguage string
			CreationDate                      int64
			TotalXp                           int
			Google                            bool `json:"hasGoogleId"`
			Facebook                          bool `json:"hasFacebookId"`
			Apple                             bool `json:"hasAppleId"`
			Phone                             bool `json:"hasPhoneNumber"`
			Courses                           []struct{ Title string }
		}
	}
	if r.Status != 200 || json.Unmarshal(r.Body, &v) != nil {
		return nil, fmt.Errorf("HTTP %d", r.Status)
	}
	if len(v.Users) == 0 {
		return nil, nil
	}
	u := v.Users[0]
	if u.Username == "" || seed.Kind == KindNick && !strings.EqualFold(u.Username, seed.Value) {
		return nil, nil
	}
	link := "https://www.duolingo.com/profile/" + url.PathEscape(u.Username)
	out := []Finding{fact("account", "Duolingo", link)}
	if seed.Kind == KindEmail {
		out = append(out, guess("nick", u.Username, link))
	}
	if u.Name != "" && u.Name != u.Username {
		out = append(out, guess("name", u.Name, link))
	}
	if u.CreationDate > 0 {
		out = append(out, fact("joined", time.Unix(u.CreationDate, 0).UTC().Format("2006-01-02"), link))
	}
	if u.Bio != "" {
		out = append(out, guess("bio", u.Bio, link))
	}
	var courses []string
	for _, c := range u.Courses {
		courses = append(courses, c.Title)
	}
	if u.FromLanguage != "" || len(courses) > 0 {
		out = append(out, guess("bio", fmt.Sprintf("Duolingo: мова інтерфейсу %s, вчить %s; %d XP", u.FromLanguage, strings.Join(courses, ", "), u.TotalXp), link))
	}
	var logins []string
	for _, l := range []struct {
		on   bool
		name string
	}{{u.Google, "Google"}, {u.Facebook, "Facebook"}, {u.Apple, "Apple"}} {
		if l.on {
			logins = append(logins, l.name)
		}
	}
	var linked []string
	if len(logins) > 0 {
		linked = append(linked, "вхід через "+strings.Join(logins, ", "))
	}
	if u.Phone {
		linked = append(linked, "прив'язано телефон")
	}
	if len(linked) > 0 {
		out = append(out, fact("linked", "Duolingo: "+strings.Join(linked, "; "), link))
	}
	return out, nil
}
