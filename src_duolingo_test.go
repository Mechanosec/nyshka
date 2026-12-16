package main

import "testing"

const duoBody = `{"users":[{"username":"Bob_Stone","name":"Bob Stone","bio":"hi","fromLanguage":"uk","creationDate":1533039468,"totalXp":120,
	"hasGoogleId":true,"hasFacebookId":false,"hasAppleId":true,"hasPhoneNumber":true,"courses":[{"title":"English"},{"title":"Polish"}]}]}`

func TestDuolingo(t *testing.T) {
	nick := Seed{KindNick, "bob_stone"}
	got, f, err := stubRun(t, []Source{{Name: "Duolingo", Run: duolingo}}, "Duolingo", nick, map[string]Response{
		"https://www.duolingo.com/2017-06-30/users?username=bob_stone": ok(duoBody)})
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "account=Duolingo", "name=Bob Stone", "joined=2018-07-31", "bio=hi",
		"bio=Duolingo: мова інтерфейсу uk, вчить English, Polish; 120 XP", "linked=Duolingo: вхід через Google, Apple; прив'язано телефон")
	if f[0].Level != Fact || f[0].Evidence[0].URL != "https://www.duolingo.com/profile/Bob_Stone" || f[1].Level != Hypothesis {
		t.Errorf("%+v", f[:2])
	}
	// By email the account's nick is a lead for the next step.
	got, _, err = stubRun(t, []Source{{Name: "Duolingo", Run: duolingo}}, "Duolingo", mailSeed, map[string]Response{
		"https://www.duolingo.com/2017-06-30/users?email=bob%40example.com": ok(duoBody)})
	if err != nil || got[0] != "account=Duolingo" || got[1] != "nick=Bob_Stone" {
		t.Error(got, err)
	}
	got, _, err = stubRun(t, []Source{{Name: "Duolingo", Run: duolingo}}, "Duolingo", nick, map[string]Response{
		"https://www.duolingo.com/2017-06-30/users?username=bob_stone": ok(`{"users":[]}`)})
	if err != nil || len(got) != 0 {
		t.Error(got, err)
	}
}
