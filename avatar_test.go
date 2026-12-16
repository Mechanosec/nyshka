package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A Gravatar address holds the hash of the owner's email: when it matches an email of the check,
// the account surely belongs to that address.
func TestAvatarHashLinksAccountToEmail(t *testing.T) {
	// sha256("bob@example.com")
	const hash = "5ff860bf1190596c7188ab851db691f0f3169c453936e9e1eba2f9a47f7a0018"
	avatar := guess("avatar_hash", hash, "https://gitlab.com/bob")
	avatar.Evidence[0].Source = "GitLab"
	other := guess("avatar_hash", strings.Repeat("0", 64), "https://codeberg.org/bob")
	r := Report{Seed: mailSeed, Deeper: []Report{{Seed: Seed{KindNick, "bob"}, Findings: []Finding{fact("account", "GitLab", "https://gitlab.com/bob"), avatar, other}}}}
	LinkAvatars(&r)
	if len(r.Findings) != 1 || r.Findings[0].Type != "owns_email" || r.Findings[0].Level != Fact ||
		!strings.Contains(r.Findings[0].Value, "GitLab") || !strings.Contains(r.Findings[0].Value, "bob@example.com") {
		t.Fatalf("%+v", r.Findings)
	}
	for _, f := range r.Deeper[0].Findings {
		if f.Type == "avatar_hash" {
			t.Error("raw hashes stay in the report")
		}
	}
}

// "name29@" is often "name" elsewhere: the nick without the digits is offered as a similar nick.
func TestEmailNickWithoutDigits(t *testing.T) {
	got, f, _ := runSource(t, EmailSources(), "Розбір email", &Env{}, Seed{KindEmail, "mechano29@example.com"})
	wantList(t, got, "mail_domain=example.com", "nick=mechano29", "nick=mechano")
	if f[2].Level != Hypothesis || f[2].Evidence[0].Source != similarName {
		t.Errorf("%+v", f[2])
	}
	got, _, _ = runSource(t, EmailSources(), "Розбір email", &Env{}, Seed{KindEmail, "ab1@example.com"})
	wantList(t, got, "mail_domain=example.com", "nick=ab1") // too short to mean anything
}

func TestStampKeepsAGivenSource(t *testing.T) {
	f := []Finding{guess("nick", "a", ""), guess("nick", "b", "")}
	f[1].Evidence[0].Source = similarName
	stamp(f, "Розбір email", time.Now())
	if f[0].Evidence[0].Source != "Розбір email" || f[1].Evidence[0].Source != similarName {
		t.Errorf("%+v", f)
	}
}

// A site that keeps nicks in lower case is asked in lower case.
func TestSiteLowerNick(t *testing.T) {
	s := Site{Name: "x", Check: "https://x.test/{}", Lower: true, Found: Rule{Status: 200}, Absent: Rule{Status: 404}}
	env := &Env{Client: stubClient(t, map[string]Response{"https://x.test/bob": ok("{}")})}
	if found, _, err := s.lookup(context.Background(), env, "Bob"); !found || err != nil {
		t.Fatal(found, err)
	}
}
