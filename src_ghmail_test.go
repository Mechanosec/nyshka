package main

import "testing"

func TestGitHubCommitEmails(t *testing.T) {
	routes := map[string]Response{
		"https://api.github.com/users/bob/repos?sort=pushed&per_page=10&type=owner": ok(`[{"name":"fork","fork":true},{"name":"app","fork":false},{"name":"site","fork":false}]`),
		"https://api.github.com/repos/bob/app/commits?author=bob&per_page=20": ok(`[
			{"html_url":"https://github.com/bob/app/commit/1","commit":{"author":{"name":"Bob Stone","email":"bob@work.example"}}},
			{"html_url":"https://github.com/bob/app/commit/2","commit":{"author":{"name":"Bob Stone","email":"123+bob@users.noreply.github.com"}}},
			{"html_url":"https://github.com/bob/app/commit/3","commit":{"author":{"name":"Bob","email":"bob@work.example"}}}]`),
		"https://api.github.com/repos/bob/site/commits?author=bob&per_page=20": ok(`[
			{"html_url":"https://github.com/bob/site/commit/9","commit":{"author":{"name":"Bob Stone","email":"bob.home@example.org"}}}]`),
	}
	got, f, err := stubRun(t, []Source{{Name: "GitHub, пошти з комітів", Run: githubCommitEmails}}, "GitHub, пошти з комітів", Seed{KindNick, "bob"}, routes)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "email=bob@work.example", "name=Bob Stone", "name=Bob", "email=bob.home@example.org")
	if f[0].Evidence[0].URL != "https://github.com/bob/app/commit/1" || f[0].Level != Hypothesis {
		t.Errorf("%+v", f[0])
	}
	// A nick GitHub cannot have is not asked about.
	if got, _, err := stubRun(t, []Source{{Name: "x", Run: githubCommitEmails}}, "x", Seed{KindNick, "bob.stone"}, nil); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
}
