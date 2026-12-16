package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestGitHubCode(t *testing.T) {
	if _, _, err := runSource(t, []Source{{Name: "GitHub, код", Run: githubCode}}, "GitHub, код", &Env{Client: stubClient(t, nil)}, mailSeed); err != ErrNoKey {
		t.Fatal(err)
	}
	var asked []string
	env := keyEnv(t, "NYSHKA_GITHUB_KEY", "ghp_x", func(r *http.Request) (int, string) {
		asked = append(asked, r.URL.Query().Get("q"))
		return 200, `{"items":[{"path":"cv.md","html_url":"https://github.com/bob/cv/blob/1/cv.md","repository":{"full_name":"bob/cv"}},
			{"path":"a.txt","html_url":"https://github.com/x/y/blob/1/a.txt","repository":{"full_name":"x/y"}}]}`
	})
	got, f, err := runSource(t, []Source{{Name: "GitHub, код", Run: githubCode}}, "GitHub, код", env, mailSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "mention=bob/cv: cv.md", "mention=x/y: a.txt")
	if f[0].Evidence[0].URL != "https://github.com/bob/cv/blob/1/cv.md" || asked[0] != `"bob@example.com"` {
		t.Error(f[0], asked)
	}
	// A phone is looked for in the spellings people write.
	asked = nil
	runSource(t, []Source{{Name: "GitHub, код", Run: githubCode}}, "GitHub, код", env, phoneSeed)
	if len(asked) < 2 || !strings.Contains(strings.Join(asked, " "), `"0445550100"`) {
		t.Error(asked)
	}
}
