package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestExtractJSON(t *testing.T) {
	s := Site{Name: "X", Profile: "https://x.test/{}", Details: []Detail{
		{Type: "name", Path: "[].name"}, {Type: "link", Path: "[].tw", Prefix: "https://twitter.com/"},
		{Type: "joined", Path: "[].at"}, {Type: "last_seen", Path: "[].ms"}, {Type: "bio", Path: "[].bio"}, {Type: "location", Path: "[].none"},
	}}
	body := `[{"name":"Bob B","tw":"bobby","at":"Dec 27, 2015","ms":1290415680000,"bio":"<p>Hi &amp; bye<br>mail me@bob.dev, see https://bob.dev/ or github.com/bobby. Not node.js</p>"}]`
	f := s.extract([]byte(body), "bob")
	var got []string
	for _, x := range f {
		if x.Level != Hypothesis || x.Evidence[0].URL != "https://x.test/bob" {
			t.Errorf("%+v", x)
		}
		got = append(got, x.Type+"="+x.Value)
	}
	wantList(t, got, "name=Bob B", "link=https://twitter.com/bobby", "joined=2015-12-27", "last_seen=2010-11-22",
		"bio=Hi & bye mail me@bob.dev, see https://bob.dev/ or github.com/bobby. Not node.js",
		"email=me@bob.dev", "link=https://bob.dev/", "link=https://github.com/bobby", "nick=bobby")
}

func TestExtractHTMLAndNoise(t *testing.T) {
	s := Site{Name: "X", Profile: "https://x.test/{}", Details: []Detail{
		{Type: "name", Re: `og:title" content="([^"]*)"`}, {Type: "email", Path: "email"},
		{Type: "bio", Re: `og:description" content="([^"]*)"`, Skip: "^You can contact"},
	}}
	got := s.extract([]byte(`<meta property="og:title" content="BOB"><meta property="og:description" content="You can contact @bob">`), "bob")
	if len(got) != 0 { // the nick itself and a stock phrase say nothing new
		t.Errorf("%+v", got)
	}
	if got := s.extract([]byte(`{"email":"bob@noreply.x.test"}`), "bob"); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestNickSourceReturnsDetails(t *testing.T) {
	env := &Env{Client: stubClient(t, map[string]Response{"https://dev.to/api/users/by_username?url=bob": {200,
		[]byte(`{"username":"bob","name":"Bob B","github_username":"bobby","twitter_username":null,"location":"Kyiv"}`)}})}
	got, _, err := runSource(t, NickSources(), "DEV", env, Seed{KindNick, "bob"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"account=DEV", "name=Bob B", "location=Kyiv", "link=https://github.com/bobby", "nick=bobby"} {
		if !slices.Contains(got, want) {
			t.Errorf("no %s in %q", want, got)
		}
	}
}

func TestNickFromURL(t *testing.T) {
	for u, want := range map[string]string{
		"https://github.com/Bob": "Bob", "https://www.twitter.com/bob/": "bob", "https://x.com/bob?s=20": "bob",
		"https://mastodon.social/@bob": "bob", "https://bsky.app/profile/bob.bsky.social": "bob",
		"https://instagram.com/bob": "bob", "https://patreon.com/user?u=123": "", "https://vimeo.com/76979871": "", "https://twitter.com/share?url=x": "",
		"https://x.com/search?q=a": "", "https://facebook.com/sharer.php?u=x": "", "https://github.com/sponsors": "", "https://gitlab.com/explore": "", "https://x.com/bob?utm_source=a": "bob", "https://github.com/bob/repo": "", "https://bob.dev/": "", "https://news.ycombinator.com/user?id=bob": "bob",
	} {
		if got := nickFromURL(u); got != want {
			t.Errorf("%s -> %q, want %q", u, got, want)
		}
	}
}

func TestCrossLinks(t *testing.T) {
	acc := func(name, url string) Finding {
		return Finding{"account", name, Hypothesis, []Evidence{{Source: name, URL: url}}}
	}
	link := func(from, url string) Finding {
		return Finding{"link", url, Hypothesis, []Evidence{{Source: from, URL: "https://" + from}}}
	}
	got := CrossLinks([]Finding{
		acc("GitHub", "https://github.com/bob"), acc("DEV", "https://dev.to/bob"), acc("Lichess", "https://lichess.org/@/bob"),
		link("DEV", "http://www.github.com/Bob/"), link("GitHub", "https://dev.to/bob"),
		link("Lichess", "https://github.com/bob?tab=repositories"), link("Lichess", "https://lichess.org/@/bob"), link("DEV", "https://github.com/other"),
	})
	var flat []string
	for _, f := range got {
		want := "refers_to"
		if strings.Contains(f.Value, "↔") {
			want = "cross_link"
		}
		if f.Type != want || f.Level != Fact {
			t.Errorf("%+v", f)
		}
		flat = append(flat, f.Value)
	}
	wantList(t, flat, "DEV ↔ GitHub", "Lichess → GitHub")
}

func TestHangingFirstAttemptIsRetried(t *testing.T) {
	n := 0
	c := fakeClient(func(r *http.Request) (*http.Response, error) {
		if n++; n == 1 {
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
		return reply(200, "ok"), nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if r, err := c.Get(ctx, "https://x.test/", nil); err != nil || string(r.Body) != "ok" {
		t.Fatal(r, err)
	}
}

func TestDetailsAreValid(t *testing.T) {
	n := 0
	for _, s := range sites {
		for _, d := range s.Details {
			n++
			if labels[d.Type][0] == "" || (d.Path == "") == (d.Re == "") || d.Re != "" && strings.Count(d.Re, "(") != 1 {
				t.Errorf("%s: bad detail %+v", s.Name, d)
			}
		}
	}
	if n < 30 {
		t.Errorf("only %d details", n)
	}
}

// Lowercasing "Ⱥ" makes the string longer, so positions in both versions differ.
func TestNickFromURLWithGrowingLetters(t *testing.T) {
	if got := nickFromURL("https://x.com/Bob?s=ȺȺȺȺBob"); got != "Bob" {
		t.Errorf("got %q", got)
	}
}

func TestPanicInSourceIsIsolated(t *testing.T) {
	bad := Source{Name: "bad", Run: func(context.Context, *Env, Seed) ([]Finding, error) { panic("boom") }}
	r := RunAll(context.Background(), &Env{}, Seed{}, []Source{bad, fixed("good", []Finding{{Type: "ip", Value: "8.8.8.8"}}, nil)})
	if r.Sources[0].Status != Failed || r.Sources[0].Reason != "внутрішня помилка: boom" || len(r.Findings) != 1 {
		t.Errorf("%+v", r)
	}
}

// details runs one text through a profile field and returns what was read besides the text itself.
func details(typ, value string) []string {
	raw, _ := json.Marshal(map[string]string{"v": value})
	s := Site{Name: "X", Profile: "https://x.test/{}", Details: []Detail{{Type: typ, Path: "v"}}}
	got := []string{}
	for _, f := range s.extract(raw, "bob") {
		if f.Type != "bio" {
			got = append(got, f.Type+"="+f.Value)
		}
	}
	return got
}

func TestBioLeads(t *testing.T) {
	for text, want := range map[string][]string{
		"Contact me@bob.com<p>Site https://github.com/bob<p>My blog":           {"email=me@bob.com", "link=https://github.com/bob"},
		`<a href="https://github.com/bobsmith">https://github.com/bobs...</a>`: {"link=https://github.com/bobsmith", "nick=bobsmith"},
		"see https://github.com/bob...":                                        {},
		"see https://github.com/bo…":                                           {},
		"@alice@fosstodon.org":                                                 {},
		"git@github.com:foo/bar":                                               {},
		"jöhn@example.com":                                                     {},
		"me@bob.dev.Thanks":                                                    {"email=me@bob.dev"},
		"Bob <me@bob.dev>, I <3 Go and C > all":                                {"email=me@bob.dev"},
		`<a href="https://m.test/@x" class="u-url mention">@x</a>`:             {},
		"https://user:pass@bob.dev/":                                           {},
	} {
		if got := details("bio", text); !slices.Equal(got, want) {
			t.Errorf("%q:\n got %q\nwant %q", text, got, want)
		}
	}
}

func TestLinkFieldLeads(t *testing.T) {
	for text, want := range map[string][]string{
		"@alice@hachyderm.io": {}, "node.js": {}, "St.Petersburg": {}, "he/him": {},
		"me@corp.com":                          {"email=me@corp.com"},
		"github.com/ornicar\nmas.to/@thibault": {"link=https://github.com/ornicar", "link=https://mas.to/@thibault", "nick=ornicar"},
		`<a href="https://bob.dev" rel="me"><span>https://</span>bob.dev</a>`: {"link=https://bob.dev"},
	} {
		if got := details("link", text); !slices.Equal(got, want) {
			t.Errorf("%q:\n got %q\nwant %q", text, got, want)
		}
	}
}

func TestBioKeepsTextAfterAngleBracket(t *testing.T) {
	if got := plainText("Bob <me@bob.dev>, I <3 Go and C > all"); got != "Bob <me@bob.dev>, I <3 Go and C > all" {
		t.Errorf("%q", got)
	}
}

func TestHugeProfileIsCappedAndFast(t *testing.T) {
	var b strings.Builder
	for i := range 80000 {
		fmt.Fprintf(&b, "https://h%d.dev ", i)
	}
	start := time.Now()
	s := Site{Name: "X", Profile: "https://x.test/{}", Details: []Detail{{Type: "bio", Path: "v"}}}
	raw, _ := json.Marshal(map[string]string{"v": b.String()})
	f := s.extract(raw, "bob")
	NextSteps(Seed{KindNick, "bob"}, f)
	if len(f) > maxDetails || time.Since(start) > 2*time.Second {
		t.Errorf("%d findings in %s", len(f), time.Since(start))
	}
}
