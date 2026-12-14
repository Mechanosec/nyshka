package main

import (
	"net/http"
	"strings"
	"testing"
)

var phoneSeed = Seed{KindPhone, "+380445550100"}

func phoneEnv(status int, body string, seen *string) *Env {
	return &Env{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		if seen != nil {
			*seen = r.URL.String()
		}
		return reply(status, body), nil
	})}
}

const callInsiderPage = `<h2 id="number-variants"><i>044 555 0100</i></h2><div id="section-profiles">
<div id="profile-a" class="profile-block"><div class="col-1"> <h3>Ромашка &amp; Ко</h3> <div class="meta address">Садова 1, Київ</div> <div class="meta category"> <span>Квіти</span> </div></div></div>
<div id="phonebook-b" class="profile-block phonebook"><div class="col-1"> <h3>Квіти Оля</h3> <div class="meta"><i></i></div></div></div></div>
<li class="s5"><strong>Позитивне (<span class="x">3</span>×)</strong></li><li class="s1"><strong>Негативні (<span class="x">1</span>×)</strong></li>
<div class="summary"><p class="foreign-comment-text"> Доставка<br>квітів </p></div> <div class="comment-edit-form-wrapper hidden"></div>
<div class="summary"><p>Новина про шахраїв</p></div>`

func TestCallInsider(t *testing.T) {
	var link string
	got, f, err := runSource(t, PhoneSources(), "Call Insider", phoneEnv(200, callInsiderPage, &link), phoneSeed)
	if err != nil || link != "https://www.callinsider.com.ua/ua/0445550100" {
		t.Fatal(link, err)
	}
	wantList(t, got, "org=Ромашка & Ко", "address=Садова 1, Київ", "activity=Квіти", "phone_name=Квіти Оля",
		"rating=Call Insider: позитивних 3, негативних 1", "review=Доставка квітів")
	for _, x := range f {
		if x.Level != Hypothesis { // anyone can write there
			t.Error(x)
		}
	}
}

func TestCallInsiderAbsentBlockedForeign(t *testing.T) {
	if got, _, err := runSource(t, PhoneSources(), "Call Insider", phoneEnv(404, "", nil), phoneSeed); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	if _, _, err := runSource(t, PhoneSources(), "Call Insider", phoneEnv(200, "<title>Just a moment</title>", nil), phoneSeed); err == nil {
		t.Error("a check page looks like an empty answer")
	}
	for _, s := range phoneSourcesFor(Seed{KindPhone, "+12015550123"}) {
		if s.Name == "Call Insider" {
			t.Error("a Ukrainian directory is asked about a US number")
		}
	}
}

const ktoPage = `<script type="application/ld+json">{"@graph":[{"@type":"WebSite"}]}</script>
<script type="application/ld+json">{"@graph":[{"@type":"ItemPage","name":"+380 44 555 01 00 — кто звонил? Есть нюансы","about":{"identifier":"380445550100"}},
{"@type":"Product","aggregateRating":{"reviewCount":33},"review":[{"datePublished":"2023-05-22","reviewBody":"Магазин"},{"datePublished":"2023-05-12","reviewBody":""}]}]}</script>`

func TestKtoZvonil(t *testing.T) {
	got, _, err := runSource(t, PhoneSources(), "КтоЗвонил", phoneEnv(200, ktoPage, nil), phoneSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "rating=КтоЗвонил: Есть нюансы, відгуків 33", "review=Магазин (2023-05-22)")
	empty := `<script type="application/ld+json">{"@graph":[{"@type":"ItemPage","name":"x — кто звонил? Пока нет отзывов","about":{"identifier":"380445550100"}}]}</script>`
	if got, _, err = runSource(t, PhoneSources(), "КтоЗвонил", phoneEnv(200, empty, nil), phoneSeed); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
	if _, _, err = runSource(t, PhoneSources(), "КтоЗвонил", phoneEnv(200, "<html>", nil), phoneSeed); err == nil {
		t.Error("an unknown page looks like an empty answer")
	}
}

func TestReviewsAreCapped(t *testing.T) {
	many := strings.Replace(ktoPage, `{"datePublished":"2023-05-12","reviewBody":""}`,
		strings.TrimSuffix(strings.Repeat(`{"datePublished":"2023-05-12","reviewBody":"`+strings.Repeat("я", 900)+`"},`, 40), ","), 1)
	got, _, _ := runSource(t, PhoneSources(), "КтоЗвонил", phoneEnv(200, many, nil), phoneSeed)
	if len(got) != 1+maxReviews || len([]rune(got[2])) > maxText+30 {
		t.Errorf("%d findings", len(got))
	}
}

func TestOpenStreetMap(t *testing.T) {
	var link string
	body := `{"elements":[{"type":"node","id":7,"tags":{"name":"Ромашка","website":"https://romashka.example.com/","email":"info@romashka.example.com","addr:city":"Київ","addr:street":"Садова","addr:housenumber":"1"}}]}`
	got, f, err := runSource(t, PhoneSources(), "OpenStreetMap", phoneEnv(200, body, &link), phoneSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "org=Ромашка", "address=Київ, Садова, 1", "email=info@romashka.example.com", "link=https://romashka.example.com/")
	if f[0].Level != Hypothesis || f[0].Evidence[0].URL != "https://www.openstreetmap.org/node/7" {
		t.Error(f[0])
	}
	if !strings.Contains(link, "%2B380+44+555-01-00") || !strings.Contains(link, "%2B380445550100") {
		t.Error(link)
	}
	if _, _, err := runSource(t, PhoneSources(), "OpenStreetMap", phoneEnv(200, `{"elements":[],"remark":"runtime error: Query timed out"}`, nil), phoneSeed); err == nil {
		t.Error("a timeout looks like an empty answer")
	}
}

func TestWikidataPhone(t *testing.T) {
	body := `{"results":{"bindings":[{"i":{"value":"http://www.wikidata.org/entity/Q1"},"iLabel":{"value":"Посольство"},"p":{"value":"http://www.wikidata.org/prop/direct/P856"},"x":{"value":"http://embassy.example.com/ua"}},
	{"i":{"value":"http://www.wikidata.org/entity/Q1"},"iLabel":{"value":"Посольство"},"p":{"value":"http://www.wikidata.org/prop/direct/P856"},"x":{"value":"http://embassy.example.com/en"}}]}}`
	got, _, err := runSource(t, PhoneSources(), "Wikidata", phoneEnv(200, body, nil), phoneSeed)
	if err != nil {
		t.Fatal(err)
	}
	wantList(t, got, "org=Посольство", "link=http://embassy.example.com/ua", "link=http://embassy.example.com/en")
}
