package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestSiteArchive(t *testing.T) {
	home := `<html><head><title>Wood Shop</title><script>gtag('config','G-ABC123XYZ');</script></head><body>
		<a href="tel:+380445550100">call</a> Тел. 044 555 01 01, <a href="mailto:shop@example.com">mail</a>
		<a href="https://www.instagram.com/woodshop/">ig</a> <a href="/kontakty/">Контакти</a> <a href="/catalog/">Каталог</a>
		<a href="https://other.test/oferta">чужа оферта</a></body></html>`
	contacts := `<p>ФОП «Іваненко Іван Іванович», ЄДРПОУ 12345678, пишіть owner@gmail.com</p>`
	asked := map[string]int{}
	env := &Env{Client: fakeClient(func(r *http.Request) (*http.Response, error) {
		u := r.URL.String()
		asked[u]++
		switch {
		case strings.HasPrefix(u, "https://archive.org/wayback/available?url="):
			page := r.URL.Query().Get("url")
			if page == "https://example.com/catalog/" {
				t.Error("a catalog page is not a contact page")
			}
			return reply(200, `{"archived_snapshots":{"closest":{"available":true,"status":"200","url":"http://web.archive.org/web/20241228100129/`+page+`","timestamp":"20241228100129"}}}`), nil
		case u == "https://web.archive.org/web/20241228100129id_/https://example.com/":
			return reply(200, home), nil
		case u == "https://web.archive.org/web/20241228100129id_/https://example.com/kontakty/":
			return reply(200, contacts), nil
		}
		return reply(404, ""), nil
	})}
	got, f, err := runSource(t, []Source{{Name: "Архів сайту", Run: siteArchive}}, "Архів сайту", env, Seed{KindDomain, "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"page_title=Wood Shop", "analytics_id=G-ABC123XYZ", "phone=+380445550100", "phone=+380445550101",
		"email=shop@example.com", "link=https://www.instagram.com/woodshop/", "site_owner=ФОП «Іваненко Іван Іванович»", "company_code=12345678", "email=owner@gmail.com"} {
		if !strings.Contains(strings.Join(got, "\n"), want) {
			t.Errorf("no %s in %q", want, got)
		}
	}
	if f[0].Evidence[0].URL != "https://web.archive.org/web/20241228100129/https://example.com/" {
		t.Error(f[0].Evidence[0])
	}
	// Nothing archived: an empty answer, not a failure.
	none := &Env{Client: fakeClient(func(*http.Request) (*http.Response, error) {
		return reply(200, `{"archived_snapshots":{}}`), nil
	})}
	if got, _, err := runSource(t, []Source{{Name: "Архів сайту", Run: siteArchive}}, "Архів сайту", none, Seed{KindDomain, "example.com"}); err != nil || len(got) != 0 {
		t.Error(got, err)
	}
}
