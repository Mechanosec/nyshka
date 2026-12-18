package main

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var (
	// Ukrainian numbers as sites print them: 093 459 99 90, (093) 459-99-90, +38 093 4599990.
	uaPhoneRe     = regexp.MustCompile(`(?:\+?38[\s(]*)?\(?0\d{2}\)?[\s-]*\d{3}[\s-]?\d{2}[\s-]?\d{2}\b`)
	analyticsRe   = regexp.MustCompile(`\b(UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{8,12}|GTM-[A-Z0-9]{4,9}|AW-\d{6,12})\b`)
	contactPageRe = regexp.MustCompile(`(?i)contact|kontakt|контакт|about|o-nas|pro-nas|про-нас|oferta|оферт|rekvizit|реквізит|privacy|policy|polityka`)
	socialHosts   = []string{"instagram.com", "facebook.com", "t.me", "youtube.com", "tiktok.com", "linkedin.com", "x.com", "twitter.com", "threads.net", "threads.com"}
)

const archiveTimeout = 90 * time.Second // the Wayback Machine often needs half a minute for one answer

// siteArchive reads the latest archived copy of a site's home page and of up to two of its
// contact pages: what the site said about itself, without one request to the site.
func siteArchive(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	home := "https://" + seed.Value + "/"
	body, link, err := archivedPage(ctx, env, home)
	if err != nil || body == "" {
		return nil, err
	}
	out := pageFacts(body, link, seed.Value)
	pages := 0
	for _, h := range hrefs(body) {
		u, err := url.Parse(home)
		if err != nil {
			break
		}
		if u, err = u.Parse(h); err != nil || strings.TrimPrefix(u.Hostname(), "www.") != seed.Value || !contactPageRe.MatchString(u.Path) || pages == 2 {
			continue
		}
		pages++
		u.Scheme, u.Fragment = "https", ""
		if b, l, err := archivedPage(ctx, env, u.String()); err == nil && b != "" {
			out = append(out, pageFacts(b, l, seed.Value)...)
		}
	}
	return onePerValue(out), nil
}

// archivedPage returns the newest copy of a page as it was served, and the address to view it.
func archivedPage(ctx context.Context, env *Env, page string) (body, link string, err error) {
	r, err := env.Client.Get(ctx, "https://archive.org/wayback/available?url="+url.QueryEscape(page), nil)
	if err != nil {
		return "", "", err
	}
	var v struct {
		Snapshots struct {
			Closest struct {
				Available              bool
				Status, URL, Timestamp string
			}
		} `json:"archived_snapshots"`
	}
	if err := decode(r, &v); err != nil {
		return "", "", err
	}
	c := v.Snapshots.Closest
	_, original, ok := strings.Cut(c.URL, "/"+c.Timestamp+"/")
	if !c.Available || c.Status != "200" || !ok {
		return "", "", nil
	}
	r, err = env.Client.Get(ctx, "https://web.archive.org/web/"+c.Timestamp+"id_/"+original, nil)
	if err != nil || r.Status != 200 {
		return "", "", err
	}
	return string(r.Body), "https://web.archive.org/web/" + c.Timestamp + "/" + original, nil
}

// pageFacts are what a site states about itself: its contacts, its owner and its trackers.
func pageFacts(body, link, domain string) (out []Finding) {
	if m := regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`).FindStringSubmatch(body); m != nil {
		if t := plainText(m[1]); t != "" {
			out = append(out, fact("page_title", t, link))
		}
	}
	for _, id := range analyticsRe.FindAllString(body, -1) {
		out = append(out, fact("analytics_id", id, link))
	}
	text := plainText(body)
	phones := uaPhoneRe.FindAllString(text, 20)
	for _, h := range hrefs(body) {
		switch {
		case strings.HasPrefix(h, "tel:"):
			phones = append(phones, strings.TrimPrefix(h, "tel:"))
		case strings.HasPrefix(h, "mailto:"):
			text += " " + strings.TrimPrefix(strings.SplitN(h, "?", 2)[0], "mailto:")
		default:
			if u, err := url.Parse(h); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
				for _, s := range socialHosts {
					if host := strings.TrimPrefix(u.Hostname(), "www."); host == s && len(strings.Trim(u.Path, "/")) > 1 {
						out = append(out, fact("link", h, link))
					}
				}
			}
		}
	}
	for _, p := range phones {
		if s, err := ParseSeed(strings.Join(strings.Fields(p), ""), KindPhone); err == nil {
			out = append(out, fact("phone", s.Value, link))
		}
	}
	for _, e := range findEmails(text) {
		if e = strings.ToLower(e); realEmail(e) {
			out = append(out, fact("email", e, link))
		}
	}
	return append(out, companyFacts(text, link)...)
}
