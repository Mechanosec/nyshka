package main

// What the keys cost: requests nyshka sent to paid APIs, and the balance where the service tells it.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

// paidAPIs maps the start of a paid request's address to its key. Account and status calls are free and not here.
var paidAPIs = [][2]string{
	{"https://google.serper.dev/search", "NYSHKA_SERPER_KEY"},
	{"https://api.search.brave.com/res/v1/web/search", "NYSHKA_SEARCH_KEY"},
	{"https://haveibeenpwned.com/api/v3/breachedaccount/", "NYSHKA_HIBP_KEY"},
	{"https://api.shodan.io/shodan/host/", "NYSHKA_SHODAN_KEY"},
	{"https://www.ipqualityscore.com/api/json/phone/", "NYSHKA_IPQS_KEY"},
	{"https://lookups.twilio.com/v2/PhoneNumbers/", "NYSHKA_TWILIO_KEY"},
	{intelxAPI + "/intelligent/search?", "NYSHKA_INTELX_KEY"},
}

func (c *Client) spend(rawURL string) {
	if c.Spend == nil {
		return
	}
	for _, p := range paidAPIs {
		if strings.HasPrefix(rawURL, p[0]) {
			c.Spend(p[1])
			return
		}
	}
}

func (s *Store) usagePath() string { return filepath.Join(s.Config, "usage.json") }

// Usage is requests per key and month ("2006-01").
func (s *Store) Usage() (map[string]map[string]int, error) {
	u := map[string]map[string]int{}
	if s == nil || s.Config == "" {
		return u, nil
	}
	return u, readJSON(s.usagePath(), &u)
}

// Spend counts one request under a key. A failure to count must not stop a check.
func (s *Store) Spend(name string) {
	if s == nil || s.Config == "" {
		return
	}
	unlock, err := s.lock()
	if err != nil {
		return
	}
	defer unlock()
	u, err := s.Usage()
	if err != nil {
		return
	}
	if u[name] == nil {
		u[name] = map[string]int{}
	}
	u[name][time.Now().Format("2006-01")]++
	writeJSON(s.usagePath(), u)
}

func getJSON(ctx context.Context, env *Env, link string, headers map[string]string, v any) error {
	r, err := env.Client.Get(ctx, link, headers)
	if err != nil {
		return err
	}
	if r.Status != 200 || json.Unmarshal(r.Body, v) != nil {
		return fmt.Errorf("HTTP %d", r.Status)
	}
	return nil
}

func ipqsBalance(ctx context.Context, env *Env, key string) (string, error) {
	var v struct {
		Success        bool
		Message        string
		Credits, Usage int
		PhoneUsage     int `json:"phone_usage"`
	}
	if err := getJSON(ctx, env, "https://www.ipqualityscore.com/api/json/account/"+url.PathEscape(key), nil, &v); err != nil {
		return "", err
	}
	if !v.Success {
		return "", fmt.Errorf("%s", hideKey(Clean(v.Message), key))
	}
	return fmt.Sprintf("лишилось кредитів: %d · витрачено за цикл: %d, з них на номери: %d", v.Credits, v.Usage, v.PhoneUsage), nil
}

func shodanBalance(ctx context.Context, env *Env, key string) (string, error) {
	var v struct {
		Plan   string
		Query  int `json:"query_credits"`
		Scan   int `json:"scan_credits"`
		Limits struct {
			Query int `json:"query_credits"`
			Scan  int `json:"scan_credits"`
		} `json:"usage_limits"`
	}
	if err := getJSON(ctx, env, "https://api.shodan.io/api-info?key="+url.QueryEscape(key), nil, &v); err != nil {
		return "", err
	}
	of := func(left, limit int) string {
		if limit > 0 {
			return fmt.Sprintf("%d із %d", left, limit)
		}
		return fmt.Sprint(left)
	}
	return fmt.Sprintf("план %s · запитів лишилось: %s · сканувань лишилось: %s", Clean(v.Plan), of(v.Query, v.Limits.Query), of(v.Scan, v.Limits.Scan)), nil
}

func hibpBalance(ctx context.Context, env *Env, key string) (string, error) {
	var v struct {
		SubscriptionName, SubscribedUntil string
		Rpm                               int
	}
	if err := getJSON(ctx, env, "https://haveibeenpwned.com/api/v3/subscription/status", map[string]string{"hibp-api-key": key}, &v); err != nil {
		return "", err
	}
	until, _, _ := strings.Cut(v.SubscribedUntil, "T")
	return fmt.Sprintf("план %s до %s · до %d запитів на хвилину", Clean(v.SubscriptionName), Clean(until), v.Rpm), nil
}

// serperBalance reads the account call nyshka already uses to check the key; Serper does not document it.
func serperBalance(ctx context.Context, env *Env, key string) (string, error) {
	var v struct{ Balance *int }
	if err := getJSON(ctx, env, "https://google.serper.dev/account", map[string]string{"X-API-KEY": key}, &v); err != nil {
		return "", err
	}
	if v.Balance == nil {
		return "", fmt.Errorf("сервіс не сказав залишку")
	}
	return fmt.Sprintf("лишилось запитів: %d", *v.Balance), nil
}

func githubBalance(ctx context.Context, env *Env, key string) (string, error) {
	var v struct {
		Resources struct {
			Core struct{ Limit, Remaining int }
		}
	}
	if err := getJSON(ctx, env, "https://api.github.com/rate_limit", map[string]string{"Authorization": "Bearer " + key}, &v); err != nil {
		return "", err
	}
	return fmt.Sprintf("лишилось запитів цієї години: %d із %d", v.Resources.Core.Remaining, v.Resources.Core.Limit), nil
}

func intelxBalance(ctx context.Context, env *Env, key string) (string, error) {
	var v struct {
		Paths map[string]struct{ Credit, CreditMax int }
	}
	if err := getJSON(ctx, env, intelxAPI+"/authenticate/info", map[string]string{"X-Key": key}, &v); err != nil {
		return "", err
	}
	p, ok := v.Paths["/intelligent/search"]
	if !ok {
		return "", fmt.Errorf("ключ не дає пошуку")
	}
	return fmt.Sprintf("лишилось пошуків: %d із %d", p.Credit, p.CreditMax), nil
}
