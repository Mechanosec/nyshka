package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// Rule matches a response by status and, if Contains is set, by a case-insensitive marker.
type Rule struct {
	Status   int
	Contains string
}

func (r Rule) matches(resp Response) bool {
	return resp.Status == r.Status && bytes.Contains(bytes.ToLower(resp.Body), []byte(strings.ToLower(r.Contains)))
}

// Site describes how to look up a public profile. "{}" in URLs stands for the nick.
type Site struct {
	Name, Check, Profile string
	Nick                 string // regexp of nicks the site allows; empty means any
	Known                string // existing nick for the live test
	Found, Absent        Rule
}

//go:embed sites.json
var sitesJSON []byte

var sites = func() (s []Site) {
	if err := json.Unmarshal(sitesJSON, &s); err != nil {
		panic("sites.json: " + err.Error())
	}
	return s
}()

// Classify checks Found first, so Absent may be a weaker marker of the same page.
func Classify(s Site, r Response) (bool, error) {
	switch {
	case s.Found.matches(r):
		return true, nil
	case s.Absent.matches(r):
		return false, nil
	case r.Status != 200:
		return false, r.Err()
	}
	return false, errors.New("незрозуміла відповідь")
}

func (s Site) lookup(ctx context.Context, env *Env, nick string) (bool, error) {
	r, err := env.Client.Get(ctx, strings.ReplaceAll(s.Check, "{}", url.QueryEscape(nick)), nil)
	if err != nil {
		return false, err
	}
	return Classify(s, r)
}

func NickSources() []Source {
	var out []Source
	for _, s := range sites {
		allowed := regexp.MustCompile(s.Nick)
		out = append(out, Source{Name: s.Name, Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
			if !allowed.MatchString(seed.Value) {
				return nil, nil
			}
			found, err := s.lookup(ctx, env, seed.Value)
			if err != nil || !found {
				return nil, err
			}
			return []Finding{guess("account", s.Name, strings.ReplaceAll(s.Profile, "{}", url.QueryEscape(seed.Value)))}, nil
		}})
	}
	return out
}
