package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const intelxAPI = "https://free.intelx.io" // the host for keys of the free sign-up

var intelxWait = time.Second // between polls of a running search

var errIntelxEmpty = errors.New("Intelligence X відповів порожньо: так він відповідає на ключ, якого не знає")

// intelx asks Intelligence X in which leaks, pastes and dumps a phone, email or domain appears.
// Only the names, places and dates of those files go into the report, never their content.
func intelx(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
	key := env.Getenv("NYSHKA_INTELX_KEY")
	if key == "" {
		return nil, ErrNoKey
	}
	auth := map[string]string{"X-Key": key}
	q := url.Values{"term": {seed.Value}, "maxresults": {"20"}, "media": {"0"}, "sort": {"4"}, "timeout": {"0"}, "datefrom": {""}, "dateto": {""}}
	r, err := env.Client.Post(ctx, intelxAPI+"/intelligent/search?"+q.Encode(), []byte{}, auth) // empty, not nil: nil means GET
	if err != nil {
		return nil, err
	}
	if err := intelxErr(r); err != nil {
		return nil, err
	}
	if len(r.Body) == 0 {
		return nil, errIntelxEmpty
	}
	var start struct{ ID string }
	if err := json.Unmarshal(r.Body, &start); err != nil || start.ID == "" {
		return nil, fmt.Errorf("HTTP %d", r.Status)
	}
	var out []Finding
	for range 10 {
		r, err := env.Client.Get(ctx, intelxAPI+"/intelligent/search/result?limit=20&id="+url.QueryEscape(start.ID), auth)
		if err != nil {
			return out, err
		}
		if err := intelxErr(r); err != nil {
			return out, err
		}
		var page struct {
			Status  int
			Records []struct{ SystemID, Name, Date, BucketH string }
		}
		if err := json.Unmarshal(r.Body, &page); err != nil {
			return out, fmt.Errorf("HTTP %d", r.Status)
		}
		for _, x := range page.Records {
			v := Clean(x.BucketH)
			if name := Clean(x.Name); name != "" {
				v += ": " + name
			}
			if d, _, _ := strings.Cut(x.Date, " "); d != "" {
				v += ", " + d
			}
			out = append(out, fact("breach", v, "https://intelx.io/?did="+url.QueryEscape(x.SystemID)))
		}
		switch page.Status {
		case 0, 3: // more to come
			select {
			case <-ctx.Done():
				return out, ctx.Err()
			case <-time.After(intelxWait):
			}
		default:
			return Merge(out), nil
		}
	}
	return Merge(out), nil
}

func intelxErr(r Response) error {
	switch r.Status {
	case 401, 403:
		return errBadKey
	case 402:
		return errNoCredits
	}
	return nil
}
