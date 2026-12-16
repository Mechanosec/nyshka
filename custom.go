package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Custom is a JSON API that the user added in the web interface.
type Custom struct {
	Name   string
	Kinds  []Kind
	URL    string // "{}" is the checked value, "{digits}" its digits only, "{key}" the key
	Header string `json:",omitempty"` // "Name: value", may hold "{key}"
	Fields []Field
}

// Field says which part of the answer to show and under what label.
type Field struct{ Type, Path string }

var allKinds = []Kind{KindNick, KindEmail, KindPhone, KindDomain, KindIP, KindWallet}

// keyName cannot collide with a name of an environment variable.
func (c Custom) keyName() string { return "custom:" + c.Name }

func (c Custom) NeedsKey() bool { return strings.Contains(c.URL+c.Header, "{key}") }

var (
	headerRe  = regexp.MustCompile(`^([A-Za-z0-9-]+):\s*(\S.*)$`)
	isControl = func(s string) bool { return strings.ContainsFunc(s, unicode.IsControl) }
)

func (c Custom) validate() error {
	if err := c.validateRequest(); err != nil {
		return err
	}
	if len(c.Fields) == 0 {
		return errors.New("вибери хоча б одне поле з відповіді")
	}
	for _, f := range c.Fields {
		if strings.TrimSpace(f.Type) == "" || f.Path == "" || len(f.Type) > 100 || isControl(f.Type) {
			return errors.New("у кожного поля має бути назва")
		}
	}
	return nil
}

// validateRequest checks everything needed for a trial request.
func (c Custom) validateRequest() error {
	switch {
	case strings.TrimSpace(c.Name) == "" || len(c.Name) > 80 || isControl(c.Name):
		return errors.New("вкажи назву, до 40 літер")
	case slices.ContainsFunc(builtInNames(), func(n string) bool { return strings.EqualFold(n, c.Name) }):
		return errors.New("ця назва зайнята вбудованим джерелом")
	case len(c.Kinds) == 0 || slices.ContainsFunc(c.Kinds, func(k Kind) bool { return !slices.Contains(allKinds, k) }):
		return errors.New("вибери, що перевіряє сервіс")
	case !strings.Contains(c.URL, "{}") && !strings.Contains(c.URL, "{digits}"):
		return errors.New("в адресі має бути {} або {digits} на місці значення")
	case c.Header != "" && (isControl(c.Header) || !headerRe.MatchString(c.Header)):
		return errors.New("заголовок має вигляд «Назва: значення»")
	}
	address, secure := strings.CutPrefix(c.URL, "https://")
	host := address
	if i := strings.IndexAny(address, "/?#"); i >= 0 {
		host = address[:i]
	}
	u, err := url.Parse(c.fill("x", "x"))
	if err != nil || !secure || u.Host == "" || u.User != nil || strings.Contains(host, "{") || isControl(c.URL) {
		return errors.New("адреса має починатися з https:// і справжнього домену")
	}
	return nil
}

func builtInNames() []string {
	names := []string{searchName}
	for _, list := range [][]Source{DomainSources("example.com"), IPSources(), EmailSources(), PhoneSources(), NickSources()} {
		for _, s := range list {
			names = append(names, s.Name)
		}
	}
	return names
}

// fill puts the value and the key into the address.
func (c Custom) fill(value, key string) string {
	path, query, _ := strings.Cut(c.URL, "?")
	out := strings.NewReplacer("{}", url.PathEscape(value), "{digits}", onlyDigits(value), "{key}", url.PathEscape(key)).Replace(path)
	if query != "" {
		out += "?" + strings.NewReplacer("{}", url.QueryEscape(value), "{digits}", onlyDigits(value), "{key}", url.QueryEscape(key)).Replace(query)
	}
	return out
}

// Shown is the address without its query: people paste keys there.
func (c Custom) Shown() string {
	path, _, query := strings.Cut(c.URL, "?")
	if query {
		path += "?…"
	}
	return path
}

func (c Custom) request(ctx context.Context, env *Env, value, key string) (Response, error) {
	if c.NeedsKey() && key == "" {
		return Response{}, ErrNoKey
	}
	headers := map[string]string{"Accept": "application/json"}
	if m := headerRe.FindStringSubmatch(c.Header); m != nil {
		headers[m[1]] = strings.NewReplacer("{}", value, "{digits}", onlyDigits(value), "{key}", key).Replace(m[2])
	}
	r, err := env.Client.Get(ctx, c.fill(value, key), headers)
	if err != nil || r.Status == http.StatusNotFound {
		return r, err
	}
	if r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden && c.NeedsKey() {
		return r, errBadKey
	}
	if err := r.Err(); err != nil {
		return r, err
	}
	if !json.Valid(r.Body) {
		return r, errors.New("відповідь не у форматі JSON")
	}
	if key != "" { // some services repeat the request in the answer
		quoted, _ := json.Marshal(key)
		for _, k := range []string{key, url.QueryEscape(key), url.PathEscape(key), strings.Trim(string(quoted), `"`)} {
			r.Body = bytes.ReplaceAll(r.Body, []byte(k), []byte("•••"))
		}
	}
	return r, nil
}

func (c Custom) source() Source {
	return Source{Name: c.Name, Run: func(ctx context.Context, env *Env, seed Seed) ([]Finding, error) {
		r, err := c.request(ctx, env, seed.Value, env.Getenv(c.keyName()))
		if err == nil && r.Status == http.StatusNotFound {
			err = errors.New("HTTP 404: про це немає даних або адреса вже не працює")
		}
		if err != nil {
			return nil, err
		}
		u, err := url.Parse(c.fill("x", "x"))
		if err != nil {
			return nil, err
		}
		var doc any
		dec := json.NewDecoder(bytes.NewReader(r.Body))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			return nil, err
		}
		// Evidence links to the site only: the full address may hold the key.
		home := "https://" + u.Host + "/"
		var out []Finding
		known := false
		for _, f := range c.Fields {
			path := strings.Split(f.Path, ".")
			known = known || exists(doc, path)
			found := Site{Profile: home, Details: []Detail{{Type: f.Type, Path: f.Path}}}.extract(r.Body, "")
			if len(found) == 0 { // not a date or a link after all: show it as it is
				for _, raw := range walk(doc, path) {
					if text := []rune(plainText(raw)); len(text) > 0 && len(found) < maxDetails {
						found = append(found, guess(f.Type, string(text[:min(len(text), maxText)]), home))
					}
				}
			}
			out = append(out, found...)
		}
		if !known { // many services report errors with HTTP 200
			return nil, errors.New("у відповіді немає вибраних полів")
		}
		return out, nil
	}}
}

// exists tells a missing field from an empty one.
func exists(v any, path []string) bool {
	if len(path) == 0 {
		return true
	}
	if list, ok := v.([]any); ok && path[0] == "[]" {
		return len(list) == 0 || slices.ContainsFunc(list, func(x any) bool { return exists(x, path[1:]) })
	}
	obj, _ := v.(map[string]any)
	next, ok := obj[path[0]]
	return ok && exists(next, path[1:])
}

// Sample is one value from a trial answer, to pick fields from.
type Sample struct {
	Path   string `json:"path"`
	Sample string `json:"sample"`
}

const maxSamples = 100

func flatten(body []byte) []Sample {
	var doc any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if dec.Decode(&doc) != nil {
		return nil
	}
	out := []Sample{}
	seen := map[string]bool{}
	var visit func(v any, path []string)
	visit = func(v any, path []string) {
		switch x := v.(type) {
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(x)) {
				if k != "" && !strings.Contains(k, ".") { // a dot separates the parts of a path
					visit(x[k], append(slices.Clone(path), k))
				}
			}
		case []any:
			for _, item := range x[:min(len(x), 5)] {
				visit(item, append(slices.Clone(path), "[]"))
			}
		default:
			p := strings.Join(path, ".")
			if text := walk(v, nil); len(text) == 1 && p != "" && !seen[p] && len(out) < maxSamples {
				seen[p] = true
				short := []rune(Clean(text[0]))
				out = append(out, Sample{p, string(short[:min(len(short), 100)])})
			}
		}
	}
	visit(doc, nil)
	return out
}
