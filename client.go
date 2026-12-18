package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	userAgent = "nyshka/0.1"
	maxBody   = 10 << 20
)

type Response struct {
	Status int
	Body   []byte
}

func (r Response) Err() error {
	if r.Status == http.StatusOK {
		return nil
	}
	return fmt.Errorf("HTTP %d", r.Status)
}

type Client struct {
	HTTP    *http.Client
	Backoff time.Duration
	lists   *listCache              // nil: no caching
	Spend   func(key string)        // told of each request to a paid API, by the name of its key
	Getenv  func(key string) string // optional keys the client itself adds, such as a GitHub token
}

func NewClient() *Client {
	return &Client{Backoff: time.Second, HTTP: &http.Client{Transport: publicTransport(), CheckRedirect: checkRedirect}, lists: &listCache{got: map[string]cachedList{}}}
}

// checkRedirect keeps API keys from following a redirect to another host.
// Referer is dropped too: it would carry the key from a query string.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("забагато перенаправлень")
	}
	if req.URL.Scheme != "https" {
		return errors.New("перенаправлення на незахищену адресу")
	}
	req.Header.Del("Referer")
	if req.URL.Host != via[0].URL.Host {
		for name := range req.Header { // any other header may hold a key
			if name != "User-Agent" && name != "Accept" {
				req.Header.Del(name)
			}
		}
	}
	return nil
}

// Get retries once after a network error, 5xx or a 429 that says when to come back,
// if the deadline allows it. A 429 without Retry-After is usually a spent daily quota.
func (c *Client) Get(ctx context.Context, url string, headers map[string]string) (Response, error) {
	// Some servers accept a connection and then hang, so leave time for a second try.
	first, cancel := ctx, context.CancelFunc(func() {})
	// Sources with a longer timeout are known to be slow: do not cut them short.
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= defaultTimeout {
		first, cancel = context.WithTimeout(ctx, time.Until(deadline)*6/10)
	}
	resp, wait, err := c.once(first, url, nil, headers)
	cancel()
	if err == nil && (resp.Status != http.StatusTooManyRequests || wait == c.Backoff) && resp.Status < 500 || errors.Is(err, errTooBig) {
		return resp, err
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= wait {
		return resp, err
	}
	select {
	case <-ctx.Done():
		return resp, err
	case <-time.After(wait):
	}
	resp, _, err = c.once(ctx, url, nil, headers)
	return resp, err
}

// Post is sent once: a repeat could be billed twice.
func (c *Client) Post(ctx context.Context, url string, body []byte, headers map[string]string) (Response, error) {
	resp, _, err := c.once(ctx, url, body, headers)
	return resp, err
}

var errTooBig = errors.New("відповідь завелика")

func (c *Client) once(ctx context.Context, rawURL string, send []byte, headers map[string]string) (Response, time.Duration, error) {
	method, payload := http.MethodGet, io.Reader(nil)
	if send != nil {
		method, payload = http.MethodPost, bytes.NewReader(send)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, payload)
	if err != nil {
		return Response{}, 0, errors.New("некоректна адреса запиту")
	}
	req.Header.Set("User-Agent", userAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if c.Getenv != nil && strings.HasPrefix(rawURL, "https://api.github.com/") && req.Header.Get("Authorization") == "" { // a key being checked wins
		if token := c.Getenv("NYSHKA_GITHUB_KEY"); token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		// url.Error prints the whole URL, which may hold an API key.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
			if strings.Contains(err.Error(), "Location header") { // quotes the address
				err = errors.New("некоректне перенаправлення")
			}
		}
		return Response{}, c.Backoff, err
	}
	defer resp.Body.Close()
	c.spend(rawURL)
	wait := c.Backoff
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
		wait = time.Duration(s) * time.Second
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return Response{}, wait, err
	}
	if len(body) > maxBody {
		return Response{}, 0, errTooBig
	}
	return Response{resp.StatusCode, body}, wait, nil
}
