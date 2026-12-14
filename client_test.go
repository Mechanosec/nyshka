package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func reply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

func fakeClient(f roundTrip) *Client {
	c := NewClient()
	c.HTTP.Transport = f
	c.Backoff = time.Millisecond
	return c
}

// stubClient serves canned responses by exact URL; any other URL fails the test.
func stubClient(t *testing.T, routes map[string]Response) *Client {
	return fakeClient(func(r *http.Request) (*http.Response, error) {
		resp, ok := routes[r.URL.String()]
		if !ok {
			t.Errorf("unexpected request: %s", r.URL)
			return nil, errors.New("no route")
		}
		out := reply(resp.Status, string(resp.Body))
		out.Request = r
		return out, nil
	})
}

func TestGetRetriesOnce(t *testing.T) {
	for _, recover := range []bool{true, false} {
		n := 0
		c := fakeClient(func(*http.Request) (*http.Response, error) {
			n++
			if n == 2 && recover {
				return reply(200, "ok"), nil
			}
			return reply(503, ""), nil
		})
		r, err := c.Get(context.Background(), "https://x.test/", nil)
		if err != nil || n != 2 {
			t.Fatalf("err %v, %d requests", err, n)
		}
		if recover && r.Err() != nil || !recover && r.Err().Error() != "HTTP 503" {
			t.Fatalf("recover=%v: %v", recover, r.Err())
		}
	}
}

func TestGetRetriesNetworkError(t *testing.T) {
	n := 0
	c := fakeClient(func(*http.Request) (*http.Response, error) {
		if n++; n == 1 {
			return nil, errors.New("reset")
		}
		return reply(200, "ok"), nil
	})
	if r, err := c.Get(context.Background(), "https://x.test/", nil); err != nil || string(r.Body) != "ok" {
		t.Fatal(r, err)
	}
}

func TestGetDoesNotRetry404(t *testing.T) {
	n := 0
	c := fakeClient(func(*http.Request) (*http.Response, error) { n++; return reply(404, ""), nil })
	if r, _ := c.Get(context.Background(), "https://x.test/", nil); r.Status != 404 || n != 1 {
		t.Fatal(r.Status, n)
	}
}

func TestRetryAfterBeyondDeadline(t *testing.T) {
	n := 0
	c := fakeClient(func(*http.Request) (*http.Response, error) {
		n++
		r := reply(429, "")
		r.Header.Set("Retry-After", "60")
		return r, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	r, err := c.Get(ctx, "https://x.test/", nil)
	if err != nil || r.Status != 429 || n != 1 || time.Since(start) > 500*time.Millisecond {
		t.Fatal(r.Status, err, n, time.Since(start))
	}
}

func TestErrorHidesURL(t *testing.T) {
	c := fakeClient(func(*http.Request) (*http.Response, error) { return nil, errors.New("boom") })
	_, err := c.Get(context.Background(), "https://x.test/?key=SECRET", nil)
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatal(err)
	}
}

func TestBodyLimit(t *testing.T) {
	c := fakeClient(func(*http.Request) (*http.Response, error) {
		return reply(200, strings.Repeat("a", maxBody+1)), nil
	})
	if _, err := c.Get(context.Background(), "https://x.test/", nil); err == nil || !strings.Contains(err.Error(), "завелика") {
		t.Fatal(err)
	}
}

func TestRedirectDropsSecrets(t *testing.T) {
	var leaked atomic.Bool
	c := fakeClient(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "api.test" {
			resp := reply(302, "")
			resp.Header.Set("Location", "https://other.test/")
			return resp, nil
		}
		for k, v := range r.Header {
			if strings.Contains(strings.Join(v, ""), "SECRET") {
				t.Logf("leaked in %s", k)
				leaked.Store(true)
			}
		}
		return reply(200, ""), nil
	})
	_, err := c.Get(context.Background(), "https://api.test/?key=SECRET", map[string]string{"hibp-api-key": "SECRET"})
	if err != nil || leaked.Load() {
		t.Fatal("key followed the redirect", err)
	}
}
