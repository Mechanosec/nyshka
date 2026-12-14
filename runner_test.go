package main

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func fixed(name string, f []Finding, err error) Source {
	return Source{Name: name, Run: func(context.Context, *Env, Seed) ([]Finding, error) { return f, err }}
}

func TestRunAllIsolatesFailure(t *testing.T) {
	src := []Source{
		fixed("a", []Finding{{Type: "ip", Value: "8.8.8.8", Level: Fact}}, nil),
		fixed("b", nil, nil), fixed("c", nil, errors.New("HTTP 502")), fixed("d", nil, ErrNoKey),
	}
	r := RunAll(context.Background(), &Env{}, Seed{KindDomain, "example.com"}, src)
	for i, want := range []SourceResult{{"a", Found, ""}, {"b", Empty, ""}, {"c", Failed, "HTTP 502"}, {"d", Skipped, ErrNoKey.Error()}} {
		if r.Sources[i] != want {
			t.Errorf("source %d = %+v", i, r.Sources[i])
		}
	}
	if len(r.Findings) != 1 || len(r.Next) != 1 || r.StartedAt.IsZero() {
		t.Fatalf("%+v", r)
	}
	if e := r.Findings[0].Evidence; len(e) != 1 || e[0].Source != "a" || e[0].At.IsZero() {
		t.Fatalf("evidence %+v", e)
	}
}

func TestRunAllTimeout(t *testing.T) {
	src := []Source{{Name: "slow", Timeout: 20 * time.Millisecond,
		Run: func(ctx context.Context, _ *Env, _ Seed) ([]Finding, error) { <-ctx.Done(); return nil, ctx.Err() }}}
	r := RunAll(context.Background(), &Env{}, Seed{}, src)
	if r.Sources[0].Status != Failed || r.Sources[0].Reason != "тайм-аут" {
		t.Fatalf("%+v", r.Sources)
	}
}

func TestRunAllLimit(t *testing.T) {
	var now, peak atomic.Int32
	var src []Source
	for i := range 20 {
		// Three waves take 90ms, so a timeout counted from the start would fail the last one.
		src = append(src, Source{Name: strconv.Itoa(i), Timeout: 70 * time.Millisecond,
			Run: func(ctx context.Context, _ *Env, _ Seed) ([]Finding, error) {
				n := now.Add(1)
				defer now.Add(-1)
				for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
				}
				time.Sleep(30 * time.Millisecond)
				return nil, ctx.Err()
			}})
	}
	r := RunAll(context.Background(), &Env{}, Seed{}, src)
	if peak.Load() != 8 {
		t.Errorf("peak %d", peak.Load())
	}
	for _, s := range r.Sources {
		if s.Status != Empty {
			t.Errorf("%+v", s)
		}
	}
}

func TestAllFailed(t *testing.T) {
	local := fixed("local", []Finding{{Type: "x"}}, nil)
	local.Local = true
	bad, good, skip := fixed("bad", nil, errors.New("x")), fixed("good", nil, nil), fixed("skip", nil, ErrNoKey)
	for i, c := range []struct {
		src  []Source
		want bool
	}{
		{[]Source{local, bad, skip}, true}, {[]Source{bad, good}, false}, {[]Source{local, skip}, false},
	} {
		if got := RunAll(context.Background(), &Env{}, Seed{}, c.src).AllFailed(c.src); got != c.want {
			t.Errorf("case %d: %v", i, got)
		}
	}
}
