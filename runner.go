package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	defaultTimeout = 15 * time.Second
	maxParallel    = 8
)

// Resolver is the part of *net.Resolver that sources use.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

type Env struct {
	Client *Client
	DNS    Resolver
	Getenv func(string) string
	slots  chan struct{} // shared limit of parallel sources; nil means a limit per RunAll
}

type Source struct {
	Name    string
	Timeout time.Duration // 0 means defaultTimeout
	Local   bool          // needs no network
	Run     func(context.Context, *Env, Seed) ([]Finding, error)
}

var (
	ErrNoKey  = errors.New("немає ключа")
	errBadKey = errors.New("ключ відхилено")
)

// RunAll queries every source in parallel; one failure never affects the others.
func RunAll(ctx context.Context, env *Env, seed Seed, sources []Source) Report {
	report := Report{Seed: seed, StartedAt: time.Now(), Sources: make([]SourceResult, len(sources)), SearchLinks: []Link{}}
	found := make([][]Finding, len(sources))
	slots := env.slots
	if slots == nil {
		slots = make(chan struct{}, maxParallel)
	}
	var wg sync.WaitGroup
	for i, s := range sources {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			found[i], report.Sources[i] = runOne(ctx, env, seed, s)
		})
	}
	wg.Wait()
	var all []Finding
	for _, f := range found {
		all = append(all, f...)
	}
	report.Findings = Merge(all)
	report.Findings = append(CrossLinks(report.Findings), report.Findings...)
	report.Next = NextSteps(seed, report.Findings)
	return report
}

// safeRun turns a panic on unexpected data into a failure of that one source.
func safeRun(ctx context.Context, env *Env, seed Seed, s Source) (f []Finding, err error) {
	defer func() {
		if p := recover(); p != nil {
			f, err = nil, fmt.Errorf("внутрішня помилка: %v", p)
		}
	}()
	return s.Run(ctx, env, seed)
}

func runOne(ctx context.Context, env *Env, seed Seed, s Source) ([]Finding, SourceResult) {
	timeout := s.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	findings, err := safeRun(ctx, env, seed, s)
	now := time.Now()
	for i := range findings {
		if len(findings[i].Evidence) == 0 {
			findings[i].Evidence = []Evidence{{}}
		}
		for j := range findings[i].Evidence {
			e := &findings[i].Evidence[j]
			e.Source, e.At = s.Name, now
		}
	}
	result := SourceResult{Name: s.Name, Status: Empty}
	var netErr net.Error
	switch {
	case errors.Is(err, ErrNoKey):
		result.Status, result.Reason = Skipped, err.Error()
	case errors.Is(err, context.Canceled):
		result.Status, result.Reason = Failed, "перервано"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		result.Status, result.Reason = Failed, "тайм-аут"
	case err != nil:
		result.Status, result.Reason = Failed, err.Error()
	case len(findings) > 0:
		result.Status = Found
	}
	return findings, result
}

// AllFailed reports whether network sources were tried and none answered.
func (r Report) AllFailed(sources []Source) bool {
	tried := false
	for i, s := range sources {
		if s.Local || r.Sources[i].Status == Skipped {
			continue
		}
		if r.Sources[i].Status != Failed {
			return false
		}
		tried = true
	}
	return tried
}
