package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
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
	Extended bool // also run extendedSources
	Exact    bool // a nick only as typed: no similar nicks
	Client   *Client
	DNS      Resolver
	Getenv   func(string) string
	Store    *Store // saved keys and custom services; may be nil
	// Progress, if set, is told when sources start and when each one ends, from several goroutines.
	Progress func(Progress)
	slots    chan struct{} // shared limit of parallel sources; nil means a limit per RunAll
	partial  func([]Finding)
}

// found shows findings before the source ends: a source that asks many sites calls it as it goes.
func (e *Env) found(f ...Finding) {
	if e.partial != nil && len(f) > 0 {
		e.partial(f)
	}
}

// Progress is one step of a running check: the start of all sources or the result of one.
type Progress struct {
	Seed     Seed
	Names    []string        // at the start
	Limits   []time.Duration // at the start: how long each source may take
	Source   string          // findings of a source that is still running
	Result   *SourceResult
	Findings []Finding
}

type Source struct {
	Name    string
	Timeout time.Duration // 0 means defaultTimeout
	Local   bool          // needs no network
	Run     func(context.Context, *Env, Seed) ([]Finding, error)
}

var (
	ErrNoKey  = errors.New("немає ключа, додай його в nyshka ui")
	errBadKey = errors.New("ключ відхилено, перевір його на сторінці «Сервіси»")
)

// RunAll queries every source in parallel; one failure never affects the others.
func RunAll(ctx context.Context, env *Env, seed Seed, sources []Source) Report {
	report := Report{Seed: seed, StartedAt: time.Now(), Sources: make([]SourceResult, len(sources))}
	found := make([][]Finding, len(sources))
	progress := env.Progress
	if progress == nil {
		progress = func(Progress) {}
	}
	names, limits := make([]string, len(sources)), make([]time.Duration, len(sources))
	for i, s := range sources {
		names[i], limits[i] = s.Name, s.timeout()
	}
	progress(Progress{Seed: seed, Names: names, Limits: limits})
	slots := env.slots
	if slots == nil {
		slots = make(chan struct{}, maxParallel)
	}
	var wg sync.WaitGroup
	for i, s := range sources {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			local := *env
			local.partial = func(f []Finding) {
				f = slices.Clone(f)
				for j := range f {
					f[j].Evidence = slices.Clone(f[j].Evidence)
				}
				stamp(f, s.Name, time.Now())
				progress(Progress{Seed: seed, Source: s.Name, Findings: f})
			}
			found[i], report.Sources[i] = runOne(ctx, &local, seed, s)
			progress(Progress{Seed: seed, Result: &report.Sources[i], Findings: found[i]})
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

// emptyNote explains an empty result; it is not a failure.
type emptyNote string

func (n emptyNote) Error() string { return string(n) }

func runOne(ctx context.Context, env *Env, seed Seed, s Source) ([]Finding, SourceResult) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()
	findings, err := safeRun(ctx, env, seed, s)
	stamp(findings, s.Name, time.Now())
	result := SourceResult{Name: s.Name, Status: Empty}
	var netErr net.Error
	var note emptyNote
	switch {
	case errors.As(err, &note):
		result.Reason = err.Error()
	case errors.Is(err, ErrNoKey), errors.Is(err, errBusy), errors.Is(err, errRobot), errors.Is(err, errNoCredits): // not checked, and not a fault of nyshka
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

func (s Source) timeout() time.Duration {
	if s.Timeout == 0 {
		return defaultTimeout
	}
	return s.Timeout
}

// stamp marks findings with the source and the time.
func stamp(findings []Finding, name string, now time.Time) {
	for i := range findings {
		if len(findings[i].Evidence) == 0 {
			findings[i].Evidence = []Evidence{{}}
		}
		for j := range findings[i].Evidence {
			e := &findings[i].Evidence[j]
			if e.Source == "" { // a source may name where a finding really came from
				e.Source = name
			}
			e.At = now
		}
	}
}
