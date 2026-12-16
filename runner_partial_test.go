package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestPartialFindings(t *testing.T) {
	var mu sync.Mutex
	var steps []Progress
	env := offline(fakeDNS{})
	env.Progress = func(p Progress) { mu.Lock(); steps = append(steps, p); mu.Unlock() }
	slow := Source{Name: "Many sites", Timeout: time.Minute, Run: func(_ context.Context, env *Env, _ Seed) ([]Finding, error) {
		env.found(guess("account", "A", "https://a.test/bob"))
		return []Finding{guess("account", "A", "https://a.test/bob"), guess("account", "B", "https://b.test/bob")}, nil
	}}
	report := RunAll(t.Context(), env, Seed{KindNick, "bob"}, []Source{slow})
	if len(steps) != 3 || steps[1].Source != "Many sites" || steps[1].Result != nil || steps[1].Findings[0].Evidence[0].Source != "Many sites" {
		t.Fatalf("%+v", steps)
	}
	if steps[0].Limits[0] != time.Minute || len(report.Findings) != 2 {
		t.Error(steps[0].Limits, report.Findings)
	}
}
