//go:build live

package main

import (
	"context"
	"testing"
	"time"
)

// TestLiveSites checks that every site still tells a real nick from a made-up one.
// Run: go test -tags live -run TestLiveSites -v .
func TestLiveSites(t *testing.T) {
	env := &Env{Client: NewClient()}
	for _, s := range sites {
		t.Run(s.Name, func(t *testing.T) {
			for nick, want := range map[string]bool{s.Known: true, "zqxjv83kd0qwe": false} {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				found, details, err := s.lookup(ctx, env, nick)
				cancel()
				if want {
					for _, d := range details {
						t.Logf("%s = %s", d.Type, d.Value)
					}
				}
				if err != nil || found != want {
					t.Errorf("%s: found=%v err=%v", nick, found, err)
				}
			}
		})
	}
}
