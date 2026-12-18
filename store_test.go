package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testStore(t *testing.T) *Store {
	d := t.TempDir()
	return &Store{Config: filepath.Join(d, "config"), Data: filepath.Join(d, "data")}
}

func TestKeysAreOwnerOnly(t *testing.T) {
	s := testStore(t)
	if err := s.SetKey("A", "one"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetKey("B", "two"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetKey("A", ""); err != nil {
		t.Fatal(err)
	}
	keys, err := s.Keys()
	if err != nil || len(keys) != 1 || keys["B"] != "two" {
		t.Error(keys, err)
	}
	for path, want := range map[string]os.FileMode{s.Config: 0o700, filepath.Join(s.Config, "keys.json"): 0o600} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v", path, fi.Mode(), err)
		}
	}
}

func TestBrokenKeyFileIsKept(t *testing.T) {
	s := testStore(t)
	os.MkdirAll(s.Config, 0o700)
	path := filepath.Join(s.Config, "keys.json")
	os.WriteFile(path, []byte("{broken"), 0o600)
	if err := s.SetKey("A", "one"); err == nil {
		t.Error("a broken file was replaced, other keys are lost")
	}
	if b, _ := os.ReadFile(path); string(b) != "{broken" {
		t.Errorf("%s", b)
	}
}

func TestEnvironmentBeatsFile(t *testing.T) {
	s := testStore(t)
	s.SetKey("NYSHKA_HIBP_KEY", "file")
	if got := s.Getenv("NYSHKA_HIBP_KEY"); got != "file" {
		t.Error(got)
	}
	t.Setenv("NYSHKA_HIBP_KEY", "env")
	if got := s.Getenv("NYSHKA_HIBP_KEY"); got != "env" {
		t.Error(got)
	}
}

func TestHistory(t *testing.T) {
	s := testStore(t)
	old, recent := testReport(), testReport()
	old.StartedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	recent.StartedAt = old.StartedAt.Add(time.Hour)
	id1, err := s.SaveReport(old)
	if err != nil {
		t.Fatal(err)
	}
	id2, _ := s.SaveReport(recent)
	os.WriteFile(filepath.Join(s.Data, "history", "20260101-000000-00000000.json"), []byte("{"), 0o600) // one bad file hides nothing else
	list, broken, err := s.History(nil)
	if err != nil || broken != 1 || len(list) != 2 || list[0].ID != id2 || list[1].ID != id1 {
		t.Fatalf("%+v %v", list, err)
	}
	if r, err := s.LoadReport(id1); err != nil || r.Seed != old.Seed || len(r.Findings) != len(old.Findings) {
		t.Error(r, err)
	}
	if fi, _ := os.Stat(filepath.Join(s.Data, "history", id1+".json")); fi.Mode().Perm() != 0o600 {
		t.Error(fi.Mode())
	}
	if err := s.DeleteReport(id1); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"../../config/keys", "", "x", id2 + "/.."} {
		if _, err := s.LoadReport(bad); err == nil {
			t.Errorf("loaded %q", bad)
		}
		if err := s.DeleteReport(bad); err == nil {
			t.Errorf("deleted %q", bad)
		}
	}
	if err := s.ClearHistory(); err != nil {
		t.Error(err)
	}
	if list, _, _ := s.History(nil); len(list) != 0 {
		t.Error(list)
	}
}

func TestNoHomeFolder(t *testing.T) {
	s := &Store{}
	if k, err := s.Keys(); err != nil || len(k) != 0 {
		t.Error(k, err)
	}
	if err := s.SetKey("A", "b"); err == nil || !strings.Contains(err.Error(), "папк") {
		t.Error(err)
	}
}
