package main

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Store keeps keys, custom services and reports in owner-only files.
type Store struct {
	Config, Data string // empty when there is no home folder
	mu           sync.Mutex
}

func userStore() *Store {
	s := &Store{}
	if dir, err := os.UserConfigDir(); err == nil {
		s.Config = filepath.Join(dir, "nyshka")
	}
	if dir := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(dir) {
		s.Data = filepath.Join(dir, "nyshka")
	} else if home, err := os.UserHomeDir(); err == nil {
		s.Data = filepath.Join(home, ".local", "share", "nyshka")
	}
	return s
}

var errNoFolder = errors.New("немає домашньої папки, зберігати нікуди")

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("файл %s пошкоджено", path)
	}
	return nil
}

// writeJSON replaces the file in one step, so a crash cannot leave half of it.
func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // created as 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (s *Store) keysPath() string     { return filepath.Join(s.Config, "keys.json") }
func (s *Store) servicesPath() string { return filepath.Join(s.Config, "services.json") }

func (s *Store) Keys() (map[string]string, error) {
	keys := map[string]string{}
	if s == nil || s.Config == "" {
		return keys, nil
	}
	return keys, readJSON(s.keysPath(), &keys)
}

// SetKey saves a key; an empty value deletes it.
func (s *Store) SetKey(name, value string) error {
	if s.Config == "" {
		return errNoFolder
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	keys, err := s.Keys()
	if err != nil {
		return err
	}
	if value == "" {
		delete(keys, name)
	} else {
		keys[name] = value
	}
	return writeJSON(s.keysPath(), keys)
}

// Getenv looks in the environment first, then among the saved keys.
func (s *Store) Getenv(name string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	keys, _ := s.Keys() // main warns about a broken file
	return keys[name]
}

func (s *Store) Services() ([]Custom, error) {
	var list []Custom
	if s == nil || s.Config == "" {
		return nil, nil
	}
	return list, readJSON(s.servicesPath(), &list)
}

func (s *Store) SaveService(c Custom) error {
	if err := c.validate(); err != nil {
		return err
	}
	if s.Config == "" {
		return errNoFolder
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.Services()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(list, func(x Custom) bool { return strings.EqualFold(x.Name, c.Name) }) {
		return errors.New("сервіс із такою назвою вже є")
	}
	return writeJSON(s.servicesPath(), append(list, c))
}

func (s *Store) DeleteService(name string) error {
	if s.Config == "" {
		return errNoFolder
	}
	s.mu.Lock()
	list, err := s.Services()
	if err == nil {
		list = slices.DeleteFunc(list, func(x Custom) bool { return x.Name == name })
		err = writeJSON(s.servicesPath(), list)
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.SetKey(Custom{Name: name}.keyName(), "")
}

// Saved is one line of the history.
type Saved struct {
	ID             string
	Seed           Seed
	StartedAt      time.Time
	Facts, Guesses int
}

var reportID = regexp.MustCompile(`^\d{8}-\d{6}-[0-9a-f]{8}$`)

func (s *Store) reportPath(id string) (string, error) {
	if s.Data == "" {
		return "", errNoFolder
	}
	if !reportID.MatchString(id) {
		return "", fs.ErrNotExist
	}
	return filepath.Join(s.Data, "history", id+".json"), nil
}

func (s *Store) SaveReport(r Report) (string, error) {
	var tail [4]byte
	rand.Read(tail[:])
	id := r.StartedAt.UTC().Format("20060102-150405") + "-" + hex.EncodeToString(tail[:])
	path, err := s.reportPath(id)
	if err != nil {
		return "", err
	}
	return id, writeJSON(path, r)
}

func (s *Store) LoadReport(id string) (r Report, err error) {
	path, err := s.reportPath(id)
	if err != nil {
		return r, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(b, &r)
}

func (s *Store) DeleteReport(id string) error {
	path, err := s.reportPath(id)
	if err != nil {
		return err
	}
	return os.Remove(path)
}

// History lists saved reports, newest first.
// ponytail: reads every report; keep an index if thousands make the page slow.
func (s *Store) History() ([]Saved, error) {
	if s.Data == "" {
		return nil, nil
	}
	files, err := os.ReadDir(filepath.Join(s.Data, "history"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var out []Saved
	for _, f := range files {
		id := strings.TrimSuffix(f.Name(), ".json")
		r, err := s.LoadReport(id)
		if err != nil {
			continue // one damaged file must not hide the others
		}
		out = append(out, Saved{id, r.Seed, r.StartedAt, len(byLevel(r, Fact)), len(byLevel(r, Hypothesis))})
	}
	slices.SortFunc(out, func(a, b Saved) int { return cmp.Or(b.StartedAt.Compare(a.StartedAt), strings.Compare(a.ID, b.ID)) })
	return out, err
}

func (s *Store) ClearHistory() error {
	if s.Data == "" {
		return nil
	}
	return os.RemoveAll(filepath.Join(s.Data, "history"))
}
