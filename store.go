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
	"syscall"
	"time"
)

// Store keeps keys, custom services and reports in owner-only files.
type Store struct {
	Config, Data string // empty when there is no home folder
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

// lock protects the settings from other goroutines and other running copies of nyshka.
func (s *Store) lock() (unlock func(), err error) {
	if s.Config == "" {
		return nil, errNoFolder
	}
	if err := os.MkdirAll(s.Config, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(s.Config, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil // closing releases the lock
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
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	return s.setKey(name, value)
}

func (s *Store) setKey(name, value string) error {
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

// SaveService adds a service and its key, if there is one.
func (s *Store) SaveService(c Custom, key string) error {
	if err := c.validate(); err != nil {
		return err
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	list, err := s.Services()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(list, func(x Custom) bool { return strings.EqualFold(x.Name, c.Name) }) {
		return errors.New("сервіс із такою назвою вже є")
	}
	if key != "" { // first: a key without a service harms nobody, the reverse does
		if err := s.setKey(c.keyName(), key); err != nil {
			return err
		}
	}
	return writeJSON(s.servicesPath(), append(list, c))
}

func (s *Store) DeleteService(name string) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	list, err := s.Services()
	if err != nil {
		return err
	}
	list = slices.DeleteFunc(list, func(x Custom) bool { return x.Name == name })
	if err := writeJSON(s.servicesPath(), list); err != nil {
		return err
	}
	return s.setKey(Custom{Name: name}.keyName(), "")
}

// Saved is one line of the history.
type Saved struct {
	ID             string
	Seed           Seed
	StartedAt      time.Time
	Facts, Guesses int
	Project        string // "" outside a project
	ProjectName    string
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

// newID is a time with a random tail, for reports and projects.
func newID(t time.Time) string {
	var tail [4]byte
	rand.Read(tail[:])
	return t.UTC().Format("20060102-150405") + "-" + hex.EncodeToString(tail[:])
}

func (s *Store) SaveReport(r Report) (string, error) {
	id := newID(r.StartedAt)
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

// History lists saved reports, newest first, and counts the damaged ones.
// projects name the project of each report; nil leaves the column empty.
// ponytail: reads every report; keep an index if thousands make the page slow.
func (s *Store) History(projects []Project) (out []Saved, broken int, err error) {
	if s.Data == "" {
		return nil, 0, nil
	}
	files, err := os.ReadDir(filepath.Join(s.Data, "history"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	in := map[string]Project{}
	for _, p := range projects {
		for _, x := range p.Scans {
			in[x.Report] = p
		}
	}
	for _, f := range files {
		id := strings.TrimSuffix(f.Name(), ".json")
		if !reportID.MatchString(id) {
			continue
		}
		r, err := s.LoadReport(id)
		if err != nil {
			broken++ // one damaged file must not hide the others
			continue
		}
		p := in[id]
		out = append(out, Saved{id, r.Seed, r.StartedAt, len(byLevel(r, Fact)), len(byLevel(r, Hypothesis)), p.ID, p.Name})
	}
	slices.SortFunc(out, func(a, b Saved) int { return cmp.Or(b.StartedAt.Compare(a.StartedAt), strings.Compare(a.ID, b.ID)) })
	return out, broken, err
}

func (s *Store) ClearHistory() error {
	if s.Data == "" {
		return nil
	}
	return os.RemoveAll(filepath.Join(s.Data, "history"))
}
