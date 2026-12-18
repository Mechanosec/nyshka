package main

// Projects group scans into a tree: which scan grew from which lead, and what is still unchecked.

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

type ProjectScan struct {
	Report string `json:"report"`
	Parent string `json:"parent,omitempty"` // "" for a root
	Lead   *Lead  `json:"lead,omitempty"`   // the parent's lead this scan grew from
}

type Project struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Created time.Time         `json:"created"`
	Scans   []ProjectScan     `json:"scans"`
	NotMine []string          `json:"not_mine,omitempty"` // lead keys
	Notes   map[string]string `json:"notes,omitempty"`    // node id -> note, at most 2000 runes
}

// ponytail: one process; a file lock if two nyshka ui run at once
var projectMu sync.Mutex

func (s *Store) projectPath(id string) (string, error) {
	if s.Data == "" {
		return "", errNoFolder
	}
	if !reportID.MatchString(id) {
		return "", fs.ErrNotExist
	}
	return filepath.Join(s.Data, "projects", id+".json"), nil
}

func (s *Store) NewProject(name string) (Project, error) {
	now := time.Now()
	p := Project{ID: newID(now), Name: name, Created: now, Scans: []ProjectScan{}}
	path, err := s.projectPath(p.ID)
	if err != nil {
		return p, err
	}
	return p, writeJSON(path, p)
}

func (s *Store) LoadProject(id string) (p Project, err error) {
	path, err := s.projectPath(id)
	if err != nil {
		return p, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return p, fmt.Errorf("файл %s пошкоджено", path)
	}
	return p, nil
}

// UpdateProject loads a project, changes it and saves it, all under one lock.
func (s *Store) UpdateProject(id string, change func(*Project) error) (Project, error) {
	projectMu.Lock()
	defer projectMu.Unlock()
	p, err := s.LoadProject(id)
	if err != nil {
		return p, err
	}
	if err := change(&p); err != nil {
		return p, err
	}
	path, _ := s.projectPath(id)
	return p, writeJSON(path, p)
}

// DeleteProject removes the project file only; its reports stay in the history.
func (s *Store) DeleteProject(id string) error {
	projectMu.Lock() // so a running UpdateProject cannot write it back
	defer projectMu.Unlock()
	path, err := s.projectPath(id)
	if err != nil {
		return err
	}
	return os.Remove(path)
}

// Projects lists projects, newest first; a damaged file is skipped.
func (s *Store) Projects() ([]Project, error) {
	if s.Data == "" {
		return nil, nil
	}
	files, err := os.ReadDir(filepath.Join(s.Data, "projects"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	var out []Project
	for _, f := range files {
		if p, err := s.LoadProject(strings.TrimSuffix(f.Name(), ".json")); err == nil {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b Project) int { return cmp.Or(b.Created.Compare(a.Created), strings.Compare(a.ID, b.ID)) })
	return out, err
}

// ProjectOf finds the project a report belongs to.
// ponytail: reads every project, index if slow
func (s *Store) ProjectOf(report string) (Project, bool, error) {
	list, err := s.Projects()
	for _, p := range list {
		if slices.ContainsFunc(p.Scans, func(x ProjectScan) bool { return x.Report == report }) {
			return p, true, err
		}
	}
	return Project{}, false, err
}

// ReportsOf loads the reports of a project; missing and damaged ones are absent.
func (s *Store) ReportsOf(p Project) map[string]Report {
	out := map[string]Report{}
	for _, x := range p.Scans {
		if r, err := s.LoadReport(x.Report); err == nil {
			out[x.Report] = r
		}
	}
	return out
}

type graphNode struct {
	ID       string     `json:"id"` // report id; report id + "/d1"… for a legacy Deeper report; lead key for an open lead
	Label    string     `json:"label"`
	Kind     Kind       `json:"kind"`
	Scan     string     `json:"scan,omitempty"`   // report to open; "" for an open lead and a legacy node
	Parent   string     `json:"parent,omitempty"` // node id
	Findings int        `json:"findings"`
	Open     bool       `json:"open,omitempty"`    // a lead not checked yet
	Legacy   bool       `json:"legacy,omitempty"`  // from Deeper, read-only
	Missing  bool       `json:"missing,omitempty"` // report deleted from history
	NotMine  bool       `json:"not_mine,omitempty"`
	Why      string     `json:"why,omitempty"` // origin() of the lead
	Note     string     `json:"note,omitempty"`
	Summary  []string   `json:"summary,omitempty"` // up to 8 lines "label: value", facts first
	At       *time.Time `json:"at,omitempty"`      // nil for an open lead
}

type graphEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Cross bool   `json:"cross,omitempty"` // the same value in two scans
	Value string `json:"value,omitempty"`
}

type projectGraph struct {
	ID    string      `json:"id"`
	Name  string      `json:"name"`
	Nodes []graphNode `json:"nodes"`
	Edges []graphEdge `json:"edges"`
}

// summaryLines flattens summarize into "title: value" lines, facts first, at most 8.
func summaryLines(lang string, findings []Finding) []string {
	var facts, guesses []string
	for _, line := range summarize(lang, findings) {
		for _, it := range line.Items {
			s := line.Title + ": " + it.Value
			if it.Fact {
				facts = append(facts, s)
			} else {
				guesses = append(guesses, s)
			}
		}
	}
	out := append(facts, guesses...)
	return out[:min(8, len(out))]
}

// scanSeed is the seed of a project scan: from its report, or from its lead when the report is gone.
func scanSeed(x ProjectScan, reports map[string]Report) Seed {
	if r, ok := reports[x.Report]; ok {
		return r.Seed
	}
	if x.Lead != nil {
		return x.Lead.Seed
	}
	return Seed{}
}

func why(lang string, f *Finding) string {
	if f == nil {
		return ""
	}
	return origin(lang, f)
}

func buildGraph(lang string, p Project, reports map[string]Report) projectGraph {
	g := projectGraph{ID: p.ID, Name: p.Name, Nodes: []graphNode{}, Edges: []graphEdge{}}
	index := map[string]int{}    // node id -> position in g.Nodes
	owner := map[string]string{} // lead key -> node id of the scan that checked it
	add := func(n graphNode, key string) {
		n.NotMine = slices.Contains(p.NotMine, key)
		n.Note = p.Notes[n.ID]
		index[n.ID] = len(g.Nodes)
		g.Nodes = append(g.Nodes, n)
		if n.Parent != "" {
			g.Edges = append(g.Edges, graphEdge{From: n.Parent, To: n.ID})
		}
	}
	report := func(id string, r Report) graphNode {
		at := r.StartedAt
		return graphNode{ID: id, Label: r.Seed.Value, Kind: r.Seed.Kind, Findings: len(r.Findings), Summary: summaryLines(lang, r.Findings), At: &at}
	}
	for _, x := range p.Scans {
		seed := scanSeed(x, reports)
		n := graphNode{ID: x.Report, Label: x.Report, Kind: seed.Kind, Parent: x.Parent, Missing: true}
		if x.Lead != nil {
			n.Label, n.Why = seed.Value, origin(lang, &x.Lead.From)
		}
		r, ok := reports[x.Report]
		if ok {
			w := n.Why
			n = report(x.Report, r)
			n.Parent, n.Scan, n.Why = x.Parent, x.Report, w
		}
		key := leadKey(seed)
		if _, seen := owner[key]; !seen && seed.Kind != "" {
			owner[key] = n.ID
		}
		add(n, key)
		for i, d := range r.Deeper {
			key := leadKey(d.Seed)
			n := report(fmt.Sprintf("%s/d%d", x.Report, i+1), d)
			n.Parent, n.Legacy, n.Why = x.Report, true, why(lang, d.From)
			if _, seen := owner[key]; !seen {
				owner[key] = n.ID
			}
			add(n, key)
		}
	}
	crossed := map[graphEdge]bool{}
	for _, x := range p.Scans {
		r, ok := reports[x.Report]
		if !ok {
			continue
		}
		for _, l := range NextSeeds(r.Seed, r.Findings) {
			key := leadKey(l.Seed)
			to, ok := owner[key]
			if !ok {
				owner[key] = key
				add(graphNode{ID: key, Label: l.Seed.Value, Kind: l.Seed.Kind, Parent: x.Report, Open: true, Why: origin(lang, &l.From)}, key)
				continue
			}
			e := graphEdge{From: x.Report, To: to, Cross: true, Value: l.Seed.Value}
			if g.Nodes[index[to]].Parent != x.Report && !crossed[e] {
				crossed[e] = true
				g.Edges = append(g.Edges, e)
			}
		}
	}
	return g
}

type leadState struct {
	Seed  Seed
	Key   string
	Why   string
	State string   // "open", "checked", "notmine"
	Scan  string   // the report that checked it; "" when it is gone or legacy
	Total int      // its findings
	Also  []string // seed values of other scans in the project with this key
}

// leadStates lists the leads of report r (id) and how far the project got with each.
// Without a project only the report's own legacy Deeper checks count.
func leadStates(lang string, r Report, id string, p *Project, reports map[string]Report) []leadState {
	if p == nil {
		p, reports = &Project{Scans: []ProjectScan{{Report: id}}}, map[string]Report{id: r}
	}
	var out []leadState
	for _, l := range NextSeeds(r.Seed, r.Findings) {
		s := leadState{Seed: l.Seed, Key: leadKey(l.Seed), Why: origin(lang, &l.From), State: "open"}
		s.check(*p, id, reports)
		out = append(out, s)
	}
	return out
}

func (s *leadState) check(p Project, id string, reports map[string]Report) {
	for _, x := range p.Scans {
		r, ok := reports[x.Report]
		if seed := scanSeed(x, reports); s.State == "open" && leadKey(seed) == s.Key {
			s.State, s.Total = "checked", len(r.Findings)
			if ok {
				s.Scan = x.Report
			}
		}
		for _, d := range r.Deeper {
			if s.State == "open" && leadKey(d.Seed) == s.Key {
				s.State, s.Total = "checked", len(d.Findings)
			}
		}
		if ok && x.Report != id && !slices.Contains(s.Also, r.Seed.Value) && slices.ContainsFunc(NextSeeds(r.Seed, r.Findings), func(l Lead) bool { return leadKey(l.Seed) == s.Key }) {
			s.Also = append(s.Also, r.Seed.Value)
		}
	}
	if slices.Contains(p.NotMine, s.Key) {
		s.State = "notmine"
	}
}
