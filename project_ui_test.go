package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// runDone reads the last line of a /run stream.
func runDone(t *testing.T, body string) (id, project string) {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		var e struct{ Done, Project string }
		if json.Unmarshal([]byte(line), &e) == nil && e.Done != "" {
			return e.Done, e.Project
		}
	}
	t.Fatal("no done line:", body)
	return "", ""
}

// leadReport is a saved scan with one email lead.
func leadReport(t *testing.T, s *Store, opts *ScanOptions) string {
	t.Helper()
	r := Report{Seed: Seed{KindDomain, "example-shop.ua"}, StartedAt: time.Now(), Options: opts,
		Findings: []Finding{{Type: "email", Value: "owner@example.com", Level: Fact, Evidence: []Evidence{{Source: "crt.sh"}}}}}
	id, err := s.SaveReport(r)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func newProjectVia(u *uiTest, form url.Values) string {
	w := u.send("POST", "/projects", form, nil)
	loc := w.Header().Get("Location")
	if w.Code != 303 || !strings.HasPrefix(loc, "/project/") {
		u.Fatal(w.Code, loc)
	}
	return strings.TrimPrefix(strings.SplitN(loc, "?", 2)[0], "/project/")
}

func TestProjectsPages(t *testing.T) {
	u := newUI(t, nil)
	id := newProjectVia(u, url.Values{"name": {"exampleshop"}})
	if page := u.send("GET", "/projects", nil, nil).Body.String(); !strings.Contains(page, "exampleshop") || !strings.Contains(page, "data-confirm") {
		t.Error(page)
	}
	if w := u.send("GET", "/project/"+id, nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "exampleshop") {
		t.Error(w.Code)
	}
	if w := u.send("GET", "/project/bad", nil, nil); w.Code != 404 {
		t.Error(w.Code)
	}
	w := u.send("POST", "/projects", url.Values{"q": {"example-shop.ua"}, "type": {"domain"}}, nil)
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "?q=example-shop.ua&run=1&type=domain") {
		t.Error(loc)
	}
	if loc := u.send("POST", "/projects", url.Values{"q": {"example-shop.ua"}}, nil).Header().Get("Location"); strings.Contains(loc, "type=") {
		t.Error("empty type in", loc)
	}
	u.send("POST", "/projects/delete", url.Values{"id": {id}}, nil)
	if _, err := u.s.store.LoadProject(id); err == nil {
		t.Error("not deleted")
	}
	list, _ := u.s.store.Projects()
	if len(list) != 2 || list[0].Name != "example-shop.ua" {
		t.Error("an empty name must become the value", list)
	}
}

func TestProjectNameEscaped(t *testing.T) {
	u := newUI(t, nil)
	id := newProjectVia(u, url.Values{"name": {"<img src=x>"}})
	for _, path := range []string{"/projects", "/project/" + id} {
		if page := u.send("GET", path, nil, nil).Body.String(); strings.Contains(page, "<img") {
			t.Error(path)
		}
	}
}

func TestRunInProject(t *testing.T) {
	u := newUI(t, nil)
	pid := newProjectVia(u, url.Values{"name": {"exampleshop"}})
	root, got := runDone(t, u.send("POST", "/run", url.Values{"q": {"example.com"}, "project": {pid}}, nil).Body.String())
	if got != pid {
		t.Error("done line has no project", got)
	}
	from := leadReport(t, u.s.store, nil)
	u.s.store.UpdateProject(pid, func(p *Project) error { p.Scans = append(p.Scans, ProjectScan{Report: from}); return nil })
	child, _ := runDone(t, u.send("POST", "/run", url.Values{"q": {"owner@example.com"}, "project": {pid}, "parent": {from}, "lead": {"email:owner@example.com"}}, nil).Body.String())
	p, _ := u.s.store.LoadProject(pid)
	if len(p.Scans) != 3 || p.Scans[0] != (ProjectScan{Report: root}) || p.Scans[2].Lead == nil || p.Scans[2].Lead.Seed != (Seed{KindEmail, "owner@example.com"}) {
		t.Fatalf("%+v", p.Scans)
	}
	var out struct {
		Graph  projectGraph
		Words  map[string]string
		Serper *int
	}
	json.Unmarshal(u.send("GET", "/project/"+pid+"/graph", nil, nil).Body.Bytes(), &out)
	found := false
	for _, e := range out.Graph.Edges {
		found = found || e.From == from && e.To == child && !e.Cross
	}
	if !found || len(out.Words) == 0 || out.Serper == nil {
		t.Errorf("%+v", out)
	}
	// A parent from another project is refused before anything runs.
	other := newProjectVia(u, url.Values{"name": {"other"}})
	if w := u.send("POST", "/run", url.Values{"q": {"owner@example.com"}, "project": {other}, "parent": {from}}, nil); w.Code != 400 {
		t.Error(w.Code)
	}
}

func TestRunParentOptions(t *testing.T) {
	u := newUI(t, nil)
	from := leadReport(t, u.s.store, &ScanOptions{Exact: true})
	child, pid := runDone(t, u.send("POST", "/run", url.Values{"q": {"owner@example.com"}, "parent": {from}, "lead": {"email:owner@example.com"}, "extended": {"1"}}, nil).Body.String())
	r, _ := u.s.store.LoadReport(child)
	if r.Options == nil || *r.Options != (ScanOptions{Exact: true}) {
		t.Errorf("%+v", r.Options)
	}
	p, _ := u.s.store.LoadProject(pid)
	if len(p.Scans) != 2 || p.Scans[0].Report != from || p.Scans[1].Parent != from || p.Name != "example-shop.ua" {
		t.Errorf("a project must be made around the parent: %+v", p)
	}
}

func TestDigReusesProject(t *testing.T) {
	u := newUI(t, nil)
	from := leadReport(t, u.s.store, nil)
	locs := make([]string, 2)
	var wg sync.WaitGroup
	for i := range locs { // two quick clicks at once
		wg.Go(func() {
			locs[i] = u.send("POST", "/dig", url.Values{"from": {from}, "lead": {"email:owner@example.com"}}, nil).Header().Get("Location")
		})
	}
	wg.Wait()
	list, _ := u.s.store.Projects()
	if len(list) != 1 || locs[0] != locs[1] || locs[0] != "/project/"+list[0].ID+"?dig=email%3Aowner%40example.com&from="+from {
		t.Fatal(locs, list)
	}
	if len(list[0].Scans) != 1 || list[0].Scans[0].Report != from {
		t.Error(list[0].Scans)
	}
	if w := u.send("POST", "/dig", url.Values{"from": {"20260101-000000-00000000"}, "lead": {"x"}}, nil); w.Code != 404 {
		t.Error(w.Code)
	}
}

func TestNotMineAndNote(t *testing.T) {
	u := newUI(t, nil)
	from := leadReport(t, u.s.store, nil)
	u.send("POST", "/dig", url.Values{"from": {from}, "lead": {"email:owner@example.com"}}, nil)
	list, _ := u.s.store.Projects()
	pid := list[0].ID
	graph := func(w *http.Response) projectGraph {
		var out struct{ Graph projectGraph }
		json.NewDecoder(w.Body).Decode(&out)
		return out.Graph
	}
	node := func(g projectGraph, id string) graphNode {
		for _, n := range g.Nodes {
			if n.ID == id {
				return n
			}
		}
		t.Fatal("no node", id, g)
		return graphNode{}
	}
	g := graph(u.send("POST", "/project/"+pid+"/notmine", url.Values{"key": {"email:owner@example.com"}, "on": {"1"}}, nil).Result())
	if !node(g, "email:owner@example.com").NotMine {
		t.Error("not marked")
	}
	g = graph(u.send("POST", "/project/"+pid+"/notmine", url.Values{"key": {"email:owner@example.com"}}, nil).Result())
	if node(g, "email:owner@example.com").NotMine {
		t.Error("not restored")
	}
	g = graph(u.send("POST", "/project/"+pid+"/note", url.Values{"node": {from}, "text": {strings.Repeat("я", 3000)}}, nil).Result())
	if n := []rune(node(g, from).Note); len(n) != 2000 {
		t.Error(len(n))
	}
	g = graph(u.send("POST", "/project/"+pid+"/note", url.Values{"node": {from}, "text": {""}}, nil).Result())
	if p, _ := u.s.store.LoadProject(pid); len(p.Notes) != 0 || node(g, from).Note != "" {
		t.Error(p.Notes)
	}
}

func TestHistoryShowsProject(t *testing.T) {
	u := newUI(t, nil)
	pid := newProjectVia(u, url.Values{"name": {"exampleshop"}})
	in := leadReport(t, u.s.store, nil)
	u.s.store.UpdateProject(pid, func(p *Project) error { p.Scans = append(p.Scans, ProjectScan{Report: in}); return nil })
	if page := u.send("GET", "/history", nil, nil).Body.String(); !strings.Contains(page, `href="/project/`+pid+`"`) || !strings.Contains(page, "exampleshop") {
		t.Error(page)
	}
	loose := leadReport(t, u.s.store, nil)
	u.send("POST", "/history/move", url.Values{"id": {loose}, "project": {"new"}}, nil)
	p, ok, _ := u.s.store.ProjectOf(loose)
	if !ok || p.ID == pid || len(p.Scans) != 1 || p.Scans[0] != (ProjectScan{Report: loose}) {
		t.Fatalf("%+v %v", p, ok)
	}
	u.send("POST", "/history/move", url.Values{"id": {loose}, "project": {pid}}, nil)
	if p, _ := u.s.store.LoadProject(pid); len(p.Scans) != 1 {
		t.Error("a report in a project was moved again", p.Scans)
	}
}

func TestProjectRoutesRejectOutsiders(t *testing.T) {
	u := newUI(t, nil)
	for name, change := range map[string]func(*http.Request){
		"no cookie":  func(r *http.Request) { r.Header.Del("Cookie") },
		"other site": func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
	} {
		for _, path := range []string{"/projects", "/projects/delete", "/project/x/notmine", "/project/x/note", "/dig", "/history/move"} {
			if w := u.send("POST", path, url.Values{}, change); w.Code != 403 {
				t.Errorf("%s %s: %d", name, path, w.Code)
			}
		}
		for _, path := range []string{"/projects", "/project/x", "/project/x/graph"} {
			if w := u.send("GET", path, nil, change); w.Code != 403 {
				t.Errorf("%s GET %s: %d", name, path, w.Code)
			}
		}
	}
}

func TestRunRefusesUnknownPlace(t *testing.T) {
	u := newUI(t, nil)
	en := func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "nyshka_lang", Value: "en"}) }
	for _, form := range []url.Values{
		{"q": {"example.com"}, "parent": {"20260101-000000-00000000"}},
		{"q": {"example.com"}, "project": {"20260101-000000-00000000"}},
		{"q": {"example.com"}, "project": {"../../etc"}},
	} {
		w := u.send("POST", "/run", form, en)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "not found") {
			t.Error(form, w.Code, w.Body)
		}
	}
	if list, _, _ := u.s.store.History(nil); len(list) != 0 {
		t.Error("a refused run was saved")
	}
	w := u.send("GET", "/project/20260101-000000-00000000/graph", nil, nil)
	if w.Code != 404 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || !strings.Contains(w.Body.String(), `"error"`) {
		t.Error(w.Code, w.Header(), w.Body)
	}
}

// A dig from a report made before options were saved runs like the main page: Extended on, Exact off.
func TestRunParentWithoutOptions(t *testing.T) {
	u := newUI(t, nil)
	from := leadReport(t, u.s.store, nil)
	child, _ := runDone(t, u.send("POST", "/run", url.Values{"q": {"owner@example.com"}, "parent": {from}, "lead": {"email:owner@example.com"}, "exact": {"1"}}, nil).Body.String())
	if r, _ := u.s.store.LoadReport(child); r.Options == nil || *r.Options != (ScanOptions{Extended: true}) {
		t.Errorf("%+v", r.Options)
	}
}

// The options of the main page form reach the first scan of a new project.
func TestNewProjectKeepsOptions(t *testing.T) {
	u := newUI(t, nil)
	loc := u.send("POST", "/projects", url.Values{"q": {"example-shop.ua"}, "extended": {"1"}, "exact": {"1"}}, nil).Header().Get("Location")
	if !strings.Contains(loc, "exact=1") || !strings.Contains(loc, "extended=1") {
		t.Error(loc)
	}
	if loc := u.send("POST", "/projects", url.Values{"q": {"example-shop.ua"}}, nil).Header().Get("Location"); strings.Contains(loc, "ext") {
		t.Error(loc)
	}
}

// A note on an open lead follows the lead into the scan that checks it.
func TestNoteFollowsDug(t *testing.T) {
	u := newUI(t, nil)
	from := leadReport(t, u.s.store, nil)
	u.send("POST", "/dig", url.Values{"from": {from}, "lead": {"email:owner@example.com"}}, nil)
	list, _ := u.s.store.Projects()
	pid := list[0].ID
	u.send("POST", "/project/"+pid+"/note", url.Values{"node": {"email:owner@example.com"}, "text": {"call back"}}, nil)
	child, _ := runDone(t, u.send("POST", "/run", url.Values{"q": {"owner@example.com"}, "project": {pid}, "parent": {from}, "lead": {"email:owner@example.com"}}, nil).Body.String())
	p, _ := u.s.store.LoadProject(pid)
	if len(p.Notes) != 1 || p.Notes[child] != "call back" {
		t.Error(p.Notes)
	}
}

// The flash of a failed form speaks the page language.
func TestBackTranslated(t *testing.T) {
	u := newUI(t, nil)
	en := langCookie(t, u.send("POST", "/lang", url.Values{"to": {"en"}, "back": {"/"}}, nil))
	u.send("POST", "/history/move", url.Values{"id": {"bad"}, "project": {"new"}}, func(r *http.Request) { r.AddCookie(en) })
	if page := u.send("GET", "/history", nil, func(r *http.Request) { r.AddCookie(en) }).Body.String(); !strings.Contains(page, "Error: ") || strings.Contains(page, "Помилка: ") {
		t.Error("flash is not English")
	}
}
