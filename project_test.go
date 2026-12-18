package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestProjectStoreRoundTrip(t *testing.T) {
	s := testStore(t)
	id, err := s.SaveReport(Report{Seed: Seed{KindDomain, "example-shop.ua"}, StartedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.NewProject("x")
	if err != nil || !reportID.MatchString(p.ID) || p.Name != "x" {
		t.Fatal(p, err)
	}
	if _, err := s.UpdateProject(p.ID, func(p *Project) error {
		p.Scans = append(p.Scans, ProjectScan{Report: id})
		p.Notes = map[string]string{id: "note"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadProject(p.ID)
	if err != nil || len(got.Scans) != 1 || got.Scans[0].Report != id || got.Notes[id] != "note" {
		t.Fatal(got, err)
	}
	if list, err := s.Projects(); err != nil || len(list) != 1 || list[0].ID != p.ID {
		t.Error(list, err)
	}
	if of, ok, err := s.ProjectOf(id); err != nil || !ok || of.ID != p.ID {
		t.Error(of, ok, err)
	}
	if rs := s.ReportsOf(got); rs[id].Seed.Value != "example-shop.ua" {
		t.Error(rs)
	}
	if _, err := s.LoadProject("../x"); !errors.Is(err, fs.ErrNotExist) {
		t.Error(err)
	}
	if _, err := s.UpdateProject(p.ID, func(*Project) error { return errors.New("no") }); err == nil {
		t.Error("an error from change was lost")
	}
	if err := s.DeleteProject(p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadProject(p.ID); !errors.Is(err, fs.ErrNotExist) {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(s.Data, "history", id+".json")); err != nil {
		t.Error("deleting a project removed its report", err)
	}
}

func TestUpdateProjectConcurrent(t *testing.T) {
	s := testStore(t)
	p, err := s.NewProject("x")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.UpdateProject(p.ID, func(p *Project) error {
				p.Scans = append(p.Scans, ProjectScan{Report: fmt.Sprint(i)})
				return nil
			}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if got, err := s.LoadProject(p.ID); err != nil || len(got.Scans) != 20 {
		t.Error(len(got.Scans), err)
	}
}

const (
	rootID  = "20261218-100000-00000001"
	phoneID = "20261218-100100-00000002"
	nickID  = "20261218-100200-00000003"
)

// testProject: root example-shop.ua with a phone and an email, a child scan of the phone, and a second root exampleshop.
func testProject(rootFindings, nickFindings []Finding) (Project, map[string]Report) {
	root := Report{Seed: Seed{KindDomain, "example-shop.ua"}, Findings: rootFindings}
	phone := Report{Seed: Seed{KindPhone, "+380445550100"}, Findings: []Finding{fact("name", "Owner", "")}}
	nick := Report{Seed: Seed{KindNick, "exampleshop"}, Findings: nickFindings}
	lead := NextSeeds(root.Seed, root.Findings)[0]
	p := Project{ID: "p", Scans: []ProjectScan{{Report: rootID}, {Report: phoneID, Parent: rootID, Lead: &lead}, {Report: nickID}}}
	return p, map[string]Report{rootID: root, phoneID: phone, nickID: nick}
}

func nodeOf(g projectGraph, id string) *graphNode {
	for i := range g.Nodes {
		if g.Nodes[i].ID == id {
			return &g.Nodes[i]
		}
	}
	return nil
}

func crossEdges(g projectGraph) (out []graphEdge) {
	for _, e := range g.Edges {
		if e.Cross {
			out = append(out, e)
		}
	}
	return out
}

func TestGraphTreeAndLeads(t *testing.T) {
	p, reports := testProject([]Finding{fact("phone", "+380445550100", ""), fact("email", "owner@example.com", "")}, nil)
	p.Scans = p.Scans[:2]
	g := buildGraph("uk", p, reports)
	if len(g.Nodes) != 3 {
		t.Fatal(g.Nodes)
	}
	if n := nodeOf(g, phoneID); n == nil || n.Parent != rootID || n.Scan != phoneID || n.Kind != KindPhone || n.Open || n.At == nil {
		t.Error(n)
	}
	if !slices.Contains(g.Edges, graphEdge{From: rootID, To: phoneID}) {
		t.Error(g.Edges)
	}
	if n := nodeOf(g, "email:owner@example.com"); n == nil || !n.Open || n.Parent != rootID || n.Scan != "" || n.Why == "" || n.At != nil {
		t.Error(n)
	}
	if nodeOf(g, "phone:+380445550100") != nil {
		t.Error("a checked lead is still open")
	}
	if n := nodeOf(g, phoneID); len(n.Summary) != 1 || n.Summary[0] != "Імена: Owner" {
		t.Error(n.Summary)
	}
}

func TestGraphCross(t *testing.T) {
	p, reports := testProject([]Finding{fact("phone", "+380445550100", ""), fact("email", "owner@example.com", "")}, []Finding{fact("email", "owner@example.com", "")})
	g := buildGraph("uk", p, reports)
	want := []graphEdge{{From: nickID, To: "email:owner@example.com", Cross: true, Value: "owner@example.com"}}
	if got := crossEdges(g); !slices.Equal(got, want) {
		t.Error(got)
	}
}

func TestLeadKeyNormalizes(t *testing.T) {
	p, reports := testProject([]Finding{fact("phone", "+380 44 555 01 00", ""), fact("email", "Owner@Example.com", "")}, []Finding{fact("phone", "0445550100", ""), fact("email", "owner@example.com", "")})
	p.Scans = slices.Delete(p.Scans, 1, 2) // no phone scan: both leads stay open
	g := buildGraph("uk", p, reports)
	if len(g.Nodes) != 4 {
		t.Error(g.Nodes)
	}
	if got := crossEdges(g); len(got) != 2 || got[0].To != "phone:+380445550100" || got[1].To != "email:owner@example.com" {
		t.Error(got)
	}
}

func TestGraphLegacyDeeper(t *testing.T) {
	from := fact("email", "owner@example.com", "")
	root := Report{Seed: Seed{KindDomain, "example-shop.ua"}, Findings: []Finding{from},
		Deeper: []Report{{Seed: Seed{KindEmail, "owner@example.com"}, From: &from, Findings: []Finding{fact("nick", "exampleshop", "")}}}}
	g := buildGraph("uk", Project{Scans: []ProjectScan{{Report: rootID}}}, map[string]Report{rootID: root})
	if n := nodeOf(g, rootID+"/d1"); n == nil || !n.Legacy || n.Parent != rootID || n.Scan != "" || n.Findings != 1 {
		t.Error(n)
	}
	if nodeOf(g, "email:owner@example.com") != nil || len(g.Nodes) != 2 {
		t.Error(g.Nodes)
	}
}

func TestGraphMissingReport(t *testing.T) {
	p, reports := testProject([]Finding{fact("phone", "+380445550100", "")}, nil)
	child := "20261218-100300-00000004"
	p.Scans = append(p.Scans[:2], ProjectScan{Report: child, Parent: phoneID})
	reports[child] = Report{Seed: Seed{KindNick, "exampleshop"}}
	delete(reports, phoneID)
	g := buildGraph("uk", p, reports)
	if n := nodeOf(g, phoneID); n == nil || !n.Missing || n.Label != "+380445550100" || n.Kind != KindPhone {
		t.Error(n)
	}
	if n := nodeOf(g, child); n == nil || n.Parent != phoneID {
		t.Error(n)
	}
	if nodeOf(g, "phone:+380445550100") != nil {
		t.Error("a missing scan no longer counts as checked")
	}
}

func TestLeadStates(t *testing.T) {
	p, reports := testProject([]Finding{fact("phone", "+380445550100", ""), fact("email", "owner@example.com", ""), fact("nick", "someone", "")},
		[]Finding{fact("email", "owner@example.com", "")})
	root := reports[rootID]
	for _, l := range leadStates("uk", root, rootID, nil, reports) {
		if l.State != "open" || l.Also != nil || l.Why == "" {
			t.Error(l)
		}
	}
	p.NotMine = []string{"nick:someone"}
	got := leadStates("uk", root, rootID, &p, reports)
	if len(got) != 3 {
		t.Fatal(got)
	}
	if l := got[0]; l.Key != "phone:+380445550100" || l.State != "checked" || l.Scan != phoneID || l.Total != 1 {
		t.Error(l)
	}
	if l := got[1]; l.State != "open" || !slices.Equal(l.Also, []string{"exampleshop"}) {
		t.Error(l)
	}
	if l := got[2]; l.State != "notmine" {
		t.Error(l)
	}
	again := "20261218-100400-00000005" // a second scan of the same nick adds no duplicate
	p.Scans = append(p.Scans, ProjectScan{Report: again})
	reports[again] = reports[nickID]
	delete(reports, phoneID) // the checking report is gone: still checked, nothing to open
	got = leadStates("uk", root, rootID, &p, reports)
	if l := got[0]; l.State != "checked" || l.Scan != "" || l.Total != 0 {
		t.Error(l)
	}
	if l := got[1]; !slices.Equal(l.Also, []string{"exampleshop"}) {
		t.Error(l.Also)
	}
}

func TestGraphNotMineAndNotes(t *testing.T) {
	p, reports := testProject([]Finding{fact("phone", "+380445550100", ""), fact("email", "owner@example.com", "")}, nil)
	p.NotMine = []string{"email:owner@example.com", "phone:+380445550100"}
	p.Notes = map[string]string{rootID: "root note", "email:owner@example.com": "lead note"}
	g := buildGraph("uk", p, reports)
	if n := nodeOf(g, rootID); n.Note != "root note" || n.NotMine {
		t.Error(n)
	}
	if n := nodeOf(g, "email:owner@example.com"); n.Note != "lead note" || !n.NotMine {
		t.Error(n)
	}
	if n := nodeOf(g, phoneID); !n.NotMine {
		t.Error(n)
	}
}

// Leads the report already checked with the old Deeper stay checked without a project.
func TestLeadStatesLegacyWithoutProject(t *testing.T) {
	from := fact("email", "owner@example.com", "")
	root := Report{Seed: Seed{KindDomain, "example-shop.ua"}, Findings: []Finding{from},
		Deeper: []Report{{Seed: Seed{KindEmail, "owner@example.com"}, From: &from, Findings: []Finding{fact("nick", "exampleshop", "")}}}}
	got := leadStates("uk", root, rootID, nil, map[string]Report{rootID: root})
	if len(got) != 1 || got[0].State != "checked" || got[0].Total != 1 || got[0].Scan != "" {
		t.Error(got)
	}
}
