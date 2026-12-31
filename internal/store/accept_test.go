package store

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Ali7Zeynalli/depgate/internal/report"
)

func TestAcceptRisk(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := &report.Project{Dir: "/w/app", Findings: []report.Finding{
		{Key: "vuln:express@4.19.2", Kind: "vuln", Pkg: "express", Current: "4.19.2", Group: report.GroupNowCode, Severity: "high"},
		{Key: "malware:debug@4.3.4", Kind: "malware", Pkg: "debug", Current: "4.3.4", Group: report.GroupNowEasy},
	}}
	p.Summary = report.Summarize(p.Findings)
	if err := s.SaveReport(p); err != nil {
		t.Fatal(err)
	}
	if s.Accept([]string{"/w/app"}, "vuln:express@4.19.2", " ", time.Now().Add(time.Hour)) != ErrNoReason {
		t.Fatal("reason required")
	}
	if s.Accept([]string{"/w/app"}, "malware:debug@4.3.4", "x", time.Now().Add(time.Hour)) != ErrMalware {
		t.Fatal("malware must not be accepted")
	}
	if err := s.Accept([]string{"/w/app"}, "vuln:express@4.19.2", "planned for April", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	r := s.Report("/w/app")
	f := r.Findings[0]
	if f.Group != report.GroupAccepted || f.Accepted == nil || f.Accepted.Group != report.GroupNowCode || f.Accepted.Reason != "planned for April" {
		t.Fatalf("not accepted: %+v", f)
	}
	if r.Summary.NowCode != 0 || r.Summary.High != 0 || r.Summary.Accepted != 1 || r.Summary.Malware != 1 {
		t.Fatalf("summary %+v", r.Summary)
	}
	// saving the (already applied) report again and re-reading stays the same
	_ = s.SaveReport(r)
	if r2 := s.Report("/w/app"); r2.Findings[0].Group != report.GroupAccepted || r2.Summary.Accepted != 1 {
		t.Fatal("not idempotent")
	}
	if err := s.Unaccept([]string{"/w/app"}, "vuln:express@4.19.2"); err != nil {
		t.Fatal(err)
	}
	if r3 := s.Report("/w/app"); r3.Findings[0].Group != report.GroupNowCode || r3.Findings[0].Accepted != nil || r3.Summary.NowCode != 1 {
		t.Fatalf("undo: %+v", r3.Findings[0])
	}
	// an acceptance that ended no longer applies
	_ = s.Accept([]string{"/w/app"}, "vuln:express@4.19.2", "old", time.Now().Add(-time.Minute))
	if s.Report("/w/app").Findings[0].Group != report.GroupNowCode {
		t.Fatal("expired acceptance applied")
	}
	if len(s.Acceptances("/w")) != 1 || len(s.Acceptances("/other")) != 0 {
		t.Fatal("acceptances by folder")
	}
}

// An advisory found after the user accepted was not accepted.
func TestNewAdvisoryEndsTheAcceptance(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const key = "vuln:express@4.19.2"
	save := func(as ...report.Adv) {
		t.Helper()
		fs := []report.Finding{{Key: key, Kind: "vuln", Pkg: "express", Current: "4.19.2", Group: report.GroupNowCode, Severity: "high", Advisories: as}}
		if err := s.SaveReport(&report.Project{Dir: "/w/app", Findings: fs, Summary: report.Summarize(fs)}); err != nil {
			t.Fatal(err)
		}
	}
	accepted := func() bool { return s.Report("/w/app").Findings[0].Accepted != nil }
	a := report.Adv{ID: "GHSA-a", Aliases: []string{"CVE-2026-1"}}
	b := report.Adv{ID: "GHSA-b"}
	save(a, b)
	if err := s.Accept([]string{"/w/app"}, key, "fine", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !accepted() {
		t.Fatal("not accepted")
	}
	save(b, report.Adv{ID: "CVE-2026-1"}) // the same two, another source names one by its alias
	if !accepted() {
		t.Error("nothing new was found")
	}
	save(a)
	if !accepted() {
		t.Error("one of them is gone, the other one was accepted")
	}
	save(a, b, report.Adv{ID: "GHSA-c", Published: "2020-01-01T00:00:00Z"}) // old, but new for the user
	if accepted() {
		t.Error("a new advisory is hidden behind the accepted ones")
	}
	if r := s.Report("/w/app"); r.Summary.NowCode != 1 || r.Findings[0].Group != report.GroupNowCode {
		t.Errorf("it does not count: %+v", r.Summary)
	}
	// accepted again, now with the third one
	if err := s.Accept([]string{"/w/app"}, key, "fine", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !accepted() {
		t.Error("the user accepted all three")
	}
}

// A scan in the background can find something while the user reads the page.
func TestAcceptOnlyWhatWasSeen(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const key = "vuln:a@1.0.0"
	for dir, as := range map[string][]report.Adv{"/w/one": {{ID: "GHSA-a", Aliases: []string{"CVE-1"}}}, "/w/two": {{ID: "GHSA-a", Aliases: []string{"CVE-1"}}, {ID: "GHSA-b"}}} {
		if err := s.SaveReport(&report.Project{Dir: dir, Findings: []report.Finding{{Key: key, Kind: "vuln", Pkg: "a", Advisories: as}}}); err != nil {
			t.Fatal(err)
		}
	}
	both, until := []string{"/w/one", "/w/two"}, time.Now().Add(time.Hour)
	if err := s.Accept(both, key, "x", until, "CVE-1"); err != ErrNewVuln {
		t.Errorf("GHSA-b was not seen: %v", err)
	}
	if as := s.Acceptances(""); len(as) != 0 {
		t.Errorf("nothing may be accepted: %+v", as)
	}
	if err := s.Accept(both, key, "x", until, "GHSA-a", "GHSA-b", "GHSA-gone"); err != nil {
		t.Fatal(err)
	}
	for _, a := range s.Acceptances("") {
		if slices.Contains(a.Vulns, "GHSA-gone") || !slices.Contains(a.Vulns, "GHSA-a") {
			t.Errorf("%s: %v", a.Dir, a.Vulns)
		}
	}
}

// Acceptances made by DepGate up to 0.24.0 do not say which advisories were known.
func TestOldAcceptanceEndsWithALaterAdvisory(t *testing.T) {
	at := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name, published string
		at              time.Time
		want            bool
	}{
		{"known then", "2026-06-10T11:00:00Z", at, true},
		{"published later", "2026-06-10T13:00:00Z", at, false},
		{"no publication date", "", at, true},
		{"written by hand, without a date", "2026-06-10T13:00:00Z", time.Time{}, true},
	} {
		p := &report.Project{Dir: "/w/app", Findings: []report.Finding{{Key: "vuln:a@1.0.0", Kind: "vuln", Group: report.GroupNowEasy, Advisories: []report.Adv{{ID: "GHSA-a", Published: tt.published}}}}}
		ApplyAcceptances(p, []Acceptance{{Dir: "/w/app", Key: "vuln:a@1.0.0", Reason: "x", At: tt.at, Until: time.Now().Add(time.Hour)}})
		if got := p.Findings[0].Accepted != nil; got != tt.want {
			t.Errorf("%s: accepted %v, want %v", tt.name, got, tt.want)
		}
	}
}

// The team can accept in its file what the user's own acceptance does not cover
// any more, and the other way round.
func TestAnyAcceptanceThatCoversCounts(t *testing.T) {
	old := Acceptance{Dir: "/w/app", Key: "vuln:a@1.0.0", Reason: "old", Vulns: []string{"GHSA-a"}, Until: time.Now().Add(time.Hour)}
	both := old
	both.Reason, both.Vulns = "both", []string{"GHSA-a", "GHSA-b"}
	for _, as := range [][]Acceptance{{old, both}, {both, old}} {
		p := &report.Project{Dir: "/w/app", Findings: []report.Finding{{Key: "vuln:a@1.0.0", Kind: "vuln", Advisories: []report.Adv{{ID: "GHSA-a"}, {ID: "GHSA-b"}}}}}
		ApplyAcceptances(p, as)
		if a := p.Findings[0].Accepted; a == nil || a.Reason != "both" {
			t.Errorf("%s first: %+v", as[0].Reason, a)
		}
	}
}

// The team's file says it with "vulns"; without, its day "at" counts.
func TestAcceptFileListsAdvisories(t *testing.T) {
	dir := t.TempDir()
	check := func(entry string, as ...report.Adv) bool {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, AcceptFileName), []byte(`{"accepted":[{"key":"vuln:a@1.0.0","reason":"x","until":"2099-01-01"`+entry+`}]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		p := &report.Project{Dir: dir, Findings: []report.Finding{{Key: "vuln:a@1.0.0", Kind: "vuln", Group: report.GroupNowEasy, Advisories: as}}}
		ApplyAcceptances(p, FileAcceptances(dir))
		return p.Findings[0].Accepted != nil
	}
	a, b := report.Adv{ID: "GHSA-a", Published: "2026-06-10T18:00:00Z"}, report.Adv{ID: "GHSA-b", Published: "2026-06-11T00:00:00Z"}
	for _, tt := range []struct {
		entry string
		as    []report.Adv
		want  bool
	}{
		{`,"vulns":["GHSA-a"]`, []report.Adv{a}, true},
		{`,"vulns":["GHSA-a"]`, []report.Adv{a, b}, false},
		{`,"at":"2026-06-10"`, []report.Adv{a}, true}, // published on the day it was accepted
		{`,"at":"2026-06-10"`, []report.Adv{a, b}, false},
		{``, []report.Adv{a, b}, true},
	} {
		if got := check(tt.entry, tt.as...); got != tt.want {
			t.Errorf("%s with %d advisories: accepted %v, want %v", tt.entry, len(tt.as), got, tt.want)
		}
	}
}
