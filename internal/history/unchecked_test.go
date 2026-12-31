package history

import (
	"testing"
	"time"

	"github.com/Ali7Zeynalli/depgate/internal/report"
)

// A finding is fixed when a scan looked and did not see it, not when nobody looked.
func TestUncheckedScanFixesNothing(t *testing.T) {
	l := &Log{Dir: t.TempDir()}
	at := time.Now().UTC().Add(-3 * time.Hour)
	node := func(n report.Need) *report.Node { return &report.Node{Version: "20.0.0", Need: n} }
	add := func(p *report.Project) []Scan {
		t.Helper()
		p.Summary = report.Summarize(p.Findings)
		if err := l.AddScan("/x", FromProject(p, "ui", "", "")); err != nil {
			t.Fatal(err)
		}
		return l.Scans("/x")
	}
	add(&report.Project{ScannedAt: at, Node: node(report.NeedNow),
		Findings: []report.Finding{
			{Kind: "malware", Pkg: "debug", Current: "4.3.4", Severity: "critical", Group: report.GroupNowEasy},
			{Kind: "vuln", Pkg: "next", Current: "14.2.3", Severity: "high", Group: report.GroupNowCode}},
		Docker: []report.DockerIssue{{File: "Dockerfile", Rule: "image-eol", Severity: "high"}},
		Server: []report.DockerIssue{{File: "nginx.conf", Rule: "nginx-vulnerable", Severity: "high"}}})

	// packages, Node.js and the web server could not be checked; Docker could, and is fixed.
	// Without the vulnerability databases next 14.2.3 only looks like an old major.
	s := add(&report.Project{ScannedAt: at.Add(time.Hour), Node: node(report.NeedNone),
		Findings: []report.Finding{{Kind: "update", Pkg: "next", Current: "14.2.3", Group: report.GroupPlan}},
		Unchecked: []report.Unchecked{
			{Area: report.AreaPackages, Why: []string{"OSV"}}, {Area: report.AreaNode, Why: []string{"nodejs.org"}}, {Area: report.AreaServer, Why: []string{"nginx.org"}}}})
	if d := Compare(&s[1], &s[0]); len(d.Fixed) != 1 || d.Fixed[0].Kind != "docker" || len(d.New) != 0 {
		t.Fatalf("incomplete scan: fixed %+v new %+v", d.Fixed, d.New)
	}
	if len(s[0].Unchecked) != 3 || s[0].NodeNeed != "now" || s[0].Server != 1 || s[0].Docker != 0 {
		t.Fatalf("incomplete scan %+v", s[0])
	}
	if sum := s[0].Summary; sum.NowEasy != 1 || sum.NowCode != 1 || sum.Plan != 0 || sum.Malware != 1 || sum.High != 1 {
		t.Fatalf("summary %+v", sum)
	}

	// the next complete scan decides
	s = add(&report.Project{ScannedAt: at.Add(2 * time.Hour), Node: node(report.NeedNone)})
	if d := Compare(&s[1], &s[0]); len(d.Fixed) != 3 || s[0].NodeNeed != "none" || len(s[0].Unchecked) != 0 {
		t.Fatalf("complete scan: fixed %+v, %+v", d.Fixed, s[0])
	}
}
