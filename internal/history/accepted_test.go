package history

import (
	"testing"
	"time"

	"github.com/Ali7Zeynalli/depgate/internal/report"
)

// An accepted Docker, web server or Node.js finding is still there: the history
// says "accepted", and only a scan that does not see it any more says "fixed".
func TestAcceptedIsNotFixed(t *testing.T) {
	l := &Log{Dir: t.TempDir()}
	at := time.Now().UTC().Add(-5 * time.Hour)
	yes := &report.Accepted{Reason: "why", Until: time.Now().Add(time.Hour)}
	step := 0
	add := func(docker, server []report.DockerIssue, node *report.Accepted, unchecked ...string) (Scan, Diff) {
		t.Helper()
		step++
		p := &report.Project{ScannedAt: at.Add(time.Duration(step) * time.Minute), Docker: docker, Server: server, Node: &report.Node{Version: "20.0.0", Need: report.NeedNow, Accepted: node}}
		for _, a := range unchecked {
			p.MarkUnchecked(a, "down")
		}
		if err := l.AddScan("/x", FromProject(p, "ui", "", "")); err != nil {
			t.Fatal(err)
		}
		s := l.Scans("/x")
		if len(s) == 1 {
			return s[0], Compare(nil, &s[0])
		}
		return s[0], Compare(&s[1], &s[0])
	}
	eol := func(a *report.Accepted) report.DockerIssue {
		return report.DockerIssue{File: "Dockerfile", Rule: "image-eol", Severity: "high", Accepted: a}
	}
	tls := func(line int, a *report.Accepted) report.DockerIssue {
		return report.DockerIssue{File: "nginx.conf", Line: line, Rule: "nginx-old-tls", Severity: "high", Accepted: a}
	}
	is := func(ds ...report.DockerIssue) []report.DockerIssue { return ds }

	s, _ := add(is(eol(nil)), is(tls(3, nil), tls(9, nil)), nil)
	if s.Docker != 1 || s.Server != 2 || s.NodeNeed != "now" {
		t.Fatalf("open: %+v", s)
	}
	// the end-of-life image, Node.js and one of the two TLS problems are accepted
	s, d := add(is(eol(yes)), is(tls(3, yes), tls(9, nil)), yes)
	if s.Docker != 0 || s.Server != 1 || s.NodeNeed != "accepted" {
		t.Fatalf("accepted ones still count: %+v", s)
	}
	if len(d.Fixed) != 0 || len(d.New) != 0 || len(d.Changed) != 1 || d.Changed[0].Kind != "docker" || d.Changed[0].Group != string(report.GroupAccepted) {
		t.Fatalf("one accepted, nothing fixed: %+v", d)
	}
	// nothing happened since: nothing to tell, although one line of the pair is open
	if _, d := add(is(eol(yes)), is(tls(3, yes), tls(9, nil)), yes); !d.Same() {
		t.Fatalf("the same scan again: %+v", d)
	}
	// the source is silent: what was accepted stays accepted
	if s, d := add(nil, is(tls(3, yes), tls(9, nil)), yes, report.AreaDocker); s.Docker != 0 || !d.Same() {
		t.Fatalf("silent source: %d, %+v", s.Docker, d)
	}
	// the period is over
	if s, d := add(is(eol(nil)), is(tls(3, yes), tls(9, nil)), nil); s.Docker != 1 || s.NodeNeed != "now" || len(d.Changed) != 1 || d.Changed[0].Group != "" {
		t.Fatalf("over: %+v %+v", s, d)
	}
	// really fixed
	if _, d := add(nil, is(tls(3, yes), tls(9, nil)), nil); len(d.Fixed) != 1 || d.Fixed[0].Kind != "docker" {
		t.Fatalf("fixed: %+v", d)
	}
}
