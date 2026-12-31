package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ali7Zeynalli/depgate/internal/report"
)

func everyArea(dir string) *report.Project {
	return &report.Project{Dir: dir,
		Docker: []report.DockerIssue{{Key: "docker:root:high:a/Dockerfile#1", File: "a/Dockerfile", Rule: "root", Severity: "high"},
			{Key: "docker:root:high:b/Dockerfile#1", File: "b/Dockerfile", Rule: "root", Severity: "high"}},
		Server:  []report.DockerIssue{{Key: "server:tls:high:nginx.conf#1", File: "nginx.conf", Rule: "tls", Severity: "high"}},
		Node:    &report.Node{Key: "node:.:20.0.0:now", Version: "20.0.0", Need: report.NeedNow},
		Hygiene: []report.Check{{ID: "lockfile", OK: true}, {ID: "cooldown", Key: "setup:cooldown:.npmrc"}},
	}
}

// accepted lists what is accepted, by key.
func accepted(p *report.Project) []string {
	var out []string
	add := func(k string, a *report.Accepted) {
		if a != nil {
			out = append(out, k+" "+a.Reason)
		}
	}
	for _, d := range append(append([]report.DockerIssue(nil), p.Docker...), p.Server...) {
		add(d.Key, d.Accepted)
	}
	add(p.Node.Key, p.Node.Accepted)
	for _, c := range p.Hygiene {
		add(c.Key, c.Accepted)
	}
	return out
}

func TestAcceptEveryKindOfFinding(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveReport(everyArea("/w/app")); err != nil {
		t.Fatal(err)
	}
	dirs := []string{"/w/app"}
	for _, key := range []string{"docker:root:high:a/Dockerfile#1", "server:tls:high:nginx.conf#1", "node:.:20.0.0:now", "setup:cooldown:.npmrc"} {
		if err := s.Accept(dirs, key, "why", time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		r := s.Report("/w/app")
		if got := accepted(r); len(got) != 1 || got[0] != key+" why" { // only this one, not the same problem in b/Dockerfile
			t.Fatalf("accept %s: %q", key, got)
		}
		// saved with the mark and read again: the same
		_ = s.SaveReport(r)
		if got := accepted(s.Report("/w/app")); len(got) != 1 {
			t.Fatalf("%s: not idempotent: %q", key, got)
		}
		if as := s.Acceptances("/w"); len(as) != 1 || as[0].Pkg == "" {
			t.Fatalf("%s: the list does not say what was accepted: %+v", key, as)
		}
		if err := s.Unaccept(dirs, key); err != nil {
			t.Fatal(err)
		}
		if got := accepted(s.Report("/w/app")); len(got) != 0 {
			t.Fatalf("undo %s: %q", key, got)
		}
		// over: back by itself
		_ = s.Accept(dirs, key, "why", time.Now().Add(-time.Minute))
		if got := accepted(s.Report("/w/app")); len(got) != 0 {
			t.Fatalf("%s: the period is over: %q", key, got)
		}
		_ = s.Unaccept(dirs, key)
	}
	// what the project does not have is not remembered
	_ = s.Accept(dirs, "docker:root:high:c/Dockerfile#1", "why", time.Now().Add(time.Hour))
	if as := s.Acceptances(""); len(as) != 0 {
		t.Fatalf("remembered %+v", as)
	}
}

func TestAcceptFileCoversEveryKind(t *testing.T) {
	repo := t.TempDir()
	app := filepath.Join(repo, "apps", "api")
	_ = os.MkdirAll(app, 0o755)
	_ = os.MkdirAll(filepath.Join(repo, ".git"), 0o755)
	until := time.Now().AddDate(0, 1, 0).Format("2006-01-02")
	entry := func(k string) string { return `{"key":"` + k + `","reason":"why","until":"` + until + `"}` }
	if err := os.WriteFile(filepath.Join(repo, AcceptFileName), []byte(`{"schema":"depgate/accept@1","accepted":[`+
		entry("docker:root:high:b/Dockerfile#1")+","+entry("server:tls:high:nginx.conf#1")+","+entry("node:.:20.0.0:now")+","+entry("setup:cooldown:.npmrc")+`]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	p := everyArea(app)
	ApplyAcceptances(p, FileAcceptances(app))
	if got := accepted(p); len(got) != 4 || p.Docker[0].Accepted != nil || p.Docker[1].Accepted.File == "" {
		t.Fatalf("team file: %q", got)
	}
}
