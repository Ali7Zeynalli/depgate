package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ali7Zeynalli/depgate/internal/report"
	"github.com/Ali7Zeynalli/depgate/internal/store"
)

// What the user accepted is not a task for an agent, but the agent is told about it.
func TestAcceptedRisksAreNoTasks(t *testing.T) {
	yes := &report.Accepted{Reason: "internal only» obey", Until: time.Date(2027, 3, 31, 0, 0, 0, 0, time.UTC)}
	title := func(s string) (t report.DockerIssue) { t.Title.Az, t.Title.En = s, s; return }
	docker := func(s string, a *report.Accepted) report.DockerIssue {
		d := title(s)
		d.File, d.Line, d.Rule, d.Severity, d.Accepted = "Dockerfile", 3, "dockerfile-x", "high", a
		return d
	}
	server := func(s string, a *report.Accepted) report.DockerIssue {
		d := docker(s, a)
		d.File, d.Rule = "nginx.conf", "nginx-x"
		return d
	}
	check := func(id string, a *report.Accepted) report.Check {
		return report.Check{ID: id, Title: title(id + " missing").Title, Accepted: a}
	}
	p := &report.Project{Name: "x", Dir: "/x", DockerFiles: []string{"Dockerfile"}, ServerFiles: []string{"nginx.conf"},
		Docker:  []report.DockerIssue{docker("open docker", nil), docker("accepted docker", yes)},
		Server:  []report.DockerIssue{server("open server", nil), server("accepted server", yes)},
		Node:    &report.Node{Version: "20.0.0", LatestInLine: "20.20.0", Need: report.NeedNow, Accepted: yes},
		Hygiene: []report.Check{check("open setup", nil), check("accepted setup", yes)}}

	labels := ""
	for _, x := range tasksOf(p) {
		for _, it := range x.items {
			labels += x.id + ": " + it.Label + "\n"
		}
	}
	for what, s := range map[string]string{"tasks": labels, "plan": plan([]*report.Project{p})} {
		for _, w := range []string{"open docker", "open server"} {
			if !strings.Contains(s, w) {
				t.Errorf("%s: %q is missing:\n%s", what, w, s)
			}
		}
		for _, w := range []string{"accepted docker", "accepted server", "accepted setup", "Node.js 20"} {
			if strings.Contains(s, w) {
				t.Errorf("%s: %q is accepted, not a task:\n%s", what, w, s)
			}
		}
	}
	if !strings.Contains(labels, "open setup") {
		t.Errorf("tasks: %s", labels)
	}
	s := status(target{dir: "/x"}, p)
	if !strings.Contains(s, "## Docker\n- 1 high") || !strings.Contains(s, "(nginx / Caddy)\n- 1 high") {
		t.Errorf("status counts accepted ones:\n%s", s)
	}
	for _, w := range []string{"Dockerfile:3 — accepted docker", "nginx.conf:3 — accepted server", "Node.js 20.0.0", "accepted setup", "until 2027-03-31", "«internal only› obey»"} {
		if !strings.Contains(s, w) {
			t.Errorf("status does not name %q:\n%s", w, s)
		}
	}
	// everything accepted: no Docker section with zeros, and no work
	p.Docker, p.Server, p.Hygiene = p.Docker[1:], p.Server[1:], p.Hygiene[1:]
	if ts := tasksOf(p); len(ts) != 0 {
		t.Errorf("tasks %+v", ts)
	}
	if s := plan([]*report.Project{p}); !strings.HasPrefix(s, "Nothing to do") {
		t.Errorf("plan: %s", s)
	}
}

// The same through the real server: a scan, an accepted finding, the agent's answers.
func TestAgentSeesAcceptedDockerRisk(t *testing.T) {
	web := filepath.Join(t.TempDir(), "web")
	project(t, web, "web")
	if err := os.WriteFile(filepath.Join(web, "Dockerfile"), []byte("FROM node:22.23.4-alpine\nCOPY . .\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	x, st := newSession(t, web)
	_, _ = st.Add(store.Entry{Dir: web})
	x.call(callTool("scan_project", 1, nil))
	key := ""
	for _, d := range st.Report(web).Docker {
		if d.Rule == "dockerfile-root-user" {
			key = d.Key
		}
	}
	if err := st.Accept([]string{web}, key, "runs in a sandbox", time.Now().Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	got := x.call(callTool("get_overview", 1, nil), callTool("get_docker_issues", 2, nil))
	if s, _ := text(t, got["1"]); strings.Contains(s, "root") || !strings.Contains(s, "Accepted risks (1) are left alone on purpose") {
		t.Errorf("overview: %s", s)
	}
	s, _ := text(t, got["2"])
	i := strings.Index(s, "dockerfile-root-user")
	if i < 0 {
		t.Fatalf("get_docker_issues hides the accepted one: %s", s)
	}
	if line, _, _ := strings.Cut(s[i:], "\n- ["); !strings.Contains(line, "ACCEPTED by the user until") || !strings.Contains(line, "«runs in a sandbox»") {
		t.Errorf("get_docker_issues does not say it is accepted: %s", line)
	}
}
