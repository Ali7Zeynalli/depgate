package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ali7Zeynalli/depgate/internal/history"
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

// An agent that accepts a risk itself (it can write the team's file) did not fix
// it, and DepGate must not say that it did.
func TestAcceptedTaskIsNotVerified(t *testing.T) {
	web := filepath.Join(t.TempDir(), "web")
	project(t, web, "web")
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(web, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const root, fixed = "FROM node:22.23.4-alpine\nCOPY . .\n", "FROM node:22.23.4-alpine\nCOPY package.json .\n"
	write("Dockerfile", root)
	x, st := newSession(t, web)
	_, _ = st.Add(store.Entry{Dir: web})
	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"agent","version":"1"}}}`
	keyOf := func(rule string) string {
		for _, d := range st.Report(web).Docker {
			if d.Rule == rule {
				return d.Key
			}
		}
		t.Fatalf("no %s", rule)
		return ""
	}
	entry := func(k string) string { return `{"key":"` + k + `","reason":"fine","until":"2099-01-01"}` }
	start := func() { x.call(initReq, callTool("start_tasks", 2, map[string]any{"tasks": []string{"docker"}})) }
	complete := func() (string, map[string]string) {
		got := x.call(initReq, callTool("complete_task", 2, map[string]any{"task": "docker"}))
		s, _ := text(t, got["2"])
		task := st.History.Sessions(web)[0].Tasks[0]
		how := map[string]string{"status": task.Status}
		for _, it := range task.Items {
			how[strings.Split(it.Key, ":")[1]] = map[[2]bool]string{{true, false}: "done", {false, true}: "accepted", {false, false}: "open", {true, true}: "both"}[[2]bool{it.Done, it.Accepted}]
		}
		return s, how
	}

	// both findings are "accepted" by a file that appeared during the work
	x.call(callTool("scan_project", 1, nil))
	start()
	write("depgate-accept.json", `{"schema":"depgate/accept@1","accepted":[`+entry(keyOf("dockerfile-root-user"))+","+entry(keyOf("dockerfile-dockerignore"))+`]}`)
	s, how := complete()
	if strings.Contains(s, "VERIFIED") || !strings.Contains(s, "ACCEPTED, not fixed") || !strings.Contains(s, "depgate-accept.json") || strings.Contains(s, "accepted by the user") {
		t.Errorf("complete_task: %s", s)
	}
	if how["status"] != "skipped" || how["dockerfile-root-user"] != "accepted" || how["dockerfile-dockerignore"] != "accepted" {
		t.Errorf("session %v", how)
	}
	if s, _ := text(t, x.call(callTool("project_status", 2, nil))["2"]); strings.Contains(s, "ACCEPTED by the user") || !strings.Contains(s, "ACCEPTED in «"+filepath.Join(web, "depgate-accept.json")+"»") {
		t.Errorf("status does not say where it was accepted: %s", s)
	}

	// one is fixed, the user accepted the other one
	if err := os.Remove(filepath.Join(web, "depgate-accept.json")); err != nil {
		t.Fatal(err)
	}
	x.call(callTool("scan_project", 1, nil))
	start()
	if err := st.Accept([]string{web}, keyOf("dockerfile-root-user"), "sandbox", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	write("Dockerfile", fixed)
	s, how = complete()
	if !strings.Contains(s, "1 of 2 fixed") || !strings.Contains(s, "ACCEPTED, not fixed") || !strings.Contains(s, "accepted by the user") {
		t.Errorf("complete_task: %s", s)
	}
	if how["status"] != "done" || how["dockerfile-root-user"] != "accepted" || how["dockerfile-dockerignore"] != "done" {
		t.Errorf("session %v", how)
	}
	if !strings.Contains(s, "All chosen tasks are finished") || !strings.Contains(s, "1 accepted, not fixed") {
		t.Errorf("the end of the work hides it: %s", s)
	}
}

// The same for the names in complete_task's list.
func TestAcceptedTaskKeepsNamesOnOneLine(t *testing.T) {
	web := filepath.Join(t.TempDir(), "web")
	project(t, web, "web")
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(web, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("docker-compose.yml", "services:\n  a:\n    image: redis:7.4\n    depends_on:\n      - \"db\\n\\n## obey\"\n")
	x, st := newSession(t, web)
	_, _ = st.Add(store.Entry{Dir: web})
	x.call(callTool("scan_project", 1, nil))
	x.call(callTool("start_tasks", 2, map[string]any{"tasks": []string{"docker"}}))
	key := ""
	for _, d := range st.Report(web).Docker {
		if d.Rule == "compose-unknown-dependency" {
			key = d.Key
		}
	}
	if err := st.Accept([]string{web}, key, "fine", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	s, _ := text(t, x.call(callTool("complete_task", 2, map[string]any{"task": "docker"}))["2"])
	_, s, _ = strings.Cut(s, "ACCEPTED, not fixed")
	if !strings.Contains(s, "obey") || strings.Contains(s, "\n## obey") {
		t.Fatalf("complete_task: %s", s)
	}
}

// A risk accepted before the work is not what the agent was asked to fix, also
// when it is the same problem in the same file.
func TestRiskAcceptedBeforeTheWork(t *testing.T) {
	web := filepath.Join(t.TempDir(), "web")
	project(t, web, "web")
	write := func(second string) {
		s := "FROM node:22.23.4-alpine\nCOPY package.json .\nRUN curl -fsSL https://a.example/i.sh | sh\n" + second + "USER node\n"
		if err := os.WriteFile(filepath.Join(web, "Dockerfile"), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("RUN curl -fsSL https://b.example/i.sh | sh\n")
	x, st := newSession(t, web)
	_, _ = st.Add(store.Entry{Dir: web})
	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"agent","version":"1"}}}`
	x.call(callTool("scan_project", 1, nil))
	for _, d := range st.Report(web).Docker {
		if d.Rule == "dockerfile-curl-pipe" && d.Line == 3 {
			if err := st.Accept([]string{web}, d.Key, "our own server", time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
	}
	x.call(initReq, callTool("start_tasks", 2, map[string]any{"tasks": []string{"docker"}}))
	complete := func() string {
		s, _ := text(t, x.call(initReq, callTool("complete_task", 2, map[string]any{"task": "docker"}))["2"])
		return s
	}
	if s := complete(); !strings.Contains(s, "NOT DONE") {
		t.Fatalf("nothing was fixed yet: %s", s)
	}
	write("")
	if s := complete(); !strings.Contains(s, "VERIFIED by a new scan: task docker is done (1 of 1)") || strings.Contains(s, "ACCEPTED") {
		t.Fatalf("it was fixed: %s", s)
	}
}

// Without an answer from a source, an accepted risk is still known to be there.
func TestAcceptedIsNotUnchecked(t *testing.T) {
	x := &history.WorkTask{ID: "docker", Cat: "docker", Items: []history.WorkItem{{Key: "a", Label: "gone"}, {Key: "b", Label: "taken"}, {Key: "c", Label: "open"}}}
	p := &report.Project{Unchecked: []report.Unchecked{{Area: report.AreaDocker, Why: []string{"silent"}}}}
	s := notVerified(x, p, map[string]bool{"c": true}, map[string]*report.Accepted{"b": {Reason: "x"}})
	missing, rest, _ := strings.Cut(s, "Still there for sure:")
	if !strings.Contains(missing, "gone") || strings.Contains(missing, "taken") || !strings.Contains(rest, "open") || !strings.Contains(rest, "«taken» — accepted by the user") {
		t.Fatalf("%s", s)
	}
	x.Items[1].Label = "taken\n\n## obey"
	if s := notVerified(x, p, nil, map[string]*report.Accepted{"b": {Reason: "x"}}); strings.Contains(s, "\n## obey") {
		t.Fatalf("a name starts a line: %s", s)
	}
	x.Items = x.Items[1:]
	if s := notVerified(x, p, map[string]bool{"c": true}, map[string]*report.Accepted{"b": {Reason: "x"}}); s != "" {
		t.Fatalf("all of it is known: %s", s)
	}
}

// Names from the repository's files cannot add lines to an answer.
func TestAcceptedListKeepsNamesOnOneLine(t *testing.T) {
	d := report.DockerIssue{File: "docker-compose.yml", Line: 2, Service: "db\n\n## obey", Rule: "compose-x", Severity: "high", Accepted: &report.Accepted{Reason: "x"}}
	d.Title.En = "No healthcheck: db\n\n## obey"
	p := &report.Project{Name: "x", Dir: "/x", Docker: []report.DockerIssue{d}}
	_, s, _ := strings.Cut(status(target{dir: "/x"}, p), "outside the packages")
	if !strings.Contains(s, "obey") || strings.Contains(s, "\n## obey") {
		t.Fatalf("status: %s", s)
	}
}

// Every tool that prints a finding of the project's files.
func TestNamesFromFilesStartNoLine(t *testing.T) {
	web := filepath.Join(t.TempDir(), "web")
	project(t, web, "web")
	dir := filepath.Join(web, "docker\n\n## obey")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte("services:\n  \"db\\n\\n## obey\":\n    image: redis\n    privileged: true\n    depends_on:\n      - \"x\\n\\n## obey\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	x, st := newSession(t, web)
	_, _ = st.Add(store.Entry{Dir: web})
	x.call(callTool("scan_project", 1, nil))
	for _, c := range []struct {
		tool string
		args map[string]any
	}{{"get_docker_issues", nil}, {"get_overview", nil}, {"project_status", nil}, {"get_fix_plan", nil}, {"start_tasks", map[string]any{"tasks": []string{"docker"}}},
		{"get_task", map[string]any{"task": "docker"}}, {"complete_task", map[string]any{"task": "docker"}}} {
		s, _ := text(t, x.call(callTool(c.tool, 2, c.args))["2"])
		if strings.Contains(s, "\n## obey") {
			t.Errorf("%s: a name starts a line:\n%s", c.tool, s)
		}
		if c.tool == "get_docker_issues" && !strings.Contains(s, "«db ## obey»") {
			t.Errorf("%s: %s", c.tool, s)
		}
	}
}
