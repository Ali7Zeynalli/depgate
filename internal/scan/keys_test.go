package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ali7Zeynalli/depgate/internal/report"
	"github.com/Ali7Zeynalli/depgate/internal/sources/sourcestest"
)

// repo is a repository with two projects and one compose file for both.
type repo struct {
	t   *testing.T
	dir string
	f   *sourcestest.Fake
}

func newRepo(t *testing.T) *repo {
	t.Setenv("HOME", t.TempDir())
	r := &repo{t: t, dir: t.TempDir(), f: Demo()}
	r.f.EOL["postgresql"] = []map[string]any{{"cycle": "12", "eol": "2024-11-21", "latest": "12.22"}, {"cycle": "13", "eol": "2025-11-13", "latest": "13.22"}}
	_ = os.Mkdir(filepath.Join(r.dir, ".git"), 0o755)
	for _, p := range []string{"api", "web"} {
		r.write("apps/"+p+"/package.json", `{"name":"`+p+`","version":"1.0.0"}`)
		r.write("apps/"+p+"/package-lock.json", `{"name":"`+p+`","lockfileVersion":3,"packages":{"":{"name":"`+p+`"}}}`)
		r.write("apps/"+p+"/Dockerfile", "FROM node:20.19.9-alpine\nCOPY . .\n")
	}
	r.write("docker-compose.yml", "services:\n  db:\n    image: postgres:12.1\n")
	return r
}

func (r *repo) write(path, s string) {
	r.t.Helper()
	p := filepath.Join(r.dir, filepath.FromSlash(path))
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *repo) scan(name string) *report.Project {
	r.t.Helper()
	return &Run(context.Background(), r.f, []string{filepath.Join(r.dir, "apps", name)}, Options{Version: "test", Now: now}).Projects[0]
}

func issue(t *testing.T, is []report.DockerIssue, rule string) report.DockerIssue {
	t.Helper()
	for _, d := range is {
		if d.Rule == rule {
			return d
		}
	}
	t.Fatalf("no %s in %+v", rule, is)
	return report.DockerIssue{}
}

// An accepted risk is remembered by its key: one key is one finding.
func TestEveryFindingHasItsOwnKey(t *testing.T) {
	r := newRepo(t)
	r.write("apps/api/nginx.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n}\nserver {\n  listen 8443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n}\n")
	api, web := r.scan("api"), r.scan("web")
	seen := map[string]string{}
	for _, p := range []*report.Project{api} {
		add := func(key, what string) {
			t.Helper()
			if key == "" || seen[key] != "" {
				t.Errorf("%s: key %q, also of %q", what, key, seen[key])
			}
			seen[key] = what
		}
		for _, d := range append(append([]report.DockerIssue(nil), p.Docker...), p.Server...) {
			add(d.Key, d.File+" "+d.Rule)
		}
		for _, c := range p.Hygiene {
			if c.OK && c.Key != "" {
				t.Errorf("%s is fine, there is nothing to accept: %q", c.ID, c.Key)
			}
			if !c.OK {
				add(c.Key, c.ID)
			}
		}
		add(p.Node.Key, "Node.js")
	}
	n := 0
	for _, d := range api.Server {
		if d.Rule == "nginx-old-tls" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("the test needs the same problem twice in one file, got %d", n)
	}
	// the same problem in the other project is another finding …
	for what, ks := range map[string][2]string{
		"root user": {issue(t, api.Docker, "dockerfile-root-user").Key, issue(t, web.Docker, "dockerfile-root-user").Key},
		"Node.js":   {api.Node.Key, web.Node.Key},
		"setup":     {api.Hygiene[1].Key, web.Hygiene[1].Key},
	} {
		if ks[0] == ks[1] {
			t.Errorf("%s of both projects has the key %q", what, ks[0])
		}
	}
	// … but the file they share is one
	if a, b := issue(t, api.Docker, "image-eol"), issue(t, web.Docker, "image-eol"); a.Key != b.Key || a.File == "docker-compose.yml" {
		t.Errorf("shared compose file (%s): %q and %q", a.File, a.Key, b.Key)
	}
}

// The acceptance must end when what was accepted is no longer the same.
func TestKeyChangesWithTheFinding(t *testing.T) {
	r := newRepo(t)
	before := r.scan("api")
	eol, root := issue(t, before.Docker, "image-eol").Key, issue(t, before.Docker, "dockerfile-root-user").Key

	// other lines move or change: still the same findings
	r.write("docker-compose.yml", "# comment\nservices:\n  cache:\n    image: redis:7.4\n  db:\n    image: postgres:12.1\n")
	r.write("apps/api/Dockerfile", "# comment\nFROM node:20.19.9-alpine\nCOPY . .\nRUN echo hi\n")
	same := r.scan("api")
	if a, b := issue(t, same.Docker, "image-eol").Key, issue(t, same.Docker, "dockerfile-root-user").Key; a != eol || b != root {
		t.Errorf("the findings did not change: %q → %q, %q → %q", eol, a, root, b)
	}
	if same.Node.Key != before.Node.Key {
		t.Errorf("Node.js did not change: %q → %q", before.Node.Key, same.Node.Key)
	}

	// another image version, still at its end of life
	r.write("docker-compose.yml", "services:\n  db:\n    image: postgres:13.2\n")
	r.write("apps/api/Dockerfile", "FROM node:22.20.0-alpine\nCOPY . .\n")
	after := r.scan("api")
	if k := issue(t, after.Docker, "image-eol").Key; k == eol {
		t.Errorf("another image version has the same key %q", k)
	}
	if after.Node.Key == before.Node.Key || after.Node.Key == "" {
		t.Errorf("another Node.js version: %q → %q", before.Node.Key, after.Node.Key)
	}

	// the same version gets worse
	a := report.DockerIssue{Rule: "nginx-vulnerable", File: "docker-compose.yml", Line: 3, Severity: "medium"}
	b := a
	b.Severity = "high"
	p := &report.Project{Server: []report.DockerIssue{a}, Node: &report.Node{Version: "22.20.0", Need: report.NeedSoon}}
	q := &report.Project{Server: []report.DockerIssue{b}, Node: &report.Node{Version: "22.20.0", Need: report.NeedNow}}
	setKeys(r.dir, r.dir, p)
	setKeys(r.dir, r.dir, q)
	if p.Server[0].Key == q.Server[0].Key || p.Node.Key == q.Node.Key {
		t.Errorf("a worse severity has the same key: %q, %q", q.Server[0].Key, q.Node.Key)
	}
}

// Keys are written to files that are shared: nothing of a secret, not even a hash of it.
func TestKeyDoesNotDependOnASecret(t *testing.T) {
	r := newRepo(t)
	keys := func(secret string) string {
		r.write("docker-compose.yml", "services:\n  db:\n    image: postgres:17.6\n    environment:\n      POSTGRES_PASSWORD: "+secret+"\n  db2:\n    image: postgres:17.6\n    environment:\n      - POSTGRES_PASSWORD="+secret+"\n")
		r.write("apps/api/Dockerfile", "FROM node:22.23.4-alpine\nENV API_TOKEN="+secret+"\nENV OLD_SECRET "+secret+"\n")
		var ks []string
		for _, d := range r.scan("api").Docker {
			if strings.Contains(d.Rule, "secret") {
				ks = append(ks, d.Key)
			}
		}
		if len(ks) != 4 {
			t.Fatalf("want 4 secrets, got %v", ks)
		}
		return strings.Join(ks, "\n")
	}
	if a, b := keys("hunter2aaa"), keys("correct-horse"); a != b {
		t.Fatalf("the keys tell the secrets apart:\n%s\n\n%s", a, b)
	}
}
