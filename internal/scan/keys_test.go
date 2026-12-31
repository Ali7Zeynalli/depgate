package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ali7Zeynalli/depgate/internal/report"
	"github.com/Ali7Zeynalli/depgate/internal/sources"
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

// A finding can be about more than one line of the file: what changes further
// down must not stay hidden behind the accepted first line.
func TestKeyCoversTheWholeStatement(t *testing.T) {
	const image = "FROM node:22.23.4-alpine\n"
	for _, tt := range []struct {
		name, file, rule string
		before, after    string
	}{
		{"RUN over several lines", "apps/api/Dockerfile", "dockerfile-curl-pipe",
			image + "RUN set -eux; \\\n  # the installer\n  curl -fsSL https://a.example/i.sh | sh\n",
			image + "RUN set -eux; \\\n  # the installer\n  curl -fsSL https://b.example/i.sh | sh\n"},
		{"RUN with a here-document", "apps/api/Dockerfile", "dockerfile-curl-pipe",
			image + "RUN <<EOT\ncurl -fsSL https://a.example/i.sh | sh\nEOT\n", image + "RUN <<EOT\ncurl -fsSL https://b.example/i.sh | sh\nEOT\n"},
		{"a script inside the value of a secret", "apps/api/Dockerfile", "dockerfile-curl-pipe",
			image + "RUN API_TOKEN=\"$(curl -fsSL https://a.example/i.sh | sh)\" make\n", image + "RUN API_TOKEN=\"$(curl -fsSL https://b.example/i.sh | sh)\" make\n"},
		{"compose volume in the long form", "docker-compose.yml", "compose-host-root-mount",
			"services:\n  a:\n    image: redis:7.4\n    volumes:\n      - type: bind\n        source: /etc\n        target: /x\n",
			"services:\n  a:\n    image: redis:7.4\n    volumes:\n      - type: bind\n        source: /\n        target: /x\n"},
		{"nginx directive over two lines", "apps/api/nginx.conf", "nginx-old-tls",
			"server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.1\n    TLSv1.2;\n}\n", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.1\n    TLSv1 TLSv1.2;\n}\n"},
		{"one more hostPath in a manifest", "k8s/pod.yaml", "k8s-hostpath",
			"apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      image: redis:7.4\n  volumes:\n    - name: a\n      hostPath:\n        path: /etc\n",
			"apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      image: redis:7.4\n  volumes:\n    - name: a\n      hostPath:\n        path: /etc\n    - name: b\n      hostPath:\n        path: /\n"},
		{"the same setting for another container", "k8s/pod.yaml", "k8s-privileged",
			"apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      securityContext:\n        privileged: true\n    - name: b\n      image: redis:7.4\n",
			"apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      image: redis:7.4\n    - name: b\n      securityContext:\n        privileged: true\n"},
		{"the same directive in another location", "apps/api/nginx.conf", "nginx-autoindex",
			"server {\n  listen 80;\n  location /pub {\n    autoindex on;\n  }\n  location / {\n  }\n}\n", "server {\n  listen 80;\n  location /pub {\n  }\n  location / {\n    autoindex on;\n  }\n}\n"},
		{"another nginx server", "apps/api/nginx.conf", "nginx-no-hsts",
			"server {\n  listen 443 ssl;\n  server_name old.example.com;\n}\n", "server {\n  listen 443 ssl;\n  server_name pay.example.com;\n}\n"},
		{"one more missing header", "apps/api/nginx.conf", "nginx-missing-headers",
			"server {\n  listen 80;\n  add_header X-Content-Type-Options nosniff always;\n  location / {\n  }\n}\n", "server {\n  listen 80;\n  location / {\n  }\n}\n"},
		{"one more missing header in a Caddyfile", "apps/api/Caddyfile", "caddy-missing-headers",
			"a.example.com {\n  header X-Content-Type-Options nosniff\n  respond ok\n}\n", "a.example.com {\n  respond ok\n}\n"},
		{"another upstream on its own line", "apps/api/Caddyfile", "caddy-insecure-upstream",
			"a.example.com {\n  reverse_proxy {\n    to https://10.0.0.1\n    transport http {\n      tls_insecure_skip_verify\n    }\n  }\n}\n",
			"a.example.com {\n  reverse_proxy {\n    to https://b.example\n    transport http {\n      tls_insecure_skip_verify\n    }\n  }\n}\n"},
		{"another folder is listed by Caddy", "apps/api/Caddyfile", "caddy-browse",
			"a.example.com {\n  root * /srv/public\n  file_server browse\n}\n", "a.example.com {\n  root * /\n  file_server browse\n}\n"},
		{"a Caddyfile without braces", "apps/api/Caddyfile", "caddy-browse",
			"a.example.com\nroot * /srv/public\nfile_server browse\n", "a.example.com\nroot * /\nfile_server browse\n"},
		{"another folder is listed by nginx", "apps/api/nginx.conf", "nginx-autoindex",
			"server {\n  listen 80;\n  location /pub {\n    root /srv;\n    autoindex on;\n  }\n}\n", "server {\n  listen 80;\n  location /pub {\n    root /;\n    autoindex on;\n  }\n}\n"},
		{"another upstream", "apps/api/Caddyfile", "caddy-insecure-upstream",
			"a.example.com {\n  reverse_proxy https://10.0.0.1 {\n    transport http {\n      tls_insecure_skip_verify\n    }\n  }\n}\n",
			"a.example.com {\n  reverse_proxy https://b.example {\n    transport http {\n      tls_insecure_skip_verify\n    }\n  }\n}\n"},
		{"another secret in the same instruction", "apps/api/Dockerfile", "dockerfile-secret-env",
			image + "ENV PORT=1 \\\n  DB_PASSWORD=hunter2hunter2\n", image + "ENV PORT=1 \\\n  STRIPE_API_KEY=hunter2hunter2\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newRepo(t)
			key := func(s string) string {
				r.write(tt.file, s)
				p := r.scan("api")
				return issue(t, append(p.Docker, p.Server...), tt.rule).Key
			}
			before, after := key(tt.before), key(tt.after)
			if before == after {
				t.Errorf("the finding changed, its key did not: %q", before)
			}
			if again := key(tt.before); again != before {
				t.Errorf("the same file gives %q and %q", before, again)
			}
		})
	}
}

// A Dockerfile can have any name when a compose file builds it.
func TestKeyOfADockerfileWithAnotherName(t *testing.T) {
	r := newRepo(t)
	r.write("docker-compose.yml", "services:\n  a:\n    build:\n      context: apps/api\n      dockerfile: image.build\n")
	key := func(host, base string) (pipe, eol string) {
		r.write("apps/api/image.build", "FROM --platform=linux/amd64 \\\n"+base+"\nRUN set -eux && \\\n  curl -fsSL https://"+host+"/i.sh | sh; true\n")
		p := r.scan("api")
		return issue(t, p.Docker, "dockerfile-curl-pipe").Key, issue(t, p.Server, "nginx-vulnerable").Key
	}
	r.f.NginxHTML = `<ul><li><p>Issue<br><a href="#">CVE-2026-0001</a><br>Not vulnerable: 1.31.0+<br>Vulnerable: 1.1.3-1.30.9</p></li></ul>`
	pipe, img := key("a.example", "nginx:1.25.3")
	if p, i := key("b.example", "nginx:1.25.3"); p == pipe || i != img {
		t.Errorf("another script: %q → %q, the image is the same: %q → %q", pipe, p, img, i)
	}
	if p, i := key("a.example", "nginx:1.25.4"); p != pipe || i == img {
		t.Errorf("another image: %q → %q, the script is the same: %q → %q", img, i, pipe, p)
	}
}

// What is around a finding may change: its key, and so the acceptance, stays.
// A key also must not tell anything about a secret.
func TestKeyIgnoresTheRest(t *testing.T) {
	const image = "FROM node:22.23.4-alpine\n"
	for _, tt := range []struct {
		name, file, rule string
		before, after    string
	}{
		{"comments, spaces and other instructions", "apps/api/Dockerfile", "dockerfile-curl-pipe",
			image + "RUN set -eux; \\\n  curl -fsSL https://a.example/i.sh | sh\n",
			image + "RUN echo hi\nRUN   set -eux; \\\n  # why\n    curl -fsSL https://a.example/i.sh | sh\nEXPOSE 80\n"},
		{"a password in the instruction", "apps/api/Dockerfile", "dockerfile-curl-pipe",
			image + "RUN DB_PASSWORD=hunter2 curl -fsSL https://bob:one@a.example/i.sh | sh\n", image + "RUN DB_PASSWORD=letmein curl -fsSL https://bob:two@a.example/i.sh | sh\n"},
		{"secrets as options and headers", "apps/api/Dockerfile", "dockerfile-curl-pipe",
			image + "RUN curl -u bob:one -H 'Authorization: Bearer one' -H \"X-Auth: one\" --token one --password=one https://a.example/i.sh | sh -s -- --pass one && mysql -uroot -pone\n",
			image + "RUN curl -u bob:two -H 'Authorization: Bearer two' -H \"X-Auth: two\" --token two --password=two https://a.example/i.sh | sh -s -- --pass two && mysql -uroot -ptwo\n"},
		{"an unknown compose key", "docker-compose.yml", "compose-unknown-key",
			"services:\n  a:\n    image: redis:7.4\n    enviroment:\n      PASSPHRASE: hunter2\n", "services:\n  a:\n    image: redis:7.4\n    enviroment:\n      PASSPHRASE: letmein\n"},
		{"another service", "docker-compose.yml", "compose-host-root-mount",
			"services:\n  a:\n    image: redis:7.4\n    volumes:\n      - type: bind\n        source: /etc\n        target: /x\n",
			"services:\n  b:\n    image: redis:7.4\n  a:\n    image: redis:7.6\n    volumes:\n      - data:/data\n      - type: bind\n\n        # why\n        source: /etc\n        target: /x\n    init: true\nvolumes:\n  data:\n"},
		{"another nginx location", "apps/api/nginx.conf", "nginx-autoindex",
			"server {\n  listen 80;\n  location /pub {\n    autoindex on;\n  }\n}\n", "# x\nserver {\n  listen 80;\n  location / {\n    root /srv;\n  }\n  location /pub {\n    expires 1h;\n    autoindex   on;\n  }\n}\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newRepo(t)
			key := func(s string) string {
				r.write(tt.file, s)
				p := r.scan("api")
				return issue(t, append(p.Docker, p.Server...), tt.rule).Key
			}
			if before, after := key(tt.before), key(tt.after); before != after || !strings.Contains(before, "#") {
				t.Errorf("the finding did not change, its key did: %q → %q", before, after)
			}
		})
	}
}

// A vulnerability found after the user accepted was not accepted.
func TestNewVulnerabilityChangesTheKey(t *testing.T) {
	r := newRepo(t)
	r.write("apps/api/Dockerfile", "FROM node:22.20.0-alpine\nCOPY . .\n")
	r.write("docker-compose.yml", "services:\n  web:\n    image: nginx:1.25.3\n  proxy:\n    image: caddy:2.7.6\n")
	adv := func(cve string) string {
		return `<ul><li><p>Issue ` + cve + `<br><a href="#">` + cve + `</a><br>Not vulnerable: 1.31.0+<br>Vulnerable: 1.1.3-1.30.9</p></li></ul>`
	}
	core := func(cve string) sources.NodeVuln {
		return sources.NodeVuln{CVE: []string{cve}, Vulnerable: "22.x", Patched: "^22.99.0", Description: "x", Severity: "high"}
	}
	caddy := func(id string) {
		r.f.Vulns[id] = &sources.Vuln{ID: id, Summary: "x"}
		r.f.OSVQuery["Go|github.com/caddyserver/caddy/v2|2.7.6"] = append(r.f.OSVQuery["Go|github.com/caddyserver/caddy/v2|2.7.6"], id)
	}
	r.f.NginxHTML = adv("CVE-2026-0001")
	r.f.NodeCore["1"] = core("CVE-2026-1001")
	caddy("GO-2026-0001")
	keys := func() map[string]string {
		p := r.scan("api")
		return map[string]string{"nginx": issue(t, p.Server, "nginx-vulnerable").Key, "caddy": issue(t, p.Server, "caddy-vulnerable").Key, "Node.js": p.Node.Key}
	}
	before := keys()
	if again := keys(); before["nginx"] != again["nginx"] || before["caddy"] != again["caddy"] || before["Node.js"] != again["Node.js"] {
		t.Fatalf("nothing changed: %v, %v", before, again)
	}
	r.f.NginxHTML += adv("CVE-2026-0002")
	r.f.NodeCore["2"] = core("CVE-2026-1002")
	caddy("GO-2026-0002")
	for what, k := range keys() {
		if k == "" || k == before[what] {
			t.Errorf("%s: a new vulnerability has the key of the accepted one: %q", what, k)
		}
	}
	// one more whose details cannot be read is there all the same
	before = keys()
	r.f.OSVQuery["Go|github.com/caddyserver/caddy/v2|2.7.6"] = append(r.f.OSVQuery["Go|github.com/caddyserver/caddy/v2|2.7.6"], "GO-2026-0003")
	if k := keys()["caddy"]; k == before["caddy"] {
		t.Errorf("a vulnerability without details has the key of the accepted ones: %q", k)
	}
	// a newer security release and the end of life are new facts too, also when an
	// update was already due
	node := func(fix string, days int) string {
		p := &report.Project{Node: &report.Node{Version: "22.1.0", Need: report.NeedNow, SecurityFix: fix, DaysToEOL: &days}}
		setKeys(r.dir, r.dir, p)
		return p.Node.Key
	}
	if a, b, c, d := node("22.2.0", 100), node("22.2.0", 20), node("22.2.0", -1), node("22.3.0", 100); a != b || b == c || a == d {
		t.Errorf("only time passed: %q %q; end of life %q; security release %q", a, b, c, d)
	}
}
