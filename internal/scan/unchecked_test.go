package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ali7Zeynalli/depgate/internal/report"
	"github.com/Ali7Zeynalli/depgate/internal/sources/sourcestest"
)

var areas = []string{report.AreaPackages, report.AreaNode, report.AreaDocker, report.AreaServer, report.AreaSetup}

func uncheckedAreas(p *report.Project) []string {
	out := []string{}
	for _, a := range areas {
		if len(p.NotChecked(a)) > 0 {
			out = append(out, a)
		}
	}
	return out
}

const nginxPage = `<ul><li><p>Demo issue<br>Severity: medium<br><a href="#">Advisory</a><br>` +
	`<a href="#">CVE-2026-0001</a><br>Not vulnerable: 1.31.0+<br>Vulnerable: 1.1.3-1.30.9</p></li></ul>`

// A source that does not answer leaves its area unchecked; it must never look
// like a project without findings.
func TestSilentSourceLeavesAreaUnchecked(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := copyFixture(t, "npm-v3")
	compose := "services:\n  db:\n    image: postgres:12.1\n  web:\n    image: nginx:1.25.3\n  proxy:\n    image: caddy:2.7.6\n"
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(compose), 0o644); err != nil {
		t.Fatal(err)
	}
	f := Demo()
	f.NginxHTML = nginxPage
	f.EOL["postgresql"] = []map[string]any{{"cycle": "12", "eol": "2024-11-21", "latest": "12.22"}}
	f.EOL["nginx"] = []map[string]any{{"cycle": "1.25", "eol": "2024-04-23", "latest": "1.25.5"}}
	for _, tt := range []struct {
		name string
		down []string
		want []string
	}{
		{"every source answers", nil, []string{}},
		{"OSV", []string{"api.osv.dev/v1/querybatch"}, []string{report.AreaPackages}},
		{"OSV names an advisory but does not deliver it", []string{"api.osv.dev/v1/vulns/GHSA"}, []string{report.AreaPackages}},
		{"npm advisories", []string{"/security/advisories/bulk"}, []string{report.AreaPackages}},
		{"Node.js releases", []string{"nodejs.org/dist"}, []string{report.AreaNode}},
		{"Node.js end-of-life dates", []string{"nodejs/Release"}, []string{report.AreaNode}},
		{"Node.js vulnerabilities", []string{"nodejs/security-wg"}, []string{report.AreaNode}},
		{"image end-of-life dates", []string{"endoflife.date"}, []string{report.AreaDocker}},
		{"nginx advisories", []string{"nginx.org"}, []string{report.AreaServer}},
		{"Caddy vulnerabilities", []string{"api.osv.dev/v1/query"}, []string{report.AreaPackages, report.AreaServer}},
		{"priority data only", []string{"www.cisa.gov", "api.first.org"}, []string{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := &Run(context.Background(), sourcestest.Down(f, tt.down...), []string{dir}, Options{Version: "test", Now: now}).Projects[0]
			if got := uncheckedAreas(p); !slices.Equal(got, tt.want) {
				t.Fatalf("unchecked %v, want %v (%+v)", got, tt.want, p.Unchecked)
			}
			for _, a := range tt.want {
				if !strings.Contains(strings.Join(p.NotChecked(a), " "), sourcestest.ErrDown.Error()) {
					t.Errorf("%s: the reason is missing: %v", a, p.NotChecked(a))
				}
			}
		})
	}
}

// Without a readable package.json and lockfile nothing after them runs, so
// nothing was checked.
func TestBrokenLockfileLeavesEverythingUnchecked(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for file, broken := range map[string]string{"package-lock.json": `{"packages": {`, "package.json": `{"name":`} {
		dir := copyFixture(t, "npm-v3")
		if err := os.WriteFile(filepath.Join(dir, file), []byte(broken), 0o644); err != nil {
			t.Fatal(err)
		}
		p := &Run(context.Background(), Demo(), []string{dir}, Options{Version: "test", Now: now}).Projects[0]
		if got := uncheckedAreas(p); !slices.Equal(got, areas) {
			t.Errorf("%s: unchecked %v, want all", file, got)
		}
	}
}
