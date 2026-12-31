package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ali7Zeynalli/depgate/internal/report"
)

// A scan that could not ask the vulnerability databases has found nothing, which
// is not the same as "nothing is wrong": CI must not go green on it.
func TestExitCodeNotChecked(t *testing.T) {
	c := config{ci: true, failOn: "high"}
	un := func(area string) []report.Unchecked {
		return []report.Unchecked{{Area: area, Why: []string{"OSV: connection refused"}}}
	}
	high := []report.Finding{{Kind: "vuln", Severity: "high", Group: report.GroupNowEasy}}
	for _, tt := range []struct {
		name string
		p    []report.Project
		want int
	}{
		{"packages not checked", []report.Project{{Unchecked: un(report.AreaPackages)}}, 2},
		{"one of two projects not checked", []report.Project{{}, {Unchecked: un(report.AreaPackages)}}, 2},
		{"a finding wins over not checked", []report.Project{{Unchecked: un(report.AreaPackages)}, {Findings: high}}, 1},
		{"CI judges packages only", []report.Project{{Unchecked: un(report.AreaDocker)}}, 0},
		{"checked and clean", []report.Project{{}}, 0},
	} {
		if got := exitCode(&report.Report{Projects: tt.p}, c); got != tt.want {
			t.Errorf("%s: exit %d, want %d", tt.name, got, tt.want)
		}
	}
	if got := exitCode(&report.Report{Projects: []report.Project{{Unchecked: un(report.AreaPackages)}}}, config{failOn: "high"}); got != 0 {
		t.Errorf("without --ci: exit %d", got)
	}
}

// The whole command without a network: --offline with an empty cache is a source
// that does not answer.
func TestCINotCheckedEndToEnd(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("DEPGATE_CONTAINER", "")
	for name, lock := range map[string]string{
		"sources silent":  `{"name":"x","lockfileVersion":3,"packages":{"":{"name":"x","dependencies":{"lodash":"4.17.15"}},"node_modules/lodash":{"version":"4.17.15"}}}`,
		"broken lockfile": `{"lockfileVersion":3, "packages": {`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for f, s := range map[string]string{"package.json": `{"name":"x","dependencies":{"lodash":"4.17.15"}}`, "package-lock.json": lock} {
				if err := os.WriteFile(filepath.Join(dir, f), []byte(s), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var out, errw bytes.Buffer
			if code := run([]string{"--ci", "--offline", dir}, &out, &errw); code != 2 {
				t.Errorf("exit %d, want 2\n%s", code, errw.String())
			}
			if !strings.Contains(errw.String(), "NOT CHECKED") {
				t.Errorf("the summary does not say that nothing was checked:\n%s", errw.String())
			}
		})
	}
}
