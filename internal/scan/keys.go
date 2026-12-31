package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Ali7Zeynalli/depgate/internal/report"
)

// maxKeyFile is the largest file whose lines are read for a key.
const maxKeyFile = 2 << 20

// setKeys gives every Docker, web server, Node.js and setup finding of the
// project in dir the key an accepted risk is remembered by. Paths in it start at
// the repository root: a compose file shared by several projects has one key in
// all of them, and a Dockerfile of each project has its own.
func setKeys(dir, root string, p *report.Project) {
	if root == "" {
		root = dir
	}
	at := func(rel string) string {
		abs := filepath.Join(dir, filepath.FromSlash(rel))
		if r, err := filepath.Rel(root, abs); err == nil {
			return filepath.ToSlash(r)
		}
		return rel
	}
	lines := map[string][]string{}
	line := func(rel string, n int) string {
		ls, ok := lines[rel]
		if !ok {
			ls = readLines(filepath.Join(dir, filepath.FromSlash(rel)))
			lines[rel] = ls
		}
		if n < 1 || n > len(ls) {
			return ""
		}
		return ls[n-1]
	}
	for kind, is := range map[string][]report.DockerIssue{report.AreaDocker: p.Docker, report.AreaServer: p.Server} {
		same := map[string][]int{}
		for i := range is {
			d := &is[i]
			d.Key = kind + ":" + d.Rule + ":" + d.Severity + ":" + at(d.File)
			if d.Service != "" {
				d.Key += ":" + d.Service
			}
			if h := lineHash(d.Rule, line(d.File, d.Line)); h != "" {
				d.Key += "#" + h
			}
			same[d.Key] = append(same[d.Key], i)
		}
		// the same line with the same problem more than once in a file (two nginx
		// servers): numbered, with their count, so that one more of them brings
		// all back instead of hiding behind an accepted one
		for key, at := range same {
			for n, i := range at {
				if len(at) > 1 {
					is[i].Key = fmt.Sprintf("%s~%d/%d", key, n+1, len(at))
				}
			}
		}
	}
	for i := range p.Hygiene {
		if c := &p.Hygiene[i]; !c.OK {
			c.Key = report.AreaSetup + ":" + c.ID + ":" + at(c.File)
		}
	}
	if n := p.Node; n != nil && (n.Need == report.NeedNow || n.Need == report.NeedSoon) {
		ver := n.Version
		if ver == "" {
			ver = fmt.Sprint(n.Line)
		}
		n.Key = report.AreaNode + ":" + at("") + ":" + ver + ":" + string(n.Need)
	}
}

// lineHash is a short fingerprint of the line a finding is about. Of a line with
// a secret only the name counts: keys are shared in depgate-accept.json, and a
// weak password could be guessed from its hash.
func lineHash(rule, line string) string {
	if strings.Contains(rule, "secret") {
		line, _, _ = strings.Cut(line, "=")
		line, _, _ = strings.Cut(line, ":")
		if fs := strings.Fields(line); len(fs) > 2 { // ENV NAME value
			line = strings.Join(fs[:2], " ")
		}
	}
	line = strings.Join(strings.Fields(line), " ")
	if line == "" {
		return ""
	}
	h := sha256.Sum256([]byte(line))
	return hex.EncodeToString(h[:4])
}

func readLines(path string) []string {
	if st, err := os.Stat(path); err != nil || st.Size() > maxKeyFile {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return strings.Split(string(b), "\n")
}
