package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Ali7Zeynalli/depgate/internal/docker"
	"github.com/Ali7Zeynalli/depgate/internal/report"
	"github.com/Ali7Zeynalli/depgate/internal/webserver"
)

// maxKeyFile is the largest file that is read for a key.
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
	files := map[string][]string{}
	lines := func(rel string) []string {
		ls, ok := files[rel]
		if !ok {
			ls = readLines(filepath.Join(dir, filepath.FromSlash(rel)))
			files[rel] = ls
		}
		return ls
	}
	for kind, is := range map[string][]report.DockerIssue{report.AreaDocker: p.Docker, report.AreaServer: p.Server} {
		same := map[string][]int{}
		for i := range is {
			d := &is[i]
			d.Key = kind + ":" + d.Rule + ":" + d.Severity + ":" + at(d.File)
			if d.Service != "" {
				d.Key += ":" + d.Service
			}
			d.Key += hash(append([]string{statement(d, lines(d.File))}, d.Facts...))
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
		// what makes the update urgent: another vulnerability, a newer security
		// release or the end of life is more than what was accepted
		facts := []string{n.SecurityFix}
		for _, v := range n.Vulns {
			facts = append(facts, v.ID)
		}
		if n.DaysToEOL != nil && *n.DaysToEOL < 0 {
			facts = append(facts, "eol")
		}
		n.Key = report.AreaNode + ":" + at("") + ":" + ver + ":" + string(n.Need) + hash(facts)
	}
}

// statement is the text of the file that d is about. A finding about a secret
// has none: little more than the value is unknown there, so it could be guessed
// from the key. Its name is one of the facts.
func statement(d *report.DockerIssue, lines []string) string {
	if strings.Contains(d.Rule, "secret") {
		return ""
	}
	s := webserver.Statement(d.Rule, lines, d.Line)
	if s == "" {
		s = docker.Statement(d.File, d.Rule, lines, d.Line)
	}
	if s == "" && d.Line >= 1 && d.Line <= len(lines) {
		s = lines[d.Line-1]
	}
	// Nothing is taken out, not even what looks like a password in a RUN: every
	// rule for that also hid changes of the code around it. The text is in the
	// repository that depgate-accept.json is in; without the repository, a guess
	// needs all the rest of the statement to the letter.
	return s
}

// hash is "#" and a short fingerprint of what a finding is about, whatever the
// spaces and the order; "" when there is nothing.
func hash(facts []string) string {
	var fs []string
	for _, f := range facts {
		if f = strings.Join(strings.Fields(f), " "); f != "" {
			fs = append(fs, f)
		}
	}
	if len(fs) == 0 {
		return ""
	}
	slices.Sort(fs)
	h := sha256.Sum256([]byte(strings.Join(fs, "\n")))
	return "#" + hex.EncodeToString(h[:4])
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
