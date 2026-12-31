package docker

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Statement is everything a finding at line (1-based) of a file is about, on
// more lines than its first one: a Dockerfile instruction with its continuation
// lines and here-document, or a YAML entry with what is nested in it and the
// entries it is in (which container, which volume list). "" when there is none.
// A Dockerfile can have any name (compose says which one it builds), so every
// file that is not YAML is read as one.
func Statement(file, rule string, lines []string, line int) string {
	name := filepath.Base(file)
	ext := filepath.Ext(name)
	if (ext != ".yml" && ext != ".yaml") || isDockerfile(name) || strings.HasPrefix(rule, "dockerfile-") {
		for _, in := range parseDockerfile(strings.Join(lines, "\n")) {
			if in.Line == line {
				return in.Cmd + " " + in.Args
			}
		}
		return ""
	}
	if rule != "k8s-hostpath" {
		return yamlStatement(rule, lines, line)
	}
	var all []string // one finding stands for all of them in the file
	for i, l := range lines {
		if k8sHostPthRe.MatchString(l) {
			all = append(all, yamlStatement(rule, lines, i+1))
		}
	}
	return strings.Join(all, "\n")
}

func yamlStatement(rule string, lines []string, line int) string {
	if line < 1 || line > len(lines) {
		return ""
	}
	read := func(i int) (text string, indent int) {
		text = strings.TrimSpace(lines[i])
		return strings.TrimSpace(stripComment(text)), len(lines[i]) - len(strings.TrimLeft(lines[i], " \t"))
	}
	own, indent := read(line - 1)
	if rule == "compose-unknown-key" { // only the name is unknown
		own, _, _ = strings.Cut(own, ":")
		return own
	}
	out := []string{own}
	for i, at := line-2, indent; i >= 0 && at > 0; i-- {
		if t, n := read(i); t != "" && n < at {
			out, at = append(out, t), n
		}
	}
	slices.Reverse(out)
	// the compose-no-… rules are about what several services lack and only point
	// at the first one; an image is one line, also as the first of a container
	if strings.HasPrefix(rule, "compose-no-") || imageLineRe.MatchString(own) {
		return strings.Join(out, "\n")
	}
	for i := line; i < len(lines); i++ {
		t, n := read(i)
		if t == "" {
			continue
		}
		// a list may start at the same depth as its key
		if n < indent || n == indent && (strings.HasPrefix(own, "-") || !strings.HasPrefix(t, "- ")) {
			break
		}
		out = append(out, t)
	}
	return strings.Join(out, "\n")
}

var imageLineRe = regexp.MustCompile(`^(- +)?image: *[^ ]`)
