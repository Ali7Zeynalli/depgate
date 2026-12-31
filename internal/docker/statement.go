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

// secretParts find values that must not get out: what stays is the first group,
// the value is the last one.
var secretParts = func() (out []*regexp.Regexp) {
	const (
		first = `(?:"(?:\\.|[^"\\])*"|'[^']*'|\\.|[^\s"'\\;|&-])` // of an option's value: "-" starts the next option
		word  = `(?:` + first + `|-)+`                            // one word of a shell command
	)
	name := `(?:\b(?:[\w.-]*[_.-])?(?:PASS|PWD|AUTH)(?:[_.-][\w.-]*)?|[\w.-]*(?:PASSPHRASE|CREDENTIAL|AUTHORIZATION|` + secretKeyRe.String() + `)[\w.-]*)`
	const header, user = `(?:-H|--header)[ \t=]*`, `\s(?:-u|--user|--proxy-user)[ \t=]*`
	for _, s := range []string{
		`(://)([^/\s"'@]+@)`, // https://user:password@host
		`(` + header + `"` + name + `:[ \t]*)((?:\\.|[^"\\])*)`,
		`(` + header + `'` + name + `:[ \t]*)([^']*)`,
		`(` + header + name + `:)(` + word + `)`,
		`(\bauthorization[ \t]+)((?:(?:bearer|basic|token|digest)[ \t]+)?` + word + `)`, // nginx: proxy_set_header
		// NAME: value of a YAML line, "NAME":value and {NAME: value}, but neither the
		// tag of an image (name:tag) nor a map under such a name
		`(?m)^((?:- +)?["']?` + name + `["']?[ \t]*:[ \t]+)([^\s{\[&*|>].*)$`,
		`(` + name + `(?:["'][ \t]*:[ \t]*|[ \t]*:[ \t]+))("(?:\\.|[^"\\])*"|'[^']*'|[^\s"',;|&{}\[\]]+)`,
		`(` + name + `(?:["']?=|[ \t]+=[ \t]+))(` + word + `)`,
		`(\s--?` + name + `[ \t]+)(` + first + word + `|` + first + `)`,
		`(` + user + `"[^":]*:)((?:\\.|[^"\\])*)`,
		`(` + user + `'[^':]*:)([^']*)`,
		`(` + user + `[^\s:"']+:)(` + word + `)`,
		`(\bmysql\S*[ \t](?:[^;|&\n]*[ \t])?-p)(` + word + `)`,
		`(\bsshpass[ \t]+-p)([ \t]*` + word + `)`,
	} {
		out = append(out, regexp.MustCompile(`(?i)`+s))
	}
	return out
}()

var (
	addressRe = regexp.MustCompile(`(?i)^["']?(https?:)?//`)
	commandRe = regexp.MustCompile("\\$\\(|`|<\\(")
)

// WithoutSecrets drops the values of passwords, tokens and the like from s, as
// far as their name, option or place tells what they are. An address stays, and
// so does a command in a value: TOKEN="$(curl … | sh)" is code, not a secret.
func WithoutSecrets(s string) string { return withoutSecrets(s, maxCommandDepth) }

// maxCommandDepth is how many commands inside each other are looked into; a file
// made to be slow must not hold up the scan.
const maxCommandDepth = 3

func withoutSecrets(s string, depth int) string {
	if depth == 0 {
		return s
	}
	for _, re := range secretParts {
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			p := re.FindStringSubmatch(m)
			v := p[len(p)-1]
			if addressRe.MatchString(v) {
				return m
			}
			if at := commandRe.FindStringIndex(v); at != nil {
				return p[1] + withoutSecrets(v[at[0]:], depth-1)
			}
			return p[1]
		})
	}
	return s
}
