package webserver

import (
	"slices"
	"strings"
)

// Directives that say what the block they are in is about: which server, which
// folder, which upstream.
var (
	nginxAbout = []string{"listen", "server_name", "root", "alias"}
	caddyAbout = []string{"root", "to", "dynamic"}
)

// Statement is the directive a finding at line (1-based) of a web server config
// is about, after the blocks it is in: the same line in another server or
// location, for another folder or upstream, is another finding. "" when there is
// none, and for the rules about the image, which are not about a config.
func Statement(rule string, lines []string, line int) string {
	switch {
	case rule == "nginx-vulnerable" || rule == "caddy-vulnerable" || rule == "caddy-outdated":
		return ""
	case strings.HasPrefix(rule, "nginx-"):
		return nginxStatement(strings.Join(lines, "\n"), line)
	case strings.HasPrefix(rule, "caddy-"):
		return caddyStatement(strings.Join(lines, "\n"), line)
	}
	return ""
}

func nginxStatement(src string, line int) string {
	text := func(d *directive) string { return d.Name + " " + strings.Join(d.Args, " ") }
	var out []string
	walk(parseNginx(src), func(d *directive, ps []*directive) {
		if d.Line != line {
			return
		}
		for _, x := range append(ps[:len(ps):len(ps)], d) {
			out = append(out, text(x))
			for _, c := range x.Block {
				if slices.Contains(nginxAbout, c.Name) {
					out = append(out, text(c))
				}
			}
		}
	})
	return strings.Join(out, "\n")
}

func caddyStatement(src string, line int) string {
	about := func(ns []*cnode) (out []string) {
		for _, n := range ns {
			if len(n.Tok) > 0 && slices.Contains(caddyAbout, n.Tok[0]) {
				out = append(out, strings.Join(n.Tok, " "))
			}
		}
		return out
	}
	var out []string
	var find func(ns []*cnode, in []string)
	find = func(ns []*cnode, in []string) {
		for _, n := range ns {
			at := append(in[:len(in):len(in)], strings.Join(n.Tok, " "))
			at = append(at, about(n.Block)...)
			if n.Line == line {
				out = append(out, at...)
			}
			find(n.Block, at)
		}
	}
	tree := parseCaddy(src)
	var site []string
	if len(tree) > 0 && !tree[0].Open { // a single site without braces
		site = append(about(tree), tree[0].Tok...)
	}
	find(tree, site)
	return strings.Join(out, "\n")
}
