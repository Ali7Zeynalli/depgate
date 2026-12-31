package webserver

import "strings"

// Statement is the directive a finding at line (1-based) of a web server config
// is about, after the blocks it is in: the same line in another server or
// location, or for another upstream, is another finding. "" when there is none.
func Statement(rule string, lines []string, line int) string {
	src := strings.Join(lines, "\n")
	var out []string
	if strings.HasPrefix(rule, "caddy-") {
		tree := parseCaddy(src)
		var find func(ns []*cnode, in []string)
		find = func(ns []*cnode, in []string) {
			for _, n := range ns {
				at := append(in[:len(in):len(in)], strings.Join(n.Tok, " "))
				if n.Line == line {
					out = append(out, at...)
				}
				find(n.Block, at)
			}
		}
		var site []string
		if len(tree) > 0 && !tree[0].Open && tree[0].Line != line { // a single site without braces
			site = tree[0].Tok
		}
		find(tree, site)
		return strings.Join(out, "\n")
	}
	walk(parseNginx(src), func(d *directive, ps []*directive) {
		if d.Line != line {
			return
		}
		for _, x := range append(ps[:len(ps):len(ps)], d) {
			out = append(out, x.Name+" "+strings.Join(x.Args, " "))
			if x.Name != "server" {
				continue
			}
			for _, c := range x.Block { // what tells one server from another
				if c.Name == "listen" || c.Name == "server_name" {
					out = append(out, c.Name+" "+strings.Join(c.Args, " "))
				}
			}
		}
	})
	return strings.Join(out, "\n")
}
