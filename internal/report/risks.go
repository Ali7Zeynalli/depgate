package report

import (
	"fmt"

	"github.com/Ali7Zeynalli/depgate/internal/i18n"
)

// Risk is a finding outside the packages: Docker, web server, Node.js or setup.
type Risk struct {
	Key      string
	Where    string // Dockerfile:3 (api), Node.js 20.1.0, .npmrc
	Title    i18n.T
	Accepted **Accepted // where the finding keeps its mark
}

// Risks lists every finding outside the packages, accepted or not.
func (p *Project) Risks() []Risk {
	var out []Risk
	for _, is := range [][]DockerIssue{p.Docker, p.Server} {
		for i := range is {
			d := &is[i]
			where := d.File
			if d.Line > 0 {
				where += ":" + fmt.Sprint(d.Line)
			}
			if d.Service != "" {
				where += " (" + d.Service + ")"
			}
			out = append(out, Risk{Key: d.Key, Where: where, Title: d.Title, Accepted: &d.Accepted})
		}
	}
	if n := p.Node; n != nil {
		where := "Node.js " + n.Version
		if n.Version == "" {
			where = "Node.js " + fmt.Sprint(n.Line)
		}
		title := i18n.T{}
		if len(n.Why) > 0 {
			title = n.Why[0]
		}
		out = append(out, Risk{Key: n.Key, Where: where, Title: title, Accepted: &n.Accepted})
	}
	for i := range p.Hygiene {
		c := &p.Hygiene[i]
		if c.OK {
			continue
		}
		where := c.File
		if where == "" {
			where = c.ID
		}
		// the title says the good state ("Install scripts disabled")
		title := i18n.T{Az: c.Title.Az + " — yerinə yetirilməyib", En: c.Title.En + " — not met"}
		out = append(out, Risk{Key: c.Key, Where: where, Title: title, Accepted: &c.Accepted})
	}
	return out
}

// AcceptedRisks lists the findings outside the packages whose risk the user accepted.
func (p *Project) AcceptedRisks() []Risk {
	var out []Risk
	for _, r := range p.Risks() {
		if *r.Accepted != nil {
			out = append(out, r)
		}
	}
	return out
}

// OpenIssues returns the issues whose risk was not accepted: the ones that
// count, that agents work on and that the history calls open.
func OpenIssues(is []DockerIssue) []DockerIssue {
	var out []DockerIssue
	for _, d := range is {
		if d.Accepted == nil {
			out = append(out, d)
		}
	}
	return out
}
