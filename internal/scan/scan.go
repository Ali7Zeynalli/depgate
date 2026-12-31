// Package scan runs the whole pipeline for a set of project directories.
package scan

import (
	"context"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Ali7Zeynalli/depgate/internal/airules"
	"github.com/Ali7Zeynalli/depgate/internal/decide"
	"github.com/Ali7Zeynalli/depgate/internal/docker"
	"github.com/Ali7Zeynalli/depgate/internal/images"
	"github.com/Ali7Zeynalli/depgate/internal/lockfile"
	"github.com/Ali7Zeynalli/depgate/internal/project"
	"github.com/Ali7Zeynalli/depgate/internal/report"
	"github.com/Ali7Zeynalli/depgate/internal/semver"
	"github.com/Ali7Zeynalli/depgate/internal/sources"
	"github.com/Ali7Zeynalli/depgate/internal/webserver"
)

func init() {
	lockfile.MinVersion = func(rng string) (string, bool) {
		r, err := semver.ParseRange(rng)
		if err != nil {
			return "", false
		}
		v, ok := semver.MinVersion(r)
		if !ok {
			return "", false
		}
		return v.String(), true
	}
}

type Options struct {
	Version      string // tool version
	CooldownDays int
	Offline      bool
	Now          time.Time
	Progress     func(msg string)
}

// Tool names this DepGate in a report: "depgate 0.23.0".
func (o Options) Tool() string { return "depgate " + o.Version }

// Run scans every directory and returns one report.
func Run(ctx context.Context, f sources.Fetcher, dirs []string, opt Options) *report.Report {
	if opt.Now.IsZero() {
		opt.Now = time.Now()
	}
	if opt.CooldownDays <= 0 {
		opt.CooldownDays = 3
	}
	say := func(s string) {
		if opt.Progress != nil {
			opt.Progress(s)
		}
	}
	rep := &report.Report{Schema: report.Schema, Tool: opt.Tool(), ScannedAt: opt.Now.UTC(), Offline: opt.Offline}
	rec := sources.NewRecorder(f)
	f = rec
	d := decide.NewData(f)
	say("Node.js releases, CISA KEV…")
	if nd, err := sources.Node(ctx, f); err == nil {
		d.Node, d.NodeMissed = nd, nd.Missed
	} else {
		rep.Errors = append(rep.Errors, err.Error())
		d.NodeMissed = []string{err.Error()}
	}
	if kev, err := sources.KEV(ctx, f); err == nil {
		d.KEV = kev
	} else {
		rep.Errors = append(rep.Errors, err.Error())
	}
	for i, dir := range dirs {
		say(progressLine(i, len(dirs), dir))
		rep.Projects = append(rep.Projects, One(ctx, d, dir, opt))
	}
	rep.Sources = Sources(rec.Usage())
	for i := range rep.Projects {
		rep.Projects[i].Sources = rep.Sources
		rep.Projects[i].ScannedAt = rep.ScannedAt
		rep.Projects[i].Tool = rep.Tool
	}
	return rep
}

// Sources turns request counters into the report's source list (whole catalog,
// so the UI can also show sources that were not needed).
func Sources(u map[string]sources.Usage) []report.Source {
	out := make([]report.Source, 0, len(sources.Catalog))
	for _, s := range sources.Catalog {
		x := u[s.ID]
		out = append(out, report.Source{ID: s.ID, Name: s.Name, URL: s.Home, Use: s.Use, Requests: x.Requests, Failed: x.Failed})
	}
	return out
}

func progressLine(i, n int, dir string) string {
	return "[" + strconv.Itoa(i+1) + "/" + strconv.Itoa(n) + "] " + filepath.Base(dir) + "…"
}

// One scans a single project directory.
func One(ctx context.Context, d *decide.Data, dir string, opt Options) report.Project {
	abs, _ := filepath.Abs(dir)
	p := report.Project{Dir: abs, Name: report.Path(filepath.Base(abs)), Findings: []report.Finding{}, Hygiene: []report.Check{}}
	unreadable := func(err error) report.Project { // nothing after this point runs
		p.Errors = append(p.Errors, err.Error())
		for _, a := range []string{report.AreaPackages, report.AreaNode, report.AreaDocker, report.AreaServer, report.AreaSetup} {
			p.MarkUnchecked(a, err.Error())
		}
		return p
	}
	man, err := lockfile.ReadManifest(abs)
	if err != nil {
		return unreadable(err)
	}
	if man.Name != "" {
		p.Name = report.Name(man.Name)
	}
	remote, rel := project.Git(abs)
	p.Repo, p.Path = remote, rel
	p.ID = project.ID(abs, remote, rel)
	root := project.RepoRoot(abs)

	lr, err := lockfile.Parse(abs)
	if err != nil {
		return unreadable(err)
	}
	p.Manager, p.Lockfile, p.Approximate, p.Packages = decide.ManagerOf(lr), lr.File, lr.Approximate, len(lr.Packages)
	if !lr.Approximate { // versions guessed from package.json ranges would show changes that never happened
		p.Versions = make([]report.Version, 0, len(lr.Packages))
		for _, x := range lr.Packages {
			p.Versions = append(p.Versions, report.Version{Name: report.Name(x.Name), Version: report.Name(x.Version), Direct: x.Direct, Dev: x.Dev})
		}
	}

	srcs := project.NodeSources(abs, root, man.Engines)
	p.Node = decide.EvalNode(srcs, d.Node, opt.Now)
	nodeVer := ""
	mismatch := false
	if p.Node != nil {
		nodeVer, mismatch = p.Node.Version, p.Node.Mismatch
		p.MarkUnchecked(report.AreaNode, d.NodeMissed...)
	}
	in := decide.Input{Lock: lr, Manifest: man, NodeVersion: nodeVer, Mgr: decide.ManagerOf(lr)}
	dopt := decide.Options{CooldownDays: opt.CooldownDays, Now: opt.Now}
	findings, errs, missed := decide.Packages(ctx, d, in, dopt)
	for i := range findings { // the lockfile names the parents, whatever they are
		for j, n := range findings[i].Chain {
			findings[i].Chain[j] = report.Name(n)
		}
	}
	p.Findings = findings
	p.MarkUnchecked(report.AreaPackages, missed...)
	p.Bundles = decide.Bundles(ctx, d, in, p.Findings, dopt)
	decide.Migrations(ctx, d, abs, p.Findings)
	directs := map[string]string{}
	for _, x := range lr.Packages {
		if v, err := semver.Parse(x.Version); x.Direct && err == nil {
			if old, ok := directs[x.Name]; !ok || semver.Less(semver.MustParse(old), v) {
				directs[x.Name] = v.String()
			}
		}
	}
	p.AIRules = airules.Build(directs, nodeVer)
	p.Errors = append(p.Errors, errs...)
	p.Hygiene = project.Hygiene(abs, root, lr.Manager, lr.Kind, mismatch, opt.CooldownDays)
	p.Docker, p.DockerFiles = docker.Scan(abs, root)
	p.Images = images.ResolveOS(ctx, d.F, docker.Stack(abs, root), 20)
	refs := docker.ImageRefs(abs, root)
	imgs, missed := images.Check(ctx, d.F, refs, opt.Now)
	p.Docker = append(p.Docker, imgs...)
	p.MarkUnchecked(report.AreaDocker, missed...)
	docker.SortIssues(p.Docker)
	p.Server, p.ServerFiles = webserver.Scan(abs, root)
	srv, missed := webserver.Versions(ctx, d.F, refs, opt.Now)
	p.Server = append(p.Server, srv...)
	p.MarkUnchecked(report.AreaServer, missed...)
	docker.SortIssues(p.Server)
	docker.TagEnv(abs, p.Docker)
	docker.TagEnv(abs, p.Server)
	tidyNames(p.Docker)
	tidyNames(p.Server)
	setKeys(abs, root, &p)
	for _, f := range append(append([]string(nil), p.DockerFiles...), p.ServerFiles...) {
		if e, _ := docker.EnvOfFile(f); e != "" {
			if p.FileEnv == nil {
				p.FileEnv = map[string]string{}
			}
			p.FileEnv[f] = e
		}
	}
	p.Summary = Summarize(p.Findings)
	sort.SliceStable(p.Errors, func(i, j int) bool { return p.Errors[i] < p.Errors[j] })
	return p
}

// tidyNames marks service names that are more than a name (see report.Name) and
// keeps every sentence on one line, whatever a rule has put into it.
func tidyNames(is []report.DockerIssue) {
	line := func(s *string) {
		if strings.ContainsFunc(*s, unicode.IsControl) {
			*s = strings.Join(strings.FieldsFunc(*s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
		}
	}
	for i := range is {
		d := &is[i]
		d.Service = report.Name(d.Service)
		for _, s := range []*string{&d.Title.Az, &d.Title.En, &d.Detail.Az, &d.Detail.En} {
			line(s)
		}
	}
}

// Summarize counts findings per group.
func Summarize(fs []report.Finding) report.Summary { return report.Summarize(fs) }
