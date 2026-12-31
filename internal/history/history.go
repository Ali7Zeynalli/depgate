// Package history keeps a short record of every scan and of what AI agents
// did over MCP, so the UI can show what changed between two scans and why.
//
// Layout under the data directory:
//
//	history/<key>.jsonl   one line per scan of a project (newest last)
//	activity.jsonl        one line per MCP tool call, all projects
//
// Everything stays on the computer. Old entries are dropped automatically.
package history

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Ali7Zeynalli/depgate/internal/report"
)

const (
	keepScans    = 200
	keepDays     = 90
	keepActivity = 500
)

// Item is one finding as remembered for comparison.
type Item struct {
	Key    string `json:"k"`
	Pkg    string `json:"p"`
	Ver    string `json:"v,omitempty"`
	Kind   string `json:"t"` // vuln | malware | removed | update | deprecated | docker | server
	Group  string `json:"g,omitempty"`
	Sev    string `json:"s,omitempty"`
	Target string `json:"to,omitempty"`
	Title  string `json:"n,omitempty"`
}

// Scan is the compact record of one scan.
type Scan struct {
	At       time.Time      `json:"at"`
	By       string         `json:"by"`              // ui | mcp | cli | ci
	Agent    string         `json:"agent,omitempty"` // MCP client, e.g. "claude-code 2.1.4"
	Lock     string         `json:"lock,omitempty"`  // fingerprint of the lockfile
	Packages int            `json:"packages"`
	Summary  report.Summary `json:"sum"`
	Docker   int            `json:"docker"` // without the accepted ones
	Server   int            `json:"server"`
	Node     string         `json:"node,omitempty"`
	NodeNeed string         `json:"nodeNeed,omitempty"` // "accepted" when the user accepted the risk
	Items    []Item         `json:"items"`
	Pkgs     *PkgDiff       `json:"pkgs,omitempty"` // package versions that changed since the scan before
	// Unchecked are the areas this scan could not check. What the scan before
	// found there stays in Items: nobody saw it fixed.
	Unchecked []string `json:"unchecked,omitempty"`

	vers []report.Version // this scan's packages, to compare with the next one
}

// PkgChange is one package whose installed version changed between two scans.
type PkgChange struct {
	Name   string `json:"n"`
	Kind   string `json:"k"` // up | down | add | remove
	From   string `json:"f,omitempty"`
	To     string `json:"t,omitempty"`
	Direct bool   `json:"d,omitempty"`
	Dev    bool   `json:"dev,omitempty"`
}

// PkgDiff lists the version changes of one scan; More counts the ones left out.
type PkgDiff struct {
	Changes []PkgChange `json:"c"`
	More    int         `json:"more,omitempty"`
}

// Diff is what changed from one scan to the next.
type Diff struct {
	New         []Item `json:"new"`
	Fixed       []Item `json:"fixed"`
	Changed     []Item `json:"changed"`
	LockChanged bool   `json:"lockChanged"`
	First       bool   `json:"first,omitempty"` // no earlier scan to compare with
}

// Event is one thing an AI agent did over MCP.
type Event struct {
	At      time.Time `json:"at"`
	Agent   string    `json:"agent"`
	Via     string    `json:"via"` // http | stdio
	Project string    `json:"project,omitempty"`
	Tool    string    `json:"tool"`
	Target  string    `json:"target,omitempty"`  // e.g. lodahs@1.0.0
	Verdict string    `json:"verdict,omitempty"` // ok | caution | block | unknown (check_package)
	Note    string    `json:"note,omitempty"`
	Error   bool      `json:"error,omitempty"`
}

// FromProject makes the record of a scan. lock is the lockfile fingerprint ("" if none).
func FromProject(p *report.Project, by, agent, lock string) Scan {
	s := Scan{At: p.ScannedAt, By: by, Agent: agent, Lock: lock, Packages: p.Packages, Summary: p.Summary, Docker: len(report.OpenIssues(p.Docker)), Server: len(report.OpenIssues(p.Server)), vers: p.Versions}
	if s.At.IsZero() {
		s.At = time.Now().UTC()
	}
	if p.Node != nil {
		s.Node, s.NodeNeed = p.Node.Version, string(p.Node.Need)
		if p.Node.Accepted != nil {
			s.NodeNeed = string(report.GroupAccepted)
		}
	}
	for _, u := range p.Unchecked {
		s.Unchecked = append(s.Unchecked, u.Area)
	}
	for _, f := range p.Findings {
		if f.Group == report.GroupOK || f.Group == report.GroupOptional && f.Kind == "update" {
			continue // plain "newer version available" churns daily; not worth a history line
		}
		s.Items = append(s.Items, Item{Key: f.Kind + ":" + f.Pkg + "@" + f.Current, Pkg: f.Pkg, Ver: f.Current, Kind: f.Kind,
			Group: string(f.Group), Sev: f.Severity, Target: f.Target, Title: clip(f.Title, 120)})
	}
	for kind, is := range map[string][]report.DockerIssue{"docker": p.Docker, "server": p.Server} {
		key := func(d report.DockerIssue) string { return kind + ":" + d.Rule + ":" + d.File + ":" + d.Service }
		// a key can stand for the same problem on several lines: it is accepted
		// when all of them are
		open := map[string]bool{}
		for _, d := range report.OpenIssues(is) {
			open[key(d)] = true
		}
		for _, d := range is {
			it := Item{Key: key(d), Pkg: d.File, Kind: kind, Sev: d.Severity, Title: clip(d.Title.En, 120)}
			if !open[it.Key] {
				it.Group = string(report.GroupAccepted)
			}
			s.Items = append(s.Items, it)
		}
	}
	sort.Slice(s.Items, func(i, j int) bool { return s.Items[i].Key < s.Items[j].Key })
	return s
}

// areaOf is the area of the project an item was found in.
func areaOf(it Item) string {
	if it.Kind == report.AreaDocker || it.Kind == report.AreaServer {
		return it.Kind
	}
	return report.AreaPackages
}

// finding is the part of a package finding the counters need.
func (it Item) finding() report.Finding {
	return report.Finding{Kind: it.Kind, Group: report.Group(it.Group), Severity: it.Sev}
}

// keepOpen carries what prev found in the areas s could not check over to s:
// nobody saw it fixed. The next scan that can check decides.
func (s *Scan) keepOpen(prev *Scan) {
	unchecked := func(area string) bool { return slices.Contains(s.Unchecked, area) }
	have := map[string]bool{}
	for _, it := range s.Items {
		have[it.Key] = true
	}
	kept := map[string]bool{} // package versions carried over
	var carry []Item
	for _, it := range prev.Items {
		area := areaOf(it)
		if have[it.Key] || !unchecked(area) {
			continue
		}
		carry = append(carry, it)
		accepted := it.Group == string(report.GroupAccepted)
		switch area {
		case report.AreaDocker:
			if !accepted {
				s.Docker++
			}
		case report.AreaServer:
			if !accepted {
				s.Server++
			}
		default:
			kept[it.Pkg+"@"+it.Ver] = true
			s.Summary.Count(it.finding(), 1)
		}
	}
	// without the vulnerability databases a vulnerable package only looks
	// outdated; that is the same problem, not a new one
	s.Items = slices.DeleteFunc(s.Items, func(it Item) bool {
		same := areaOf(it) == report.AreaPackages && kept[it.Pkg+"@"+it.Ver]
		if same {
			s.Summary.Count(it.finding(), -1)
		}
		return same
	})
	s.Items = append(s.Items, carry...)
	sort.Slice(s.Items, func(i, j int) bool { return s.Items[i].Key < s.Items[j].Key })
	if unchecked(report.AreaNode) && (s.Node == "" || s.Node == prev.Node) {
		s.Node, s.NodeNeed = prev.Node, prev.NodeNeed
	}
}

// Compare tells what changed from prev to cur (prev nil: first scan).
func Compare(prev, cur *Scan) Diff {
	d := Diff{New: []Item{}, Fixed: []Item{}, Changed: []Item{}}
	if prev == nil {
		d.First = true
		return d
	}
	d.LockChanged = prev.Lock != "" && cur.Lock != "" && prev.Lock != cur.Lock
	old := map[string]Item{}
	for _, it := range prev.Items {
		old[it.Key] = it
	}
	seen := map[string]bool{}
	for _, it := range cur.Items {
		seen[it.Key] = true
		o, ok := old[it.Key]
		switch {
		case !ok:
			d.New = append(d.New, it)
		case o.Sev != it.Sev || o.Target != it.Target || o.Group != it.Group:
			d.Changed = append(d.Changed, it)
		}
	}
	for _, it := range prev.Items {
		if !seen[it.Key] {
			d.Fixed = append(d.Fixed, it)
		}
	}
	return d
}

// Same reports whether a diff found nothing to show.
func (d Diff) Same() bool {
	return !d.First && len(d.New)+len(d.Fixed)+len(d.Changed) == 0
}

// Log stores scans and agent events in the data directory.
type Log struct {
	Dir string
	mu  sync.Mutex
}

func (l *Log) versPath(project string) string {
	return strings.TrimSuffix(l.scanPath(project), ".jsonl") + ".pkgs.json"
}

func (l *Log) scanPath(project string) string {
	h := sha256.Sum256([]byte(filepath.Clean(project)))
	return filepath.Join(l.Dir, "history", hex.EncodeToString(h[:])[:24]+".jsonl")
}

// AddScan appends a scan of project and trims old ones.
func (l *Log) AddScan(project string, s Scan) error {
	if l == nil || l.Dir == "" {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.scanPath(project)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if s.vers != nil {
		// only the newest package list is kept; each scan stores what changed
		vp := l.versPath(project)
		if b, err := os.ReadFile(vp); err == nil {
			var old []report.Version
			if json.Unmarshal(b, &old) == nil {
				s.Pkgs = DiffVersions(old, s.vers)
			}
		}
		if b, err := json.Marshal(s.vers); err == nil {
			_ = os.WriteFile(vp+".tmp", b, 0o600)
			_ = os.Rename(vp+".tmp", vp)
		}
	}
	if len(s.Unchecked) > 0 {
		if old := readLines[Scan](p); len(old) > 0 {
			s.keepOpen(&old[len(old)-1])
		}
	}
	if err := appendLine(p, s); err != nil {
		return err
	}
	scans := readLines[Scan](p)
	if len(scans) > keepScans+20 || len(scans) > 0 && time.Since(scans[0].At) > keepDays*24*time.Hour {
		cut := time.Now().Add(-keepDays * 24 * time.Hour)
		var keep []Scan
		for _, x := range scans {
			if x.At.After(cut) {
				keep = append(keep, x)
			}
		}
		if len(keep) > keepScans {
			keep = keep[len(keep)-keepScans:]
		}
		return rewrite(p, keep)
	}
	return nil
}

// Scans returns the scans of project, newest first.
func (l *Log) Scans(project string) []Scan {
	if l == nil || l.Dir == "" {
		return nil
	}
	s := readLines[Scan](l.scanPath(project))
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
	return s
}

// Forget removes the history of a project.
func (l *Log) Forget(project string) {
	if l == nil || l.Dir == "" {
		return
	}
	_ = os.Remove(l.scanPath(project))
	_ = os.Remove(l.versPath(project))
}

// AddEvent appends an agent event and keeps the last few hundred.
func (l *Log) AddEvent(e Event) error {
	if l == nil || l.Dir == "" {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	p := filepath.Join(l.Dir, "activity.jsonl")
	if err := appendLine(p, e); err != nil {
		return err
	}
	if st, err := os.Stat(p); err == nil && st.Size() > 400<<10 {
		es := readLines[Event](p)
		if len(es) > keepActivity {
			es = es[len(es)-keepActivity:]
		}
		return rewrite(p, es)
	}
	return nil
}

// Events returns agent events under dir ("" = all), newest first, at most n.
func (l *Log) Events(dir string, n int) []Event {
	if l == nil || l.Dir == "" {
		return nil
	}
	all := readLines[Event](filepath.Join(l.Dir, "activity.jsonl"))
	var out []Event
	for i := len(all) - 1; i >= 0 && len(out) < n; i-- {
		e := all[i]
		if dir != "" && !within(e.Project, dir) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// Clear deletes the history of the projects under dir and their agent events.
func (l *Log) Clear(dir string, projects []string) error {
	if l == nil || l.Dir == "" {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, p := range projects {
		_ = os.Remove(l.scanPath(p))
		_ = os.Remove(l.versPath(p))
	}
	l.clearWork(dir)
	p := filepath.Join(l.Dir, "activity.jsonl")
	var keep []Event
	for _, e := range readLines[Event](p) {
		if !within(e.Project, dir) {
			keep = append(keep, e)
		}
	}
	return rewrite(p, keep)
}

func within(p, dir string) bool {
	if p == "" || dir == "" {
		return false
	}
	p, dir = filepath.Clean(p), filepath.Clean(dir)
	return p == dir || strings.HasPrefix(p, dir+string(filepath.Separator))
}

// appendLine writes one JSON line; O_APPEND keeps lines from the UI server and
// an MCP stdio process from mixing.
func appendLine(p string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

func readLines[T any](p string) []T {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var out []T
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var v T
		if json.Unmarshal(sc.Bytes(), &v) == nil {
			out = append(out, v)
		}
	}
	return out
}

func rewrite[T any](p string, vs []T) error {
	var buf bytes.Buffer
	for _, v := range vs {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		buf.Write(append(b, '\n'))
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// LockFingerprint fingerprints the lockfile of a project (its own folder or a
// parent, for workspaces); "" when there is none.
func LockFingerprint(dir, name string) string {
	if name == "" {
		return ""
	}
	if filepath.IsAbs(name) {
		if b, err := os.ReadFile(name); err == nil {
			h := sha256.Sum256(b)
			return hex.EncodeToString(h[:])[:16]
		}
	}
	base := filepath.Base(name)
	for d, i := filepath.Clean(dir), 0; i < 6; d, i = filepath.Dir(d), i+1 {
		if b, err := os.ReadFile(filepath.Join(d, base)); err == nil {
			h := sha256.Sum256(b)
			return hex.EncodeToString(h[:])[:16]
		}
		if filepath.Dir(d) == d {
			break
		}
	}
	return ""
}

func clip(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
