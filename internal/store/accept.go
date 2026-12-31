package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Ali7Zeynalli/depgate/internal/report"
)

// Acceptance is a risk the user accepted for one finding of one project, until a date.
// The finding key contains the version (packages, Node.js) or the statement of the
// file (Docker, web server), so it ends by itself when that changes. For a package
// it also ends with an advisory that was not known then (see covers).
type Acceptance struct {
	Dir  string `json:"dir"`
	File string `json:"-"` // from a depgate-accept.json
	Key  string `json:"key"`
	Pkg  string `json:"pkg,omitempty"`
	// Vulns are the advisories of a package the user knew when accepting, by id
	// and alias. Acceptances made up to 0.24.0 have none; see covers.
	Vulns  []string  `json:"vulns,omitempty"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
	Until  time.Time `json:"until"`
}

var (
	ErrNoReason = errors.New("a reason is required")
	ErrMalware  = errors.New("malware cannot be accepted")
	ErrNewVuln  = errors.New("the package has a vulnerability that was not shown when accepting")
)

func (s *Store) acceptPath() string { return filepath.Join(s.Dir, "accepted.json") }

func (s *Store) acceptances() []Acceptance {
	var as []Acceptance
	if b, err := os.ReadFile(s.acceptPath()); err == nil {
		_ = json.Unmarshal(b, &as)
	}
	return as
}

// Acceptances returns the accepted risks of the projects under dir ("" = all).
func (s *Store) Acceptances(dir string) []Acceptance {
	s.amu.Lock()
	defer s.amu.Unlock()
	var out []Acceptance
	for _, a := range s.acceptances() {
		if dir == "" || Within(a.Dir, dir) {
			out = append(out, a)
		}
	}
	return out
}

// Accept records that the user accepts the finding key in dirs until until.
// seen are the advisories (ids or aliases) of a package that the user was shown;
// ErrNewVuln, and nothing is accepted, when the last scan has another one.
func (s *Store) Accept(dirs []string, key, reason string, until time.Time, seen ...string) error {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return ErrNoReason
	}
	if strings.HasPrefix(key, "malware:") {
		return ErrMalware
	}
	if len(reason) > 500 {
		reason = reason[:500]
	}
	s.amu.Lock()
	defer s.amu.Unlock()
	as := s.acceptances()
	now := time.Now().UTC()
	for _, d := range dirs {
		d = filepath.Clean(d)
		pkg, vulns := "", []string(nil)
		if r := s.rawReport(d); r != nil {
			found := false
			for _, f := range r.Findings {
				if f.Key == key {
					if f.Kind == "malware" {
						return ErrMalware
					}
					if len(seen) > 0 && !(Acceptance{Vulns: seen}).covers(f.Advisories) {
						return ErrNewVuln
					}
					found, pkg, vulns = true, f.Pkg, advisoryIDs(f.Advisories)
				}
			}
			if !found {
				pkg, found = nameOf(r, key)
			}
			if !found {
				continue
			}
		}
		as = drop(as, d, key)
		as = append(as, Acceptance{Dir: d, Key: key, Pkg: pkg, Vulns: vulns, Reason: reason, At: now, Until: until.UTC()})
	}
	return s.saveAcceptances(as)
}

// nameOf says in a few words which finding outside the packages has key.
func nameOf(p *report.Project, key string) (string, bool) {
	for _, r := range p.Risks() {
		if r.Key == key {
			return r.Where, true
		}
	}
	return "", false
}

// Unaccept removes the acceptance of key in dirs.
func (s *Store) Unaccept(dirs []string, key string) error {
	s.amu.Lock()
	defer s.amu.Unlock()
	as := s.acceptances()
	for _, d := range dirs {
		as = drop(as, filepath.Clean(d), key)
	}
	return s.saveAcceptances(as)
}

func drop(as []Acceptance, dir, key string) []Acceptance {
	out := as[:0]
	for _, a := range as {
		if a.Dir != dir || a.Key != key {
			out = append(out, a)
		}
	}
	return out
}

func (s *Store) saveAcceptances(as []Acceptance) error {
	// expired more than a year ago: nobody needs them any more
	keep := []Acceptance{}
	for _, a := range as {
		if time.Since(a.Until) < 365*24*time.Hour {
			keep = append(keep, a)
		}
	}
	b, err := json.MarshalIndent(keep, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(s.acceptPath(), b)
}

// applyAccepted moves accepted package findings into GroupAccepted and marks the
// accepted Docker, web server, Node.js and setup findings (and back when an
// acceptance was removed or has ended), then recounts the summary. Idempotent.
// Acceptances come from this computer (accepted.json) and from a
// depgate-accept.json in the project or a parent folder.
func (s *Store) applyAccepted(p *report.Project) {
	if p == nil {
		return
	}
	s.amu.Lock()
	as := s.acceptances()
	s.amu.Unlock()
	ApplyAcceptances(p, append(FileAcceptances(p.Dir), as...))
}

// advisoryIDs lists the ids and aliases of as, each once.
func advisoryIDs(as []report.Adv) []string {
	var ids []string
	for _, a := range as {
		for _, id := range append([]string{a.ID}, a.Aliases...) {
			if id != "" && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// covers says whether the user knew every advisory of as when accepting. An
// acceptance without a list (made up to 0.24.0, or written by hand) ends with an
// advisory published after it; without a date to compare it stays in force.
func (a Acceptance) covers(as []report.Adv) bool {
	for _, adv := range as {
		if len(a.Vulns) > 0 {
			if !slices.ContainsFunc(advisoryIDs([]report.Adv{adv}), func(id string) bool { return slices.Contains(a.Vulns, id) }) {
				return false
			}
			continue
		}
		if t, err := time.Parse(time.RFC3339, adv.Published); err == nil && !a.At.IsZero() && t.After(a.At) {
			return false
		}
	}
	return true
}

// ApplyAcceptances applies the acceptances made for p.Dir (of those that cover
// the finding, later entries win).
func ApplyAcceptances(p *report.Project, as []Acceptance) {
	now := time.Now()
	by := map[string][]Acceptance{}
	for _, a := range as {
		if a.Dir == filepath.Clean(p.Dir) && now.Before(a.Until) {
			by[a.Key] = append(by[a.Key], a)
		}
	}
	find := func(key string, advisories []report.Adv) (Acceptance, bool) {
		for _, a := range slices.Backward(by[key]) {
			if a.covers(advisories) {
				return a, true
			}
		}
		return Acceptance{}, false
	}
	changed := false
	for i := range p.Findings {
		f := &p.Findings[i]
		if f.Accepted != nil {
			f.Group, f.Accepted, changed = f.Accepted.Group, nil, true
		}
		if a, ok := find(f.Key, f.Advisories); ok && f.Kind != "malware" {
			f.Accepted = &report.Accepted{Reason: a.Reason, At: a.At, Until: a.Until, Group: f.Group, File: a.File}
			f.Group, changed = report.GroupAccepted, true
		}
	}
	if changed {
		p.Summary = report.Summarize(p.Findings)
	}
	for _, r := range p.Risks() {
		*r.Accepted = nil
		if a, ok := find(r.Key, nil); ok && r.Key != "" {
			*r.Accepted = &report.Accepted{Reason: a.Reason, At: a.At, Until: a.Until, File: a.File}
		}
	}
}

// LocalAcceptances reads the acceptances saved on this computer without
// creating anything (for one-shot runs such as --ci).
func LocalAcceptances(dataDir string) []Acceptance {
	var as []Acceptance
	if b, err := os.ReadFile(filepath.Join(dataDir, "accepted.json")); err == nil {
		_ = json.Unmarshal(b, &as)
	}
	return as
}
