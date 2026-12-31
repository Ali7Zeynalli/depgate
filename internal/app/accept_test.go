package app

import (
	"errors"
	"strings"
	"testing"

	"github.com/Ali7Zeynalli/depgate/internal/report"
	"github.com/Ali7Zeynalli/depgate/internal/store"
)

// The news about the user's images follow what the user accepts.
func TestAcceptedImageRefreshesTheNews(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := st.Add(store.Entry{Dir: dir}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveReport(&report.Project{Dir: dir, Docker: []report.DockerIssue{{Key: "docker:image-eol:high:Dockerfile#1", File: "Dockerfile"}},
		Findings: []report.Finding{{Key: "vuln:next@14.2.3", Kind: "vuln", Pkg: "next", Group: report.GroupNowEasy, Advisories: []report.Adv{{ID: "GHSA-a"}, {ID: "GHSA-b"}}}}}); err != nil {
		t.Fatal(err)
	}
	m := &Manager{Store: st, newsKick: make(chan struct{}, 1)}
	kicked := func() bool {
		select {
		case <-m.newsKick:
			return true
		default:
			return false
		}
	}
	dirs := []string{dir}
	if err := m.Accept(dirs, "docker:image-eol:high:Dockerfile#1", "internal", 30); err != nil {
		t.Fatal(err)
	}
	if st.Report(dir).Docker[0].Accepted == nil || !kicked() {
		t.Fatal("accepted, but the news still show it")
	}
	if err := m.Unaccept(dirs, "docker:image-eol:high:Dockerfile#1"); err != nil || !kicked() {
		t.Fatal("undone, but the news do not show it", err)
	}
	// one vulnerability came after the page was drawn: the user is told, in both languages
	var e *Error
	if err := m.Accept(dirs, "vuln:next@14.2.3", "internal", 30, "GHSA-a"); !errors.As(err, &e) || e.T.Az == "" || !strings.Contains(e.T.En, "new vulnerability") {
		t.Fatal("GHSA-b was not seen", err)
	}
	if err := m.Accept(dirs, "vuln:next@14.2.3", "internal", 30, "GHSA-a", "GHSA-b"); err != nil || kicked() {
		t.Fatal("packages are not in this news", err)
	}
}
