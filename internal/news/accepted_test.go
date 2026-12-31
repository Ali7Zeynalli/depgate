package news

import (
	"context"
	"testing"
	"time"

	"github.com/Ali7Zeynalli/depgate/internal/i18n"
	"github.com/Ali7Zeynalli/depgate/internal/report"
	"github.com/Ali7Zeynalli/depgate/internal/sources/sourcestest"
)

// What the user accepted is no news about their images.
func TestAcceptedImageIsNoNews(t *testing.T) {
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	is := func(file string, a *report.Accepted) report.DockerIssue {
		return report.DockerIssue{File: file, Line: 1, Rule: "image-eol", Severity: "high", Title: i18n.F("%s bitib", "%s is out of support", file), Accepted: a}
	}
	p := &report.Project{Name: "a", Dir: "/a", Docker: []report.DockerIssue{is("open.Dockerfile", nil), is("accepted.Dockerfile", &report.Accepted{Reason: "x"})}}
	n := map[string]bool{}
	for _, it := range Build(context.Background(), sourcestest.New(now), []*report.Project{p}, Options{Now: now}).Items {
		n[it.ID] = true
	}
	if !n["img:image-eol:open.Dockerfile is out of support"] || n["img:image-eol:accepted.Dockerfile is out of support"] {
		t.Fatalf("news %v", n)
	}
}
