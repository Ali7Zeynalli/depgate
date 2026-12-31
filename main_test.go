package main

import (
	"strings"
	"testing"
	"time"

	"github.com/Ali7Zeynalli/depgate/internal/i18n"
	"github.com/Ali7Zeynalli/depgate/internal/report"
)

func TestExitCodeSkipsAcceptedRisks(t *testing.T) {
	c := config{ci: true, failOn: "high"}
	rep := &report.Report{Projects: []report.Project{{Findings: []report.Finding{
		{Kind: "vuln", Severity: "critical", Group: report.GroupAccepted, Accepted: &report.Accepted{Reason: "x"}},
		{Kind: "vuln", Severity: "moderate", Group: report.GroupNowEasy},
	}}}}
	if exitCode(rep, c) != 0 {
		t.Fatal("an accepted risk must not fail CI")
	}
	rep.Projects[0].Findings = append(rep.Projects[0].Findings, report.Finding{Kind: "vuln", Severity: "high", Group: report.GroupNowEasy})
	if exitCode(rep, c) != 1 {
		t.Fatal("a high vulnerability must fail CI")
	}
	if v := version; v == "" {
		t.Fatal("version not set from the VERSION file")
	}
}

// The summary of a one-shot run names every accepted risk and does not ask to fix it.
func TestSummaryNamesAcceptedRisks(t *testing.T) {
	yes := &report.Accepted{Reason: "internal only", Until: time.Date(2027, 3, 31, 0, 0, 0, 0, time.UTC)}
	p := report.Project{Name: "x", Dir: "/x",
		Docker:  []report.DockerIssue{{File: "Dockerfile", Line: 3, Rule: "r", Severity: "high", Title: i18n.F("root işləyir", "runs as root"), Accepted: yes}},
		Hygiene: []report.Check{{ID: "cooldown", File: ".npmrc", Title: i18n.F("gözləmə", "cooldown"), Accepted: yes}},
		Node:    &report.Node{Version: "20.0.0", Need: report.NeedNow, Why: []i18n.T{i18n.F("dəstək bitib", "end of life")}}}
	run := func() string {
		var b strings.Builder
		printSummary(&b, &report.Report{Projects: []report.Project{p}})
		return b.String()
	}
	if s := run(); !strings.Contains(s, "~ Dockerfile:3") || !strings.Contains(s, "~ .npmrc cooldown — not met") || !strings.Contains(s, "2027-03-31") || !strings.Contains(s, "internal only") || !strings.Contains(s, "- Node: ") {
		t.Fatalf("summary:\n%s", s)
	}
	p.Node.Accepted = yes
	if s := run(); strings.Contains(s, "- Node: ") || !strings.Contains(s, "~ Node.js 20.0.0") {
		t.Fatalf("an accepted Node.js version is not a task:\n%s", s)
	}
}
