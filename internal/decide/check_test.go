package decide

import (
	"context"
	"strings"
	"testing"

	"github.com/Ali7Zeynalli/depgate/internal/lockfile"
	"github.com/Ali7Zeynalli/depgate/internal/sources"
	"github.com/Ali7Zeynalli/depgate/internal/sources/sourcestest"
)

func checkWith(t *testing.T, f sources.Fetcher, name, version string) *PackageCheck {
	t.Helper()
	pc, err := CheckPackage(context.Background(), NewData(f), name, version, CheckInput{}, Options{CooldownDays: 3, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return pc
}

// "Is it safe?" cannot be answered with yes when a source did not answer.
func TestCheckPackageSourceSilent(t *testing.T) {
	f := newFake()
	f.versions["left-pad"] = old("1.2.0", "1.3.0")
	f.versions["bad"] = old("1.0.0", "1.0.1")
	f.vuln("GHSA-bad", "bad", "CRITICAL", "0", "1.0.1")

	if pc := checkWith(t, f, "left-pad", "1.3.0"); pc.Verdict != "ok" || pc.Suggest != "1.3.0" {
		t.Fatalf("every source answers: %+v", pc)
	}
	for name, part := range map[string]string{
		"OSV": "api.osv.dev", "npm advisories": "/security/advisories/bulk", "npm registry": "registry.npmjs.org/left-pad/1.3.0",
	} {
		pc := checkWith(t, sourcestest.Down(f, part), "left-pad", "1.3.0")
		if pc.Verdict != "unknown" || pc.Suggest != "" {
			t.Errorf("%s down: verdict %s, suggest %q", name, pc.Verdict, pc.Suggest)
		}
		all := strings.Join(pc.Reasons, " ")
		if !strings.Contains(all, name) || strings.Contains(all, "No known vulnerabilities") {
			t.Errorf("%s down: reasons %v", name, pc.Reasons)
		}
	}
	// OSV names an advisory it then cannot deliver
	if pc := checkWith(t, sourcestest.Down(f, "api.osv.dev/v1/vulns/"), "bad", "1.0.0"); pc.Verdict != "unknown" || pc.Suggest != "" {
		t.Errorf("advisory not delivered: %+v", pc)
	}
}

// What one source knows still blocks; a version nobody could check is not "safer".
func TestCheckPackageKnownBadStaysBlocked(t *testing.T) {
	f := newFake()
	f.versions["bad"] = old("1.0.0", "1.0.1")
	f.vuln("GHSA-bad", "bad", "CRITICAL", "0", "1.0.1")
	if pc := checkWith(t, f, "bad", "1.0.0"); pc.Verdict != "block" || pc.Suggest != "1.0.1" {
		t.Fatalf("every source answers: %+v", pc)
	}
	pc := checkWith(t, sourcestest.Down(f, "/security/advisories/bulk"), "bad", "1.0.0")
	if pc.Verdict != "block" || pc.Suggest != "" || len(pc.NotChecked) == 0 {
		t.Fatalf("npm advisories down: %+v", pc)
	}
}

// "npm took this version down" is often the first sign of malware: when npm does
// not answer for a version, that was not checked and must be said.
func TestPackagesTakedownLookupFails(t *testing.T) {
	f := newFake()
	f.versions["left-pad"], f.versions["is-odd"] = old("1.3.0"), old("3.0.1")
	in := Input{Lock: &lockfile.Result{Packages: []lockfile.Package{{Name: "left-pad", Version: "1.3.0", Direct: true}, {Name: "is-odd", Version: "3.0.1", Direct: true}}}}
	run := func(f sources.Fetcher) (errs, missed []string) {
		_, errs, missed = Packages(context.Background(), NewData(f), in, Options{CooldownDays: 3, Now: now})
		return errs, missed
	}
	if _, missed := run(f); len(missed) > 0 {
		t.Fatalf("every source answers, but not checked: %v", missed)
	}
	errs, missed := run(sourcestest.Down(f, "registry.npmjs.org/left-pad/"))
	if len(missed) != 1 || !strings.Contains(missed[0], "1 of 2") || !strings.Contains(missed[0], "npm") || !strings.Contains(missed[0], sourcestest.ErrDown.Error()) || len(errs) == 0 {
		t.Fatalf("npm does not answer for left-pad: errors %v, not checked %v", errs, missed)
	}
}
