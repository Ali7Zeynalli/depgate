package sources

import (
	"reflect"
	"testing"
)

// NginxPage is a trimmed copy of the structure of nginx.org/en/security_advisories.html.
const NginxPage = `<html><body><div id="content"><h2>nginx security advisories</h2>
<p>All nginx security issues should be reported to ...</p>
<ul>
<li><p>Buffer overflow when using map and regex<br>Severity: <b>major</b><br><a href="https://my.f5.com/manage/s/article/K000162097">Advisory</a><br><a href="https://www.cve.org/CVERecord?id=CVE-2026-42533">CVE-2026-42533</a><br>Not vulnerable: 1.31.3+, 1.30.4+<br>Vulnerable: 0.9.6-1.31.2<br>The patch &nbsp;<a href="/download/patch.2026.map.txt">pgp</a></p></li>
<li><p>Memory disclosure when using ngx_http_slice_module<br>Severity: medium<br><a href="https://my.f5.com/manage/s/article/K000162100">Advisory</a><br><a href="https://www.cve.org/CVERecord?id=CVE-2026-60005">CVE-2026-60005</a><br>Not vulnerable: 1.31.3+, 1.30.4+<br>Vulnerable: 1.15.8-1.31.2</p></li>
<li><p>Request smuggling in HTTP/3<br>Severity: low<br><a href="https://example.test/adv3">Advisory</a><br><a href="https://www.cve.org/CVERecord?id=CVE-2024-0001">CVE-2024-0001</a><br>Not vulnerable: 1.25.4+<br>Vulnerable: 1.25.0-1.25.3</p></li>
</ul></div></body></html>`

// nginxPageNow has the structure the page has since nginx.org dropped the
// "Severity:" lines (seen 2026-12-31), with every kind of entry it holds.
const nginxPageNow = `<html><body><div id="menu"><ul><li><a href="/en/">about</a></li><li><a href="/en/download.html">download</a></li></ul></div>
<div id="content"><h2>nginx security advisories</h2>
<p>Patches are signed using one of the <a href="pgp_keys.html">PGP public keys</a>.</p>
<ul>
<li><p>Use-after-free when discarding request body<br><a href="https://my.f5.com/manage/s/article/K000163952">Advisory</a><br><a href="https://www.cve.org/CVERecord?id=CVE-2026-137663">CVE-2026-137663</a><br>Not vulnerable: 1.31.11+, 1.30.9+<br>Vulnerable: 0.8.21-1.31.10</p></li>
<li><p>Memory corruption in the ngx_http_mp4_module<br><a href="https://my.f5.com/manage/s/article/K01112063">Advisory</a><br><a href="#">CVE-2022-41741</a><br>Not vulnerable: 1.23.2+, 1.22.1+<br>Vulnerable: 1.1.3-1.23.1, 1.0.7-1.0.15<br><a href="/download/patch.2022.mp4.txt">The patch</a>&nbsp;&nbsp;<a href="/download/patch.2022.mp4.txt.asc">pgp</a></p></li>
<li><p>SPDY memory corruption<br><a href="https://mailman.nginx.org/spdy.html">Advisory</a><br><a href="#">CVE-2014-0088</a><br>Not vulnerable: 1.5.11+<br>Vulnerable: 1.5.10<br><a href="/download/patch.2014.spdy.txt">The patch</a>&nbsp;&nbsp;<a href="#">pgp</a></p></li>
<li><p>Vulnerabilities with Windows file default stream<br><a href="#">CVE-2010-2263</a><br>Not vulnerable: 0.8.40+, 0.7.66+<br>Vulnerable: nginx/Windows 0.7.52-0.8.39</p></li>
<li><p>An error log data are not sanitized<br><a href="#">CVE-2009-4487</a><br>Not vulnerable: none<br>Vulnerable: all</p></li>
<li><p>The renegotiation vulnerability in SSL protocol<br><a href="#">VU#120541</a>&nbsp;&nbsp;<a href="#">CVE-2009-3555</a><br>Not vulnerable: 0.8.23+, 0.7.64+<br>Vulnerable: 0.1.0-0.8.22<br><a href="/download/patch.cve-2009-3555.txt">The patch</a>&nbsp;&nbsp;<a href="#">pgp</a></p></li>
<li><p>Directory traversal vulnerability<br><a href="https://example.test/last">Advisory</a><br><a href="#">CVE-2009-3898</a><br>Not vulnerable: 0.8.17+, 0.7.63+<br>Vulnerable: 0.1.0-0.8.16</p></li>
</ul></div></body></html>`

func TestParseNginxAdvisoriesWithoutSeverity(t *testing.T) {
	want := []NginxAdvisory{
		{Title: "Use-after-free when discarding request body", CVEs: []string{"CVE-2026-137663"}, Link: "https://my.f5.com/manage/s/article/K000163952",
			Vuln: [][2]string{{"0.8.21", "1.31.10"}}, Safe: []string{"1.31.11", "1.30.9"}},
		{Title: "Memory corruption in the ngx_http_mp4_module", CVEs: []string{"CVE-2022-41741"}, Link: "https://my.f5.com/manage/s/article/K01112063",
			Vuln: [][2]string{{"1.1.3", "1.23.1"}, {"1.0.7", "1.0.15"}}, Safe: []string{"1.23.2", "1.22.1"}},
		{Title: "SPDY memory corruption", CVEs: []string{"CVE-2014-0088"}, Link: "https://mailman.nginx.org/spdy.html",
			Vuln: [][2]string{{"1.5.10", "1.5.10"}}, Safe: []string{"1.5.11"}},
		// "nginx/Windows …" and "all" name no version range of the Linux builds: left out.
		{Title: "The renegotiation vulnerability in SSL protocol", CVEs: []string{"CVE-2009-3555"},
			Vuln: [][2]string{{"0.1.0", "0.8.22"}}, Safe: []string{"0.8.23", "0.7.64"}},
		{Title: "Directory traversal vulnerability", CVEs: []string{"CVE-2009-3898"}, Link: "https://example.test/last",
			Vuln: [][2]string{{"0.1.0", "0.8.16"}}, Safe: []string{"0.8.17", "0.7.63"}},
	}
	got := ParseNginxAdvisories(nginxPageNow)
	if len(got) != len(want) {
		t.Fatalf("got %d advisories, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("advisory %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}
	if f := NginxFix(got, "1.30.4"); f != "1.30.9" {
		t.Errorf("fix for 1.30.4 = %q, want 1.30.9", f)
	}
}

// The page changed once by dropping a line; a line it may add must not hide an entry.
func TestParseNginxAdvisoriesSkipsUnknownLines(t *testing.T) {
	got := ParseNginxAdvisories(`<ul><li><p>Demo issue<br>CVSS: 8.1<br>Reported by: someone<br><a href="https://example.test/a">Advisory</a><br><a href="#">CVE-2026-0001</a><br>Not vulnerable: 1.31.3+<br>Vulnerable: 1.3.0-1.31.2</p></li></ul>`)
	if len(got) != 1 || got[0].Title != "Demo issue" || len(got[0].CVEs) != 1 || got[0].Link != "https://example.test/a" {
		t.Fatalf("got %+v", got)
	}
}

func TestParseNginxAdvisories(t *testing.T) {
	as := ParseNginxAdvisories(NginxPage)
	if len(as) != 3 {
		t.Fatalf("got %d advisories: %+v", len(as), as)
	}
	a := as[0]
	if a.Title != "Buffer overflow when using map and regex" || a.Severity != "major" || len(a.CVEs) != 1 || a.CVEs[0] != "CVE-2026-42533" ||
		a.Link != "https://my.f5.com/manage/s/article/K000162097" || len(a.Safe) != 2 || len(a.Vuln) != 1 || a.Vuln[0] != [2]string{"0.9.6", "1.31.2"} {
		t.Fatalf("bad first advisory: %+v", a)
	}
	if as[2].Link != "https://example.test/adv3" {
		t.Fatalf("links out of order: %+v", as[2])
	}
	cases := map[string]bool{"1.25.3": true, "1.30.3": true, "1.30.4": false, "1.30.9": false, "1.31.2": true, "1.31.3": false, "1.32.0": false, "0.9.5": false, "1.29.8": true}
	for v, want := range cases {
		if got := a.Affects(v); got != want {
			t.Errorf("Affects(%s) = %v, want %v", v, got, want)
		}
	}
	if f := NginxFix(as, "1.25.3"); f != "1.30.4" {
		t.Errorf("fix for 1.25.3 = %q, want 1.30.4", f)
	}
	if f := NginxFix(as, "1.31.0"); f != "1.31.3" {
		t.Errorf("fix for 1.31.0 = %q, want 1.31.3", f)
	}
}
