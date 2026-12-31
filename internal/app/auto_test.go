package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Ali7Zeynalli/depgate/internal/report"
	"github.com/Ali7Zeynalli/depgate/internal/scan"
	"github.com/Ali7Zeynalli/depgate/internal/store"
)

func TestStaleDirsAndRescanSetting(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	root := t.TempDir()
	fresh, old, never := filepath.Join(root, "fresh"), filepath.Join(root, "old"), filepath.Join(root, "never")
	_, _ = st.Add(store.Entry{Dir: fresh}, store.Entry{Dir: old}, store.Entry{Dir: never})
	now := time.Now()
	_ = st.SaveReport(&report.Project{Dir: fresh, ScannedAt: now.Add(-time.Hour), Tool: scan.Options{}.Tool()})
	_ = st.SaveReport(&report.Project{Dir: old, ScannedAt: now.Add(-13 * time.Hour), Tool: scan.Options{}.Tool()})
	m := &Manager{Store: st, Rescan: 12}
	if got := m.staleDirs(now); len(got) != 2 || got[0] != never && got[1] != never {
		t.Fatalf("stale %v", got)
	}
	if err := m.SetRescanHours(7); err == nil {
		t.Fatal("7 is not offered")
	}
	if err := m.SetRescanHours(0); err != nil || m.RescanHours() != 0 || m.staleDirs(now) != nil {
		t.Fatal("off")
	}
	if err := m.SetRescanHours(48); err != nil || m.RescanHours() != 48 || len(m.staleDirs(now)) != 1 {
		t.Fatal("48h")
	}
}

func TestUpdateCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v0.10.0","html_url":"https://github.com/Ali7Zeynalli/depgate/releases/tag/v0.10.0"}`))
	}))
	defer srv.Close()
	old := LatestURL
	LatestURL = srv.URL
	defer func() { LatestURL = old }()
	for _, c := range []struct {
		ver  string
		want bool
	}{{"0.9.0", true}, {"0.10.0", false}, {"0.11.1", false}, {"dev", false}} {
		m := &Manager{Opt: scan.Options{Version: c.ver}}
		_ = m.checkUpdate(context.Background())
		if (m.update != nil) != c.want || c.want && m.update.Latest != "0.10.0" {
			t.Fatalf("%s: %+v", c.ver, m.update)
		}
	}
	m := &Manager{Opt: scan.Options{Version: "0.9.0", Offline: true}}
	if m.checkUpdate(context.Background()) == nil || m.update != nil {
		t.Fatal("offline must not check")
	}
}

// A scan that could not check everything is tried again soon, not after the whole
// interval; each failure doubles the wait so a broken lockfile is not scanned forever.
func TestIncompleteScanIsRetriedSoon(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	dir := filepath.Join(t.TempDir(), "app")
	_, _ = st.Add(store.Entry{Dir: dir})
	m := &Manager{Store: st, Rescan: 12}
	now := time.Now()
	scanned := func(at time.Time, complete bool) {
		p := &report.Project{Dir: dir, ScannedAt: at, Tool: m.Opt.Tool()}
		if !complete {
			p.MarkUnchecked(report.AreaPackages, "OSV: connection refused")
		}
		_ = st.SaveReport(p)
	}
	stale := func(after time.Duration) bool { return len(m.staleDirs(now.Add(after))) > 0 }

	scanned(now, false)
	if stale(14 * time.Minute) {
		t.Fatal("too soon")
	}
	if !stale(15 * time.Minute) {
		t.Fatal("the first retry is due after 15 minutes")
	}
	scanned(now, false) // the retry failed too
	if stale(29*time.Minute) || !stale(30*time.Minute) {
		t.Fatal("the second retry is due after 30 minutes")
	}
	for i := 0; i < 20; i++ {
		_ = stale(1000 * time.Hour)
	}
	if stale(11*time.Hour) || !stale(12*time.Hour) {
		t.Fatal("the wait never exceeds the chosen interval")
	}
	scanned(now, true)
	if stale(11 * time.Hour) {
		t.Fatal("a complete scan waits the normal interval")
	}
	scanned(now, false)
	if !stale(15 * time.Minute) {
		t.Fatal("after a complete scan the wait starts from 15 minutes again")
	}
	_ = m.SetRescanHours(0)
	if stale(1000 * time.Hour) {
		t.Fatal("automatic scans are off")
	}
}

// A report written by another DepGate version misses what this one checks.
func TestReportOfAnotherVersionIsStale(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	root, now := t.TempDir(), time.Now()
	m := &Manager{Store: st, Rescan: 12, Opt: scan.Options{Version: "0.24.0"}}
	for name, tool := range map[string]string{"same": "depgate 0.24.0", "older": "depgate 0.23.0", "before-the-field": ""} {
		dir := filepath.Join(root, name)
		_, _ = st.Add(store.Entry{Dir: dir})
		_ = st.SaveReport(&report.Project{Dir: dir, ScannedAt: now, Tool: tool})
	}
	got := m.staleDirs(now)
	slices.Sort(got)
	if want := []string{filepath.Join(root, "before-the-field"), filepath.Join(root, "older")}; !slices.Equal(got, want) {
		t.Fatalf("stale %v, want %v", got, want)
	}
}
