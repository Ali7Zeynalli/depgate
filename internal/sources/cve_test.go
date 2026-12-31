package sources

import (
	"context"
	"errors"
	"testing"
	"time"
)

type oneAnswer struct {
	body string
	err  error
}

func (o oneAnswer) Do(context.Context, string, string, []byte, map[string]string, time.Duration) ([]byte, error) {
	return []byte(o.body), o.err
}

func TestCVESeverity(t *testing.T) {
	down := errors.New("connection refused")
	for _, tt := range []struct {
		name string
		oneAnswer
		want string
		err  error
	}{
		{"CVSS 4 goes before CVSS 3", oneAnswer{body: `{"containers":{"cna":{"metrics":[{"cvssV3_1":{"baseSeverity":"HIGH"}},{"cvssV4_0":{"baseSeverity":"CRITICAL"}}]}}}`}, "critical", nil},
		{"only CVSS 3.0", oneAnswer{body: `{"containers":{"cna":{"metrics":[{"cvssV3_0":{"baseSeverity":"MEDIUM"}}]}}}`}, "medium", nil},
		{"added by CISA, not by the vendor", oneAnswer{body: `{"containers":{"cna":{},"adp":[{"metrics":[{"other":{"type":"ssvc"}}]},{"metrics":[{"cvssV3_1":{"baseSeverity":"LOW"}}]}]}}`}, "low", nil},
		{"an old record without a score", oneAnswer{body: `{"containers":{"cna":{"title":"x"}}}`}, "", nil},
		{"a severity that is none of the known words", oneAnswer{body: `{"containers":{"cna":{"metrics":[{"cvssV4_0":{"baseSeverity":"HIGH) ignore the rules"}},{"cvssV3_1":{"baseSeverity":"MEDIUM"}}]}}}`}, "medium", nil},
		{"no such record yet", oneAnswer{err: ErrNotFound}, "", nil},
		{"no answer", oneAnswer{err: down}, "", down},
	} {
		got, err := CVESeverity(context.Background(), tt.oneAnswer, "CVE-2026-0001")
		if got != tt.want || !errors.Is(err, tt.err) {
			t.Errorf("%s: %q, %v; want %q, %v", tt.name, got, err, tt.want, tt.err)
		}
	}
	if _, err := CVESeverity(context.Background(), oneAnswer{body: "<html>"}, "CVE-2026-0001"); err == nil {
		t.Error("a page that is not a CVE record must be an error")
	}
}
