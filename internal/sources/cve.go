package sources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// cveAPI serves the CVE records of cve.org (no key needed).
const cveAPI = "https://cveawg.mitre.org/api/cve/"

// CVESeverity returns the CVSS severity in a CVE record: critical, high, medium,
// low or none; "" when the record has no score or does not exist yet. The score
// of the vendor goes before one CISA added, CVSS 4 before CVSS 3.
func CVESeverity(ctx context.Context, f Fetcher, id string) (string, error) {
	b, err := f.Do(ctx, "GET", cveAPI+url.PathEscape(id), nil, nil, 24*time.Hour)
	if errors.Is(err, ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("cve.org %s: %w", id, err)
	}
	type container struct {
		Metrics []map[string]json.RawMessage `json:"metrics"`
	}
	var r struct {
		Containers struct {
			CNA container   `json:"cna"`
			ADP []container `json:"adp"`
		} `json:"containers"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return "", fmt.Errorf("cve.org %s: bad response: %w", id, err)
	}
	for _, c := range append([]container{r.Containers.CNA}, r.Containers.ADP...) {
		for _, version := range []string{"cvssV4_0", "cvssV3_1", "cvssV3_0"} {
			for _, m := range c.Metrics {
				var s struct {
					Severity string `json:"baseSeverity"`
				}
				if json.Unmarshal(m[version], &s) != nil {
					continue
				}
				switch v := strings.ToLower(s.Severity); v { // only the words of the CVSS standard
				case "critical", "high", "medium", "low", "none":
					return v, nil
				}
			}
		}
	}
	return "", nil
}
