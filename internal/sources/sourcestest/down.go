package sourcestest

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Ali7Zeynalli/depgate/internal/sources"
)

// ErrDown is what a source answers while it is down.
var ErrDown = errors.New("connection refused")

type down struct {
	sources.Fetcher
	parts []string
}

// Down wraps f so that every request whose URL contains one of parts fails, like
// a source that does not answer.
func Down(f sources.Fetcher, parts ...string) sources.Fetcher { return down{f, parts} }

func (d down) Do(ctx context.Context, method, u string, body []byte, h map[string]string, ttl time.Duration) ([]byte, error) {
	for _, p := range d.parts {
		if strings.Contains(u, p) {
			return nil, ErrDown
		}
	}
	return d.Fetcher.Do(ctx, method, u, body, h, ttl)
}
