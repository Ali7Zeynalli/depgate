package web

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestUI runs testdata/ui_test.mjs: the UI script in Node.js. A computer without
// Node.js skips it; in CI that is a failure, or nobody would notice.
func TestUI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("the UI tests need Node.js: ", err)
		}
		t.Skip("the UI tests need Node.js: ", err)
	}
	out, err := exec.Command(node, "testdata/ui_test.mjs").CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if n := strings.Count(string(out), "ok   "); n == 0 {
		t.Fatalf("no UI test ran:\n%s", out)
	}
	t.Logf("\n%s", out)
}
