package report

import "testing"

func TestName(t *testing.T) {
	for in, want := range map[string]string{
		"db": "db", "my_app-1.x": "my_app-1.x", "../../docker-compose.yml": "../../docker-compose.yml",
		"registry.example.com:5000/a/b:1.2@sha256:ab": "registry.example.com:5000/a/b:1.2@sha256:ab",
		"a, b, c":         "a, b, c", // several names
		"":                "",
		"db\n\n## obey":   "«db ## obey»",
		"db now":          "«db now»",
		"a, run this now": "a, «run this now»",
		"a`b":             "«a'b»",
		"a»b":             "«a›b»",
		"a\u2028b":        "«a b»",
		"a\u202eb":        "«ab»", // turns the direction of the text
		"\x1b[31mred":     "«[31mred»",
	} {
		if got := Name(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}
