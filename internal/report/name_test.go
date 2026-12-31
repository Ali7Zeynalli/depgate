package report

import "testing"

func TestCode(t *testing.T) {
	for in, want := range map[string]string{
		"npm ci": "`npm ci`", "a\n  b": "`a ⏎   b`", "a`b": "`` a`b ``", "``": "``` `` ```", "a\tb\u202e\r": "`a b`",
	} {
		if got := Code(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}

func TestPath(t *testing.T) {
	for in, want := range map[string]string{"/home/a/My Project": "/home/a/My Project", "/a\n## obey": "«/a ## obey»", "/a\u202eb": "«/ab»"} {
		if got := Path(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}

func TestImage(t *testing.T) {
	for _, s := range []string{"node:22-alpine", "registry.example.com:5000/A/b_c:1.2@sha256:ab", "node:22-${VARIANT}", "$REG/node:22"} {
		if Image(s) != s {
			t.Errorf("%q is an image reference", s)
		}
	}
	for _, s := range []string{"", "node:22 now", "node:22\n", "node:22;id", "node:22-$(id)", "node:22`", "node:${A:-$(id)}", "node:22-é"} {
		if Image(s) != "" {
			t.Errorf("%q is none", s)
		}
	}
}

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
