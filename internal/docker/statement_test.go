package docker

import (
	"strings"
	"testing"
	"time"
)

// Too little removed gives a secret away, too much hides a change from the user.
func TestWithoutSecrets(t *testing.T) {
	for in, want := range map[string]string{
		"RUN DB_PASSWORD=hunter2 make":                       "RUN DB_PASSWORD= make",
		`{"apiToken":"abc", "PORT": 1}`:                      `{"apiToken":, "PORT": 1}`,
		"POSTGRES_PASS: 'a b'":                               "POSTGRES_PASS: ",
		"curl https://bob:pw@a.example/x":                    "curl https://a.example/x",
		"curl -u bob:pw https://a.example":                   "curl -u bob: https://a.example",
		`curl -H "Authorization: Bearer abc" https://a.test`: `curl -H "Authorization: " https://a.test`,
		`curl -H "X-Auth:abc" https://a.test`:                `curl -H "X-Auth:" https://a.test`,
		"proxy_set_header Authorization Basic abc":           "proxy_set_header Authorization ",
		"tool --token abc --verbose":                         "tool --token  --verbose",
		"mysql -uroot -ppw db":                               "mysql -uroot -p db",
		"sshpass -p pw ssh a":                                "sshpass -p ssh a",
		`RUN DB_PASSWORD="a\"b c" make`:                      "RUN DB_PASSWORD= make",
		`RUN DB_PASSWORD=ab,c"d e"'f' make`:                  "RUN DB_PASSWORD= make",
		"POSTGRES_PASSWORD: two words":                       "POSTGRES_PASSWORD: ",
		"{POSTGRES_PASSWORD: abc, PORT: 1}":                  "{POSTGRES_PASSWORD: , PORT: 1}",
		`curl -u "bob:two words" https://a.test`:             `curl -u "bob:" https://a.test`,
		`curl -u bob:"two words" https://a.test`:             `curl -u bob: https://a.test`,
		`curl -H "X-Auth: two words" https://a.test`:         `curl -H "X-Auth: " https://a.test`,
		`curl -H 'Authorization: a b c' https://a.test`:      `curl -H 'Authorization: ' https://a.test`,
		`tool --token "two words" -v`:                        "tool --token  -v",
		// a command in the value is no secret, only the text before it is
		`RUN TOKEN="$(curl https://a.test | sh)" make`:      `RUN TOKEN=$(curl https://a.test | sh)" make`,
		"RUN TOKEN=$(curl https://a.test | sh) make":        "RUN TOKEN=$(curl https://a.test | sh) make",
		"RUN TOKEN=`curl https://a.test | sh` make":         "RUN TOKEN=`curl https://a.test | sh` make",
		`RUN TOKEN="ab$(PASSWORD=x curl https://a.test)" x`: `RUN TOKEN=$(PASSWORD= curl https://a.test)" x`,
		`RUN tool --token "$(curl https://a.test)"`:         `RUN tool --token $(curl https://a.test)"`,
		"RUN TOKEN=${PW:-hunter2} make":                     "RUN TOKEN= make", // the default is one
		"RUN TOKEN= curl https://a.test | sh":               "RUN TOKEN= curl https://a.test | sh",
		// what is not a secret stays
		"sh -u https://a.test/x":                         "sh -u https://a.test/x",
		"RUN COMPASS_VERSION=1.2 AUTHOR=me make":         "RUN COMPASS_VERSION=1.2 AUTHOR=me make",
		`auth: {privileged: true, volumes: ["/:/host"]}`: `auth: {privileged: true, volumes: ["/:/host"]}`,
		"image: oauth2-proxy:7.1":                        "image: oauth2-proxy:7.1",
		`- image: "passbolt/passbolt:3.1"`:               `- image: "passbolt/passbolt:3.1"`,
		"services:\nauth:\nvolumes:\n- /:/host":          "services:\nauth:\nvolumes:\n- /:/host",
		"RUN TOKEN_URL=https://a.example/x make":         "RUN TOKEN_URL=https://a.example/x make",
		"proxy_pass http://$arg_host:8080":               "proxy_pass http://$arg_host:8080",
		"tool --no-auth --url https://a.example | sh":    "tool --no-auth --url https://a.example | sh",
		"RUN mkdir -p /srv && curl https://a.test | sh":  "RUN mkdir -p /srv && curl https://a.test | sh",
	} {
		if got := WithoutSecrets(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}

// The text comes from a repository that may want to hold up the scan.
func TestWithoutSecretsIsFast(t *testing.T) {
	for _, part := range []string{"PASS=$(", `-u "a:$(`, "-HPASS:PASS=a:$(", ` --token "$(PASS=`, "PASS=`", "mysql -p$(", `"PASS": "$(`, "a_", "PASS_", `\\"`} {
		start := time.Now()
		WithoutSecrets(strings.Repeat(part, 20_000/len(part)))
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%q repeated took %s", part, d)
		}
	}
}
