package docker

import "testing"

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
		// what is not a secret stays
		"image: oauth2-proxy:7.1":                       "image: oauth2-proxy:7.1",
		`- image: "passbolt/passbolt:3.1"`:              `- image: "passbolt/passbolt:3.1"`,
		"services:\nauth:\nvolumes:\n- /:/host":         "services:\nauth:\nvolumes:\n- /:/host",
		"RUN TOKEN_URL=https://a.example/x make":        "RUN TOKEN_URL=https://a.example/x make",
		"proxy_pass http://$arg_host:8080":              "proxy_pass http://$arg_host:8080",
		"tool --no-auth --url https://a.example | sh":   "tool --no-auth --url https://a.example | sh",
		"RUN mkdir -p /srv && curl https://a.test | sh": "RUN mkdir -p /srv && curl https://a.test | sh",
	} {
		if got := WithoutSecrets(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}
