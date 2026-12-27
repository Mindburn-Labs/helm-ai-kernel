package custody

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kms"
)

func TestOfferFromEnvNeedsAKeyFileThatExistsAndAValidFile(t *testing.T) {
	dir := t.TempDir()
	// write puts body into a new file of dir.
	write := func(body string) string {
		t.Helper()
		f, err := os.CreateTemp(dir, "*")
		check(t, err)
		_, err = f.WriteString(body)
		check(t, err)
		check(t, f.Close())
		return f.Name()
	}
	secret := write("s3cr3t\n")
	keyFile := filepath.Join(dir, "keys.json")
	_, err := kms.NewLocalKMS(keyFile)
	check(t, err)

	social := `"social":{"authorize_url":"https://p.example/a","token_url":"https://p.example/t","revoke_url":"https://p.example/r",` +
		`"client_id":"c","client_secret_file":"` + secret + `","scopes":["post"],"families":["social"]}`
	offer := func(file, keys string) (*Connections, error) {
		env := map[string]string{EnvConnectFile: file, EnvKeyFile: keys}
		c := NewConnections(nil, nil)
		return c, c.OfferFromEnv(func(k string) string { return env[k] }, nil)
	}
	good := `{"callback_url":"https://app.example/connect/callback","oauth":{` + social + `}}`
	c, err := offer(write(good), keyFile)
	if err != nil || !c.Offering() {
		t.Fatalf("a valid file: %v", err)
	}
	router := Router{}
	c.Routes(router)
	if router["social"] != c || len(router) != 1 {
		t.Fatalf("router %v", router)
	}
	if c, err := offer("", ""); err != nil || c.Offering() {
		t.Fatalf("no configuration: %v", err)
	}

	missing := filepath.Join(dir, "no-keys.json")
	for name, in := range map[string]struct{ file, keys, want string }{
		"a key file that does not exist": {write(good), missing, EnvKeyFile},
		"a connect file without keys":    {write(good), "", "set both"},
		"keys without a connect file":    {"", keyFile, "set both"},
		"an unknown field":               {write(`{"callback_url":"https://app.example/connect/callback","extra":1}`), keyFile, "extra"},
		"trailing data":                  {write(good + `{}`), keyFile, "trailing"},
		"no provider":                    {write(`{"callback_url":"https://app.example/connect/callback"}`), keyFile, "at least one provider"},
		"another callback path": {write(`{"callback_url":"https://app.example/callback","oauth":{` + social + `}}`), keyFile,
			CallbackPath},
		"a callback over HTTP": {write(`{"callback_url":"http://app.example/connect/callback","oauth":{` + social + `}}`), keyFile,
			"callback URL"},
		"a reserved family": {write(strings.Replace(good, `"families":["social"]`, `"families":["github"]`, 1)), keyFile,
			"cannot take a connected account"},
		"the family of the public pages": {write(strings.Replace(good, `"families":["social"]`, `"families":["page"]`, 1)), keyFile,
			"cannot take a connected account"},
		"no families": {write(strings.Replace(good, `"families":["social"]`, `"families":[]`, 1)), keyFile, "no effect families"},
		"a plain HTTP token endpoint": {write(strings.Replace(good, "https://p.example/t", "http://p.example/t", 1)), keyFile,
			"https authorize_url"},
		"a missing secret":     {write(strings.Replace(good, secret, secret+".none", 1)), keyFile, "oauth social"},
		"a provider as github": {write(strings.Replace(good, `"social":{`, `"github":{`, 1)), keyFile, "provider name"},
		"github without the App": {write(`{"callback_url":"https://app.example/connect/callback",` +
			`"github":{"app_slug":"helm","client_id":"c","client_secret_file":"` + secret + `"}}`), keyFile, EnvGitHubAppIDFile},
	} {
		if _, err := offer(in.file, in.keys); err == nil || !strings.Contains(err.Error(), in.want) {
			t.Errorf("%s: %v, want an error naming %q", name, err, in.want)
		}
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("the gateway made a key file: %v", err)
	}
}
