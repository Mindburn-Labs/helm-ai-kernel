package custody

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/Mindburn-Labs/helm-ai-kernel/core/pkg/kms"
)

const (
	// EnvConnectFile names the providers owners can connect.
	EnvConnectFile = "HELM_GATEWAY_CONNECT_FILE"
	// EnvKeyFile is the keystore that seals their tokens. It must exist:
	// helm-ai-kernel credential-keys init makes one.
	EnvKeyFile = "HELM_GATEWAY_KEY_FILE"
)

type connectFile struct {
	CallbackURL string `json:"callback_url"`
	GitHub      *struct {
		AppSlug          string `json:"app_slug"`
		ClientID         string `json:"client_id"`
		ClientSecretFile string `json:"client_secret_file"`
		WebURL           string `json:"web_url,omitempty"`
	} `json:"github,omitempty"`
	OAuth map[string]struct {
		AuthorizeURL     string            `json:"authorize_url"`
		AuthorizeParams  map[string]string `json:"authorize_params,omitempty"`
		TokenURL         string            `json:"token_url"`
		RevokeURL        string            `json:"revoke_url"`
		ClientID         string            `json:"client_id"`
		ClientSecretFile string            `json:"client_secret_file"`
		Scopes           []string          `json:"scopes"`
		// Families are the effect families that may use this provider's tokens.
		Families []string `json:"families"`
	} `json:"oauth,omitempty"`
}

var (
	namePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	// reservedFamilies take their credentials from elsewhere, or none.
	reservedFamilies = []string{providerGitHub, "domain", "helm", "model", "page", "sandbox", "ton"}
)

// OfferFromEnv offers the providers the connect file names, sealing their
// tokens with the key file. With neither setting, nothing is offered and
// connections already made are still read. app is nil without a GitHub App.
func (c *Connections) OfferFromEnv(getenv func(string) string, app *GitHubApp) error {
	path, keyPath := strings.TrimSpace(getenv(EnvConnectFile)), strings.TrimSpace(getenv(EnvKeyFile))
	if path == "" && keyPath == "" {
		return nil
	}
	if path == "" || keyPath == "" {
		return fmt.Errorf("set both %s and %s, or neither", EnvConnectFile, EnvKeyFile)
	}
	keys, err := kms.LoadLocalKMS(keyPath)
	if err != nil {
		return fmt.Errorf("%s: %w", EnvKeyFile, err)
	}
	callback, providers, err := readConnectFile(path, app)
	if err != nil {
		return fmt.Errorf("%s: %w", EnvConnectFile, err)
	}
	return c.Offer(callback, keys, providers)
}

func readConnectFile(path string, app *GitHubApp) (string, map[string]Provider, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-selected mounted configuration
	if err != nil {
		return "", nil, err
	}
	var file connectFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return "", nil, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return "", nil, errors.New("trailing data")
	}
	providers := map[string]Provider{}
	if g := file.GitHub; g != nil {
		if app == nil {
			return "", nil, fmt.Errorf("connecting GitHub needs the GitHub App: set %s and %s", EnvGitHubAppIDFile, EnvGitHubPrivateKeyFile)
		}
		secret, err := readSecret(g.ClientSecretFile)
		if err != nil {
			return "", nil, fmt.Errorf("github: %w", err)
		}
		web := g.WebURL
		if web == "" {
			web = "https://github.com"
		}
		if g.AppSlug == "" || g.ClientID == "" || !secureURLString(web) {
			return "", nil, errors.New("github needs app_slug, client_id and, when set, an https web_url")
		}
		providers[providerGitHub] = GitHubConnect{App: app, Slug: g.AppSlug, ClientID: g.ClientID, ClientSecret: secret, WebURL: strings.TrimRight(web, "/")}
	}
	for name, o := range file.OAuth {
		if !namePattern.MatchString(name) || name == providerGitHub {
			return "", nil, fmt.Errorf("oauth: %q is not a provider name", name)
		}
		for _, endpoint := range []string{o.AuthorizeURL, o.TokenURL, o.RevokeURL} {
			if !secureURLString(endpoint) {
				return "", nil, fmt.Errorf("oauth %s needs https authorize_url, token_url and revoke_url", name)
			}
		}
		if len(o.Families) == 0 {
			return "", nil, fmt.Errorf("oauth %s names no effect families", name)
		}
		for _, family := range o.Families {
			if !namePattern.MatchString(family) || slices.Contains(reservedFamilies, family) {
				return "", nil, fmt.Errorf("oauth %s: %q cannot take a connected account", name, family)
			}
		}
		secret, err := readSecret(o.ClientSecretFile)
		if err != nil {
			return "", nil, fmt.Errorf("oauth %s: %w", name, err)
		}
		if o.ClientID == "" {
			return "", nil, fmt.Errorf("oauth %s needs a client_id", name)
		}
		providers[name] = OAuth{
			AuthorizeEndpoint: o.AuthorizeURL, TokenEndpoint: o.TokenURL, RevokeEndpoint: o.RevokeURL,
			ClientID: o.ClientID, ClientSecret: secret, Scopes: o.Scopes, AuthorizeParams: o.AuthorizeParams, EffectFamilies: o.Families,
		}
	}
	return file.CallbackURL, providers, nil
}

func secureURLString(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && secureURL(u)
}

func readSecret(path string) (string, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-configured secret mount path
	if err != nil {
		return "", err
	}
	secret := strings.TrimSpace(string(b))
	if secret == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return secret, nil
}
