package custody

// quantum_posture: the App JWT that uninstalls is RS256, GitHub's only
// algorithm (see githubapp.go). No new cryptography.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const providerGitHub = "github"

// GitHubConnect connects a GitHub account by installing the GitHub App, with
// "Request user authorization (OAuth) during installation" on and the App
// granted the organization permission "Members: read". GitHub puts the
// installation ID in the callback, where anyone can write one, so the person
// signing in must own the account it names. No token is kept: the App mints its
// own for each call (GitHubApp).
type GitHubConnect struct {
	App                    *GitHubApp
	Slug                   string
	ClientID, ClientSecret string
	// WebURL is https://github.com, or a GitHub Enterprise Server's web root.
	WebURL string
}

// Families implements Provider: GitHub effects take their tokens from GitHubApp.
func (GitHubConnect) Families() []string { return nil }

// AuthorizeURL implements Provider.
func (g GitHubConnect) AuthorizeURL(state, _, _ string) string {
	return g.WebURL + "/apps/" + url.PathEscape(g.Slug) + "/installations/new?" + url.Values{"state": {state}}.Encode()
}

type githubAccount struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Type  string `json:"type"`
}

// Exchange implements Provider.
func (g GitHubConnect) Exchange(ctx context.Context, query url.Values, _, callback string) (Grant, error) {
	if query.Get("setup_action") == "request" {
		return Grant{}, fmt.Errorf("%w: an owner of the GitHub organization must approve the installation, then connect again", ErrDenied)
	}
	code := query.Get("code")
	installation, err := strconv.ParseInt(query.Get("installation_id"), 10, 64)
	if code == "" || err != nil || installation <= 0 {
		return Grant{}, fmt.Errorf("%w: GitHub returned no code and installation; the App must request user authorization during installation", ErrDenied)
	}
	token, err := g.userToken(ctx, code, callback)
	if err != nil {
		return Grant{}, err
	}
	account, err := g.installedOn(ctx, token, installation)
	if err != nil {
		return Grant{}, err
	}
	if err := g.requireOwner(ctx, token, account); err != nil {
		return Grant{}, err
	}
	return Grant{Account: strconv.FormatInt(installation, 10), AccountName: account.Login}, nil
}

func (g GitHubConnect) userToken(ctx context.Context, code, callback string) (string, error) {
	form := url.Values{"client_id": {g.ClientID}, "client_secret": {g.ClientSecret}, "code": {code}, "redirect_uri": {callback}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.WebURL+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	status, body, err := send(req)
	if err != nil {
		return "", err
	}
	var out struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := json.Unmarshal(body, &out); err != nil || status != http.StatusOK || out.AccessToken == "" {
		return "", fmt.Errorf("%w: GitHub answered %d without a user token (%s)", ErrDenied, status, errorCode(out.Error))
	}
	return out.AccessToken, nil
}

// installedOn is the account of one installation the signed-in user can see.
func (g GitHubConnect) installedOn(ctx context.Context, token string, installation int64) (githubAccount, error) {
	for page := 1; page <= 10; page++ {
		var out struct {
			Installations []struct {
				ID      int64         `json:"id"`
				Account githubAccount `json:"account"`
			} `json:"installations"`
		}
		if err := g.read(ctx, token, "/user/installations?per_page=100&page="+strconv.Itoa(page), &out); err != nil {
			return githubAccount{}, err
		}
		for _, in := range out.Installations {
			if in.ID == installation {
				return in.Account, nil
			}
		}
		if len(out.Installations) < 100 {
			break
		}
	}
	return githubAccount{}, fmt.Errorf("%w: the GitHub user who signed in has no installation %d", ErrDenied, installation)
}

// requireOwner refuses a user who only has access to something in the account:
// connecting gives the organization everything the App may do there.
func (g GitHubConnect) requireOwner(ctx context.Context, token string, account githubAccount) error {
	refused := fmt.Errorf("%w: only an owner of the GitHub account %s can connect it", ErrDenied, account.Login)
	if account.Type == "Organization" {
		var membership struct {
			Role  string `json:"role"`
			State string `json:"state"`
		}
		if err := g.read(ctx, token, "/user/memberships/orgs/"+url.PathEscape(account.Login), &membership); err != nil {
			return errors.Join(refused, err)
		}
		if membership.Role != "admin" || membership.State != "active" {
			return refused
		}
		return nil
	}
	var user githubAccount
	if err := g.read(ctx, token, "/user", &user); err != nil {
		return err
	}
	if account.Type != "User" || user.ID != account.ID {
		return refused
	}
	return nil
}

func (g GitHubConnect) read(ctx context.Context, token, path string, out any) error {
	req, err := g.App.request(ctx, http.MethodGet, path, token, nil)
	if err != nil {
		return err
	}
	status, body, err := send(req)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GitHub answered %d to GET %s", status, req.URL.Path)
	}
	return json.Unmarshal(body, out)
}

// Refresh implements Provider: there is no token to renew.
func (GitHubConnect) Refresh(context.Context, Grant) (Grant, error) {
	return Grant{}, errors.New("a GitHub connection holds no token")
}

// Revoke implements Provider: it uninstalls the App from the account.
func (g GitHubConnect) Revoke(ctx context.Context, account string, _ Grant) error {
	installation, err := strconv.ParseInt(account, 10, 64)
	if err != nil {
		return err
	}
	return g.App.uninstall(ctx, installation)
}
