package custody

// quantum_posture: an OAuth 2.0 client; TLS to the provider is the transport's
// and PKCE is a SHA-256 challenge. No signature or key exchange of its own.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// OAuth is a provider that speaks the OAuth 2.0 authorization code flow with
// PKCE (RFC 6749, RFC 7636) and revokes as RFC 7009 says.
type OAuth struct {
	AuthorizeEndpoint, TokenEndpoint, RevokeEndpoint string
	ClientID, ClientSecret                           string
	Scopes                                           []string
	// AuthorizeParams are what a provider needs beyond the standard, such as
	// Google's access_type=offline for a refresh token.
	AuthorizeParams map[string]string
	EffectFamilies  []string
}

// Families implements Provider.
func (o OAuth) Families() []string { return o.EffectFamilies }

// AuthorizeURL implements Provider.
func (o OAuth) AuthorizeURL(state, verifier, callback string) string {
	challenge := sha256.Sum256([]byte(verifier))
	q := url.Values{}
	for k, v := range o.AuthorizeParams {
		q.Set(k, v)
	}
	maps.Copy(q, url.Values{
		"response_type": {"code"}, "client_id": {o.ClientID}, "redirect_uri": {callback}, "state": {state},
		"scope":          {strings.Join(o.Scopes, " ")},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	})
	separator := "?"
	if strings.Contains(o.AuthorizeEndpoint, "?") {
		separator = "&"
	}
	return o.AuthorizeEndpoint + separator + q.Encode()
}

// Exchange implements Provider.
func (o OAuth) Exchange(ctx context.Context, query url.Values, verifier, callback string) (Grant, error) {
	code := query.Get("code")
	if code == "" {
		return Grant{}, fmt.Errorf("%w: the provider returned no code", ErrDenied)
	}
	return o.token(ctx, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}, "code_verifier": {verifier},
	})
}

// Refresh implements Provider. A provider that rotates the refresh token sends
// the new one; otherwise the old one stays good.
func (o OAuth) Refresh(ctx context.Context, grant Grant) (Grant, error) {
	if grant.RefreshToken == "" {
		return Grant{}, errors.New("the provider gave no refresh token")
	}
	fresh, err := o.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {grant.RefreshToken}})
	if err == nil && fresh.RefreshToken == "" {
		fresh.RefreshToken = grant.RefreshToken
	}
	return fresh, err
}

// Revoke implements Provider.
func (o OAuth) Revoke(ctx context.Context, _ string, grant Grant) error {
	token := grant.RefreshToken
	if token == "" {
		token = grant.AccessToken
	}
	if token == "" {
		return nil
	}
	status, body, err := o.post(ctx, o.RevokeEndpoint, url.Values{"token": {token}})
	if err != nil {
		return err
	}
	var out struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &out)
	if status == http.StatusOK || out.Error == "invalid_token" {
		return nil
	}
	return fmt.Errorf("the revocation endpoint answered %d (%s)", status, errorCode(out.Error))
}

func (o OAuth) token(ctx context.Context, form url.Values) (Grant, error) {
	status, body, err := o.post(ctx, o.TokenEndpoint, form)
	if err != nil {
		return Grant{}, err
	}
	var out struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Error        string `json:"error"`
	}
	// The body may hold tokens: nothing of it but the error code is reported.
	if err := json.Unmarshal(body, &out); err != nil || status != http.StatusOK || out.AccessToken == "" {
		return Grant{}, fmt.Errorf("the token endpoint answered %d without a token (%s)", status, errorCode(out.Error))
	}
	grant := Grant{AccessToken: out.AccessToken, RefreshToken: out.RefreshToken}
	if out.ExpiresIn > 0 {
		grant.Expires = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
	}
	return grant, nil
}

// post sends form with the client's credentials, the client_secret_post way.
func (o OAuth) post(ctx context.Context, endpoint string, form url.Values) (int, []byte, error) {
	form.Set("client_id", o.ClientID)
	form.Set("client_secret", o.ClientSecret)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	return send(req)
}

// providerClient calls providers. It follows no redirect, which would carry a
// client secret or a token to another host.
var providerClient = &http.Client{
	Timeout:       15 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func send(req *http.Request) (int, []byte, error) {
	resp, err := providerClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, body, err
}

var errorCodePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)

// errorCode keeps a provider's error code only when it is one, so no answer can
// put text of its choosing into a log.
func errorCode(code string) string {
	if errorCodePattern.MatchString(code) {
		return code
	}
	return "no error code"
}
