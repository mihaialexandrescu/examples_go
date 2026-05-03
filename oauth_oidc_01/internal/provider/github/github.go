// Package github implements GitHub login. GitHub is an OAuth 2.0 provider,
// NOT an OpenID Connect provider for user login: no discovery document, no
// ID token, no JWKS. Identity comes from calling the REST API.
package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	"golang.org/x/oauth2"
	ghendpoint "golang.org/x/oauth2/github"

	"authdemo/internal/narrate"
	"authdemo/internal/provider"
)

type Provider struct {
	ClientID     string
	ClientSecret string   // GitHub requires it for the code exchange, even with PKCE
	Scopes       []string // e.g. read:user, user:email
	APIBase      string   // https://api.github.com (overridable for tests / GHES)
	N            *narrate.Narrator
}

func New(id, secret string, n *narrate.Narrator) *Provider {
	return &Provider{
		ClientID: id, ClientSecret: secret, N: n,
		Scopes:  []string{"read:user", "user:email"},
		APIBase: "https://api.github.com",
	}
}

func (p *Provider) Name() string           { return "github" }
func (p *Provider) Kind() provider.Kind    { return provider.OAuth2Only }
func (p *Provider) ExpectedIssuer() string { return "" }
func (p *Provider) Prepare(context.Context) error {
	p.N.KV("authorize", ghendpoint.Endpoint.AuthURL)
	p.N.KV("token", ghendpoint.Endpoint.TokenURL)
	p.N.KV("device", ghendpoint.Endpoint.DeviceAuthURL)
	p.N.Explain(`GitHub publishes no /.well-known/openid-configuration for user login
(https://github.com/.well-known/openid-configuration → 404), so endpoints are
hard-coded in golang.org/x/oauth2/github. (token.actions.githubusercontent.com
IS an OIDC issuer — but only for GitHub Actions workload identity, not people.)`)
	return nil
}

func (p *Provider) OAuth2Config(redirectURL string) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     p.ClientID,
		ClientSecret: p.ClientSecret,
		Endpoint:     ghendpoint.Endpoint,
		RedirectURL:  redirectURL,
		Scopes:       p.Scopes,
	}
}

func (p *Provider) AuthCodeOptions(*provider.Session) []oauth2.AuthCodeOption {
	return []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("allow_signup", "false"),
		// oauth2.SetAuthURLParam("prompt", "select_account"), // handy when demoing with 2 accounts
	}
}

type ghUser struct {
	ID        int64  `json:"id"`
	Login     string `json:"login"`
	Name      string `json:"name"`
	Email     string `json:"email"` // null unless the user made it public
	AvatarURL string `json:"avatar_url"`
}

type ghEmail struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}

func (p *Provider) Identify(ctx context.Context, tok *oauth2.Token, _ *provider.Session) (*provider.Identity, error) {
	p.N.Step("Ask the GitHub API who this token belongs to")
	p.N.Explain(`No ID token here: the access token is opaque to us. The only way to learn
the user's identity is to call GET /user with it. That is exactly the gap
OpenID Connect was invented to close.`)

	// oauth2.Config.Client would also work; NewClient keeps our logging transport
	// because it reads the *http.Client from ctx (oauth2.HTTPClient).
	hc := oauth2.NewClient(ctx, oauth2.StaticTokenSource(tok))

	var u ghUser
	raw, err := p.get(ctx, hc, "/user", &u)
	if err != nil {
		return nil, err
	}
	id := &provider.Identity{
		Provider: "github", Subject: strconv.FormatInt(u.ID, 10), Username: u.Login,
		Name: u.Name, Email: u.Email, AvatarURL: u.AvatarURL, Raw: raw,
	}

	p.N.Step("Fetch verified e-mail addresses (needs user:email scope)")
	var emails []ghEmail
	if _, err := p.get(ctx, hc, "/user/emails", &emails); err != nil {
		p.N.Warn("could not list e-mails: %v", err)
	}
	for _, e := range emails {
		if e.Primary && e.Verified {
			id.Email, id.EmailVerified = e.Email, true
		}
	}
	p.N.Explain(`Use the numeric id (%d) as the account key, never the login (%q):
logins can be renamed and later re-registered by someone else.`, u.ID, u.Login)
	return id, nil
}

func (p *Provider) get(ctx context.Context, hc *http.Client, path string, into any) (map[string]any, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, p.APIBase+path, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", path, resp.Status)
	}
	var raw json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m) // nil for array responses; fine
	return m, json.Unmarshal(raw, into)
}
