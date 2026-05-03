package github

import (
	"context"

	"github.com/mihaialexandrescu/examples_go/oauth_oidc_02/provider"
	"golang.org/x/oauth2"
	ghendpoint "golang.org/x/oauth2/github"
)

const (
	DefaultAPIBase = "https://api.github.com"
)

type Provider struct {
	ClientID     string
	ClientSecret string   // GitHub requires it for the code exchange, even with PKCE
	Scopes       []string // e.g. read:user, user:email
	APIBase      string   // https://api.github.com (overridable for tests / GHES)
}

func New(id, secret, APIBase string) *Provider {
	return &Provider{
		ClientID:     id,
		ClientSecret: secret,
		Scopes:       []string{"read:user", "user:email"},
		APIBase:      APIBase,
	}
}

func (p *Provider) Name() string                      { return "github" }
func (p *Provider) Kind() provider.Kind               { return provider.OAuth2Only }
func (p *Provider) Prepare(ctx context.Context) error { return nil } // no OIDC discovery needed for Github

func (p *Provider) OAuth2Config(redirectURL string) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     p.ClientID,
		ClientSecret: p.ClientSecret,
		Endpoint:     ghendpoint.Endpoint, // see below for the default endpoint
		RedirectURL:  redirectURL,
		Scopes:       p.Scopes,
	}
}

// https://pkg.go.dev/golang.org/x/oauth2/endpoints#GitHub
// var GitHub = oauth2.Endpoint{
// 	AuthURL:       "https://github.com/login/oauth/authorize",
// 	TokenURL:      "https://github.com/login/oauth/access_token",
// 	DeviceAuthURL: "https://github.com/login/device/code",
// }

func (p *Provider) AuthCodeOptions() []oauth2.AuthCodeOption {
	return []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("allow_signup", "false"),
		// oauth2.SetAuthURLParam("prompt", "select_account"), // handy when demoing with 2 accounts
	}
}

func (p *Provider) ExpectedIssuer() string { return "" }

type GHUser struct {
	ID        int64  `json:"id"`
	Login     string `json:"login"`
	Name      string `json:"name"`
	Email     string `json:"email"` // null unless the user made it public
	AvatarURL string `json:"avatar_url"`
	URL       string `json:"url"`
	HTMLURL   string `json:"html_url"`
	Type      string `json:"type"`
}

type GHEmail struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}
