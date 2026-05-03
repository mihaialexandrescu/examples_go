// Package google implements Google login as a full OpenID Connect RP.
package google

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/mihaialexandrescu/examples_go/oauth_oidc_02/provider"
	"golang.org/x/oauth2"
)

const Issuer = "https://accounts.google.com"

type Provider struct {
	ClientID     string   // "Desktop app" client;
	ClientSecret string   //secret is not really secret
	Scopes       []string // e.g. openid, email, profile
	HTTP         *http.Client
	Logger       *slog.Logger
	ManualVerify bool // -manual-verify: re-check the ID token by hand with golang-jwt
	OIDC         *oidc.Provider
	Verifier     *oidc.IDTokenVerifier

	meta struct {
		JWKSURI string   `json:"jwks_uri"`
		Algs    []string `json:"id_token_signing_alg_values_supported"`
		PKCE    []string `json:"code_challenge_methods_supported"`
		IssResp bool     `json:"authorization_response_iss_parameter_supported"`
	}
}

// The returned provider is not ready to use until Prepare() is called.
func New(id, secret string, logger *slog.Logger) *Provider {
	return &Provider{
		ClientID:     id,
		ClientSecret: secret,
		Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
		HTTP:         http.DefaultClient,
		Logger:       logger,
	}
}

func (p *Provider) Name() string           { return "google" }
func (p *Provider) Kind() provider.Kind    { return provider.OIDC }
func (p *Provider) ExpectedIssuer() string { return Issuer }

func (p *Provider) Prepare(ctx context.Context) error {
	p.Logger.Info("Google OIDC Discovery: GET" + Issuer + "/.well-known/openid-configuration")
	ctx = oidc.ClientContext(ctx, p.HTTP)
	op, err := oidc.NewProvider(ctx, Issuer) // fetches + checks "issuer" field matches
	if err != nil {
		return fmt.Errorf("Google OIDC discovery failed: %w", err)
	}
	p.OIDC = op
	_ = op.Claims(&p.meta)
	p.Verifier = op.Verifier(&oidc.Config{ClientID: p.ClientID}) // checks aud == our client_id
	p.Logger.Info("Google OIDC Discovery: success",
		slog.String("authorize", op.Endpoint().AuthURL),
		slog.String("token", op.Endpoint().TokenURL),
		slog.String("userinfo", op.UserInfoEndpoint()),
		slog.String("jwks_uri", p.meta.JWKSURI),
		slog.String("signing algs", strings.Join(p.meta.Algs, ", ")),
		slog.String("PKCE methods", strings.Join(p.meta.PKCE, ", ")),
		slog.Bool("iss_resp", p.meta.IssResp),
	)
	return nil
}

func (p *Provider) OAuth2Config(redirectURL string) *oauth2.Config {
	return &oauth2.Config{
		ClientID: p.ClientID, ClientSecret: p.ClientSecret,
		Endpoint:    p.OIDC.Endpoint(),
		RedirectURL: redirectURL,
		Scopes:      []string{oidc.ScopeOpenID, "email", "profile"}, // "openid" is what makes it OIDC
	}
}

func (p *Provider) AuthCodeOptions(s *provider.Session) []oauth2.AuthCodeOption {
	return []oauth2.AuthCodeOption{
		oidc.Nonce(s.Nonce),
		oauth2.AccessTypeOffline,                    // ask for a refresh token
		oauth2.SetAuthURLParam("prompt", "consent"), // refresh token only on (re)consent
	}
}

type Claims struct {
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
	Picture       string `json:"picture"`
	HD            string `json:"hd"` // Workspace domain, if any
}
