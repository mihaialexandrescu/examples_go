// Package google implements Google login as a full OpenID Connect RP.
package google

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"authdemo/internal/jwtinspect"
	"authdemo/internal/narrate"
	"authdemo/internal/provider"
)

const Issuer = "https://accounts.google.com"

type Provider struct {
	ClientID, ClientSecret string // "Desktop app" client; secret is not really secret
	HTTP                   *http.Client
	N                      *narrate.Narrator
	ManualVerify           bool // -manual-verify: re-check the ID token by hand with golang-jwt

	oidc     *oidc.Provider
	verifier *oidc.IDTokenVerifier
	meta     struct {
		JWKSURI string   `json:"jwks_uri"`
		Algs    []string `json:"id_token_signing_alg_values_supported"`
		PKCE    []string `json:"code_challenge_methods_supported"`
		IssResp bool     `json:"authorization_response_iss_parameter_supported"`
	}
}

func (p *Provider) Name() string           { return "google" }
func (p *Provider) Kind() provider.Kind    { return provider.OIDC }
func (p *Provider) ExpectedIssuer() string { return Issuer }

func (p *Provider) Prepare(ctx context.Context) error {
	p.N.Step("OIDC Discovery: GET " + Issuer + "/.well-known/openid-configuration")
	// go-oidc takes its HTTP client from the context, like oauth2 does.
	ctx = oidc.ClientContext(ctx, p.HTTP)
	op, err := oidc.NewProvider(ctx, Issuer) // fetches + checks "issuer" field matches
	if err != nil {
		return fmt.Errorf("discovery: %w", err)
	}
	p.oidc = op
	_ = op.Claims(&p.meta)
	p.verifier = op.Verifier(&oidc.Config{ClientID: p.ClientID}) // checks aud == our client_id
	p.N.KV("authorize", op.Endpoint().AuthURL)
	p.N.KV("token", op.Endpoint().TokenURL)
	p.N.KV("userinfo", op.UserInfoEndpoint())
	p.N.KV("jwks_uri", p.meta.JWKSURI)
	p.N.KV("signing algs", p.meta.Algs)
	p.N.KV("PKCE methods", p.meta.PKCE)
	p.N.Explain("Discovery means nothing is hard-coded except the issuer URL. Compare with GitHub.")
	return nil
}

func (p *Provider) OAuth2Config(redirectURL string) *oauth2.Config {
	return &oauth2.Config{
		ClientID: p.ClientID, ClientSecret: p.ClientSecret,
		Endpoint:    p.oidc.Endpoint(),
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

type claims struct {
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
	Picture       string `json:"picture"`
	HD            string `json:"hd"` // Workspace domain, if any
}

func (p *Provider) Identify(ctx context.Context, tok *oauth2.Token, s *provider.Session) (*provider.Identity, error) {
	ctx = oidc.ClientContext(ctx, p.HTTP)
	rawID, ok := tok.Extra("id_token").(string)
	if !ok {
		return nil, errors.New("no id_token in token response (was 'openid' scope requested?)")
	}

	p.N.Step("Look inside the ID token (decode only — NOT trusted yet)")
	jwtinspect.Print(p.N, rawID)

	p.N.Step("Verify the ID token")
	idt, err := p.verifier.Verify(ctx, rawID) // signature via JWKS, iss, aud, exp
	if err != nil {
		return nil, fmt.Errorf("id_token verification: %w", err)
	}
	p.N.KV("signature", "✓ valid (key from jwks_uri, selected by 'kid')")
	p.N.KV("iss", idt.Issuer+" ✓")
	p.N.KV("aud", fmt.Sprintf("%v ✓ contains our client_id", idt.Audience))
	p.N.KV("exp", idt.Expiry.String()+" ✓ in the future")
	// go-oidc does NOT check the nonce for you — this is on us.
	if idt.Nonce != s.Nonce {
		return nil, errors.New("nonce mismatch: ID token was not minted for this login")
	}
	p.N.KV("nonce", "✓ matches the one we sent")

	if p.ManualVerify {
		p.N.Step("Verify the ID token again, by hand (golang-jwt + JWKS)")
		if err := jwtinspect.VerifyManually(ctx, p.N, p.HTTP, rawID, p.meta.JWKSURI, Issuer, p.ClientID); err != nil {
			return nil, fmt.Errorf("manual verification disagrees with go-oidc: %w", err)
		}
	}
	if idt.AccessTokenHash != "" {
		if err := idt.VerifyAccessToken(tok.AccessToken); err != nil {
			return nil, err
		}
		p.N.KV("at_hash", "✓ access token belongs with this ID token")
	}

	var c claims
	var raw map[string]any
	_ = idt.Claims(&c)
	_ = idt.Claims(&raw)

	p.N.Step("Call the UserInfo endpoint with the access token")
	ui, err := p.oidc.UserInfo(ctx, oauth2.StaticTokenSource(tok))
	if err != nil {
		p.N.Warn("userinfo: %v", err)
	} else if ui.Subject != idt.Subject {
		return nil, errors.New("userinfo sub != id_token sub (OIDC Core §5.3.2 says reject)")
	} else {
		p.N.KV("userinfo sub", ui.Subject+" ✓ same as ID token")
	}
	p.N.Explain(`Two routes to the same identity: the ID token (signed, verifiable offline,
meant for *us*) and UserInfo (an API call, meant for fresh profile data).
The access token is for calling APIs — never treat it as proof of identity.`)

	return &provider.Identity{
		Provider: "google", Subject: idt.Subject, Name: c.Name, Email: c.Email,
		EmailVerified: c.EmailVerified, AvatarURL: c.Picture, Raw: raw,
	}, nil
}
