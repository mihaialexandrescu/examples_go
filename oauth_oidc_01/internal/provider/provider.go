// Package provider defines what each identity provider must supply to the
// generic flow engine.
package provider

import (
	"context"

	"golang.org/x/oauth2"
)

// Kind is the single most important teaching distinction in the demo.
type Kind int

const (
	// OAuth2Only: the provider gives you an access token; *you* must call an
	// API to find out who the user is. (GitHub)
	OAuth2Only Kind = iota
	// OIDC: the provider also gives you a signed ID token that states who the
	// user is, and publishes discovery metadata + JWKS. (Google)
	OIDC
)

func (k Kind) String() string {
	if k == OIDC {
		return "OpenID Connect"
	}
	return "plain OAuth 2.0 (no ID token)"
}

// Session is the per-login secret material we generate and must check later.
type Session struct {
	State        string // CSRF protection, echoed back in the callback
	PKCEVerifier string // proves the token request comes from whoever started the flow
	Nonce        string // OIDC only: binds the ID token to this login attempt
	RedirectURL  string
}

// Identity is the normalised result every provider returns.
type Identity struct {
	Provider      string
	Subject       string // stable, never-reused ID (GitHub numeric id, Google sub)
	Username      string // GitHub login (renameable! never use as a key)
	Name          string
	Email         string
	EmailVerified bool
	AvatarURL     string
	Raw           map[string]any // full profile/claims for display
}

type Provider interface {
	Name() string
	Kind() Kind
	// Prepare does any network setup (OIDC discovery). No-op for GitHub.
	Prepare(ctx context.Context) error
	OAuth2Config(redirectURL string) *oauth2.Config
	// ExpectedIssuer is checked against the callback's `iss` param ("" = skip).
	ExpectedIssuer() string
	// AuthCodeOptions adds provider-specific authorize params (nonce, prompt…).
	AuthCodeOptions(s *Session) []oauth2.AuthCodeOption
	// Identify turns a token response into a verified Identity.
	Identify(ctx context.Context, tok *oauth2.Token, s *Session) (*Identity, error)
}
