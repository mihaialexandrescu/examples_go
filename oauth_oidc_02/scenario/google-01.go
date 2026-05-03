package scenario

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/cli/browser"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/mihaialexandrescu/examples_go/oauth_oidc_02/loopback"
	"github.com/mihaialexandrescu/examples_go/oauth_oidc_02/provider"
	"github.com/mihaialexandrescu/examples_go/oauth_oidc_02/provider/google"
	"golang.org/x/oauth2"
)

type Google01Options struct {
	NoBrowser bool
	Timeout   time.Duration
}

type Google01Scenario struct {
	Code       int
	Provider   *google.Provider
	Logger     *slog.Logger
	HTTPClient *http.Client
	Options    *Google01Options
}

func NewGoogle01Scenario(clientID, clientSecret string, hc *http.Client, logger *slog.Logger, options *Google01Options) *Google01Scenario {
	return &Google01Scenario{
		Code:       Google01Code,
		Provider:   google.New(clientID, clientSecret, logger),
		Logger:     logger,
		HTTPClient: hc,
		Options:    options,
	}
}

// Two routes to the same identity: the ID token (signed, verifiable offline, meant for *us*) and UserInfo (an API call, meant for fresh profile data).
// The access token is for calling APIs — never treat it as proof of identity.
func (g *Google01Scenario) getUserClaims(ctx context.Context, tok *oauth2.Token, s *provider.Session, cfg *oauth2.Config) (google.Claims, error) {
	var claims google.Claims
	ctx = oidc.ClientContext(ctx, g.HTTPClient)
	rawID, ok := tok.Extra("id_token").(string)
	if !ok {
		return claims, errors.New("no id_token in token response (was 'openid' scope requested?)")
	}

	// Verify the ID token.
	idt, err := g.Provider.Verifier.Verify(ctx, rawID) // signature via JWKS, iss, aud, exp
	if err != nil {
		return claims, fmt.Errorf("google01: id_token verification failed: %w", err)
	}

	// go-oidc does NOT check the nonce for you — this is on us.
	if idt.Nonce != s.Nonce {
		return claims, errors.New("google01: nonce mismatch: ID token was not minted for this login")
	}

	g.printJWT(rawID)

	g.Logger.Info("google01: id_token verified")

	if idt.AccessTokenHash != "" {
		if err := idt.VerifyAccessToken(tok.AccessToken); err != nil {
			return claims, fmt.Errorf("google01: access token verification failed: %w", err)
		}
	}

	_ = idt.Claims(&claims)

	// Call the UserInfo endpoint with the access token.
	ui, err := g.Provider.OIDC.UserInfo(ctx, cfg.TokenSource(ctx, tok))
	if err != nil {
		return claims, fmt.Errorf("google01: userinfo endpoint failed: %w", err)
	} else if ui.Subject != idt.Subject {
		return claims, fmt.Errorf("google01: userinfo sub %q != id_token sub %q (OIDC Core §5.3.2 says reject)", ui.Subject, idt.Subject)
	}

	return claims, nil
}

func (g *Google01Scenario) Run(ctx context.Context) error {
	g.Logger.Info("Running scenario Google 01 - Authorization Code Flow with Proof Key for Code Exchange (PKCE)",
		slog.String("clientID", g.Provider.ClientID),
		slog.String("scopes", strings.Join(g.Provider.Scopes, ",")),
	)

	ctx = context.WithValue(ctx, oauth2.HTTPClient, g.HTTPClient)
	if err := g.Provider.Prepare(ctx); err != nil {
		return fmt.Errorf("google01: failed to prepare provider: %w", err)
	}

	sess := &provider.Session{
		State:        randomString(32),
		PKCEVerifier: oauth2.GenerateVerifier(), // 32 random bytes, base64url → 43 chars
	}
	if g.Provider.Kind() == provider.OIDC {
		sess.Nonce = randomString(32)
	}

	srv, err := loopback.Listen("/callback")
	if err != nil {
		return fmt.Errorf("google01: failed to start loopback listener: %w", err)
	}
	sess.RedirectURL = srv.RedirectURL
	// RFC 8252: native apps receive the code on http://127.0.0.1:<any port>.
	// GitHub and Google both ignore the port when matching loopback redirect URIs.
	g.Logger.Info("google01: loopback listener started", slog.String("redirectURL", sess.RedirectURL))

	cfg := g.Provider.OAuth2Config(srv.RedirectURL)
	authOpts := append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(sess.PKCEVerifier)}, g.Provider.AuthCodeOptions(sess)...)
	// Build the authorization URL (front channel).
	authURL := cfg.AuthCodeURL(sess.State, authOpts...)

	if g.Options.NoBrowser || browser.OpenURL(authURL) != nil {
		g.Logger.Warn("google01: browser not available, please open the following URL in your browser: %s", slog.String("authURL", authURL))
	} else {
		g.Logger.Info("google01: browser opened, please complete the authentication in the browser")
	}

	waitCtx, cancel := context.WithTimeout(ctx, g.Options.Timeout)
	defer cancel()
	res, err := srv.Wait(waitCtx, sess.State, g.Provider.ExpectedIssuer())
	if err != nil {
		return fmt.Errorf("google01: failed to wait for redirect: %w", err)
	}
	// state matched ✓. The code is short-lived (≈10 min) and single-use.

	// Exchange the code for tokens (back channel, server-to-server).
	tok, err := cfg.Exchange(ctx, res.Code, oauth2.VerifierOption(sess.PKCEVerifier))
	if err != nil {
		return fmt.Errorf("google01: failed to exchange code for tokens: %w", err)
	}
	g.Logger.Info("google01: tokens exchanged", slog.String("accessToken", tok.AccessToken), slog.String("refreshToken", tok.RefreshToken))

	claims, err := g.getUserClaims(ctx, tok, sess, cfg)
	if err != nil {
		return fmt.Errorf("google01: failed to get user from id token: %w", err)
	}
	fmt.Printf("\n--- google01\nUser claims: %+v\n", claims)

	return nil
}

func (g *Google01Scenario) printJWT(raw string) {
	claims := jwt.MapClaims{}
	tok, _, err := jwt.NewParser().ParseUnverified(raw, claims)
	if err != nil {
		g.Logger.Error("google01: failed to parse JWT", slog.String("error", err.Error()))
		return
	}
	fmt.Printf("\n--- google01\nJWT:\nHeader: %+v\nClaims: %+v\n\n", tok.Header, claims)
}

// s256 recomputes the challenge ourselves purely to *show* the derivation.
func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
