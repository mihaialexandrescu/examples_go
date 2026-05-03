// Package flow orchestrates provider-agnostic OAuth 2.0 flows and narrates them.
package flow

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/cli/browser"
	"golang.org/x/oauth2"

	"authdemo/internal/loopback"
	"authdemo/internal/narrate"
	"authdemo/internal/provider"
)

type Options struct {
	NoBrowser bool
	Timeout   time.Duration
}

// AuthCode runs Authorization Code + PKCE through a loopback redirect.
func AuthCode(ctx context.Context, p provider.Provider, n *narrate.Narrator, hc *http.Client, opt Options) (*provider.Identity, error) {
	// Every HTTP call oauth2 makes (token exchange, refresh) uses our logging client.
	ctx = context.WithValue(ctx, oauth2.HTTPClient, hc)

	n.Step(fmt.Sprintf("Provider %q speaks %s", p.Name(), p.Kind()))
	if err := p.Prepare(ctx); err != nil {
		return nil, err
	}

	n.Step("Generate per-login secrets: state, PKCE verifier, nonce")
	sess := &provider.Session{
		State:        randomString(32),
		PKCEVerifier: oauth2.GenerateVerifier(), // 32 random bytes, base64url → 43 chars
	}
	if p.Kind() == provider.OIDC {
		sess.Nonce = randomString(32)
	}
	// state, nonce and code_challenge travel through the browser URL anyway,
	// so they're shown in full. Only the verifier never leaves this process.
	n.KV("state", sess.State)
	if sess.Nonce != "" {
		n.KV("nonce", sess.Nonce)
	}
	n.Secret("code_verifier", sess.PKCEVerifier)
	n.KV("code_challenge", s256(sess.PKCEVerifier))
	n.Explain(`state     → returned untouched in the redirect; we compare it to stop CSRF.
nonce     → (OIDC) put into the ID token by the provider; stops ID-token replay.
code_verifier → kept in memory only. Its SHA-256 (the code_challenge) goes to the
            browser now; the verifier itself is only sent in the back-channel token
            request, so a stolen authorization code is useless without it (PKCE, RFC 7636).`)

	n.Step("Start loopback listener for the redirect")
	srv, err := loopback.Listen("/callback")
	if err != nil {
		return nil, err
	}
	sess.RedirectURL = srv.RedirectURL
	n.KV("redirect_uri", srv.RedirectURL)
	n.Explain("RFC 8252: native apps receive the code on http://127.0.0.1:<any port>.\nGitHub and Google both ignore the port when matching loopback redirect URIs.")

	cfg := p.OAuth2Config(srv.RedirectURL)
	authOpts := append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(sess.PKCEVerifier)}, p.AuthCodeOptions(sess)...)
	authURL := cfg.AuthCodeURL(sess.State, authOpts...)

	n.Step("Build the authorization URL (front channel)")
	explainAuthURL(n, authURL)

	n.Step("Send the user to the browser")
	if opt.NoBrowser || browser.OpenURL(authURL) != nil {
		n.Warn("Open this URL manually:\n   %s", authURL)
	}

	n.Step("Wait for the redirect back to 127.0.0.1")
	waitCtx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	res, err := srv.Wait(waitCtx, sess.State, p.ExpectedIssuer())
	for k := range res.Query {
		if k == "code" {
			n.Secret("callback "+k, res.Query.Get(k))
		} else {
			n.KV("callback "+k, res.Query.Get(k))
		}
	}
	if err != nil {
		return nil, err
	}
	n.Explain("state matched ✓. The code is short-lived (≈10 min) and single-use.")

	n.Step("Exchange the code for tokens (back channel, server-to-server)")
	tok, err := cfg.Exchange(ctx, res.Code, oauth2.VerifierOption(sess.PKCEVerifier))
	if err != nil {
		return nil, fmt.Errorf("token exchange: %w", err)
	}
	describeToken(n, tok)

	return p.Identify(ctx, tok, sess)
}

func explainAuthURL(n *narrate.Narrator, raw string) {
	u, _ := url.Parse(raw)
	n.KV("endpoint", u.Scheme+"://"+u.Host+u.Path)
	q := u.Query()
	// Fixed, teaching-friendly order (url.Values is a map, so iteration is random).
	params := []struct{ key, why string }{
		{"response_type", "'code' = Authorization Code flow"},
		{"client_id", "which registered app is asking"},
		{"redirect_uri", "where to send the browser back"},
		{"scope", "what we are asking permission for"},
		{"state", "CSRF token, echoed back"},
		{"nonce", "OIDC replay protection, ends up in the ID token"},
		{"code_challenge", "BASE64URL(SHA256(code_verifier))"},
		{"code_challenge_method", "S256 (GitHub rejects 'plain')"},
		{"access_type", "Google: 'offline' asks for a refresh token"},
		{"prompt", "force account picker / consent screen"},
		{"allow_signup", "GitHub: hide 'create an account' on the login page"},
	}
	for _, p := range params {
		if q.Has(p.key) {
			n.KV(p.key, fmt.Sprintf("%-44s ← %s", q.Get(p.key), p.why))
			q.Del(p.key)
		}
	}
	for k := range q { // anything a provider added that we haven't documented
		n.KV(k, q.Get(k))
	}
}

func describeToken(n *narrate.Narrator, tok *oauth2.Token) {
	n.Secret("access_token", tok.AccessToken)
	n.KV("token_type", tok.Type())
	if s, ok := tok.Extra("scope").(string); ok {
		n.KV("granted scope", s) // may differ from what we requested!
	}
	if tok.Expiry.IsZero() {
		n.KV("expires", "never (GitHub OAuth App tokens don't expire by default)")
	} else {
		n.KV("expires", fmt.Sprintf("%s (in %s)", tok.Expiry.Format(time.RFC3339), time.Until(tok.Expiry).Round(time.Second)))
	}
	n.Secret("refresh_token", tok.RefreshToken)
	if id, ok := tok.Extra("id_token").(string); ok {
		n.Secret("id_token", id)
	}
}

// randomString returns nBytes of crypto randomness, base64url-encoded.
// (crypto/rand.Text() from Go 1.24 is a fine alternative: 128 bits, base32.)
func randomString(nBytes int) string {
	b := make([]byte, nBytes)
	rand.Read(b) // never returns an error since Go 1.24
	return base64.RawURLEncoding.EncodeToString(b)
}

// s256 recomputes the challenge ourselves purely to *show* the derivation.
func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
