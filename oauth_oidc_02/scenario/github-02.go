package scenario

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/cli/browser"
	"github.com/mihaialexandrescu/examples_go/oauth_oidc_02/loopback"
	"github.com/mihaialexandrescu/examples_go/oauth_oidc_02/provider"
	"github.com/mihaialexandrescu/examples_go/oauth_oidc_02/provider/github"
	"golang.org/x/oauth2"
)

type Github02Options struct {
	NoBrowser bool
	Timeout   time.Duration
}

// Github02Scenario is a scenario that demonstrates using the Github API using the OAuth 2.0 Authorization Code Flow with Proof Key for Code Exchange (PKCE).
type Github02Scenario struct {
	Code       int
	Provider   *github.Provider
	Logger     *slog.Logger
	HTTPClient *http.Client
	Options    *Github02Options
}

func NewGithub02Scenario(clientID, clientSecret, apiBase string, hc *http.Client, logger *slog.Logger, options *Github02Options) *Github02Scenario {
	return &Github02Scenario{
		Code:       Github02Code,
		Provider:   github.New(clientID, clientSecret, apiBase),
		HTTPClient: hc,
		Logger:     logger,
		Options:    options,
	}
}

func (g *Github02Scenario) getUser(ctx context.Context, hc *http.Client) (github.GHUser, error) {
	var user github.GHUser
	path := "/user"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, g.Provider.APIBase+path, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2026-03-10")

	resp, err := hc.Do(req)
	if err != nil {
		return user, fmt.Errorf("github02: failed to get user: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return user, fmt.Errorf("github02: GET %s: %s", path, resp.Status)
	}

	if err = json.UnmarshalRead(resp.Body, &user); err != nil {
		return user, fmt.Errorf("github02: failed to unmarshal user response body: %w", err)
	}
	return user, nil
}

func (g *Github02Scenario) getUserEmails(ctx context.Context, hc *http.Client) ([]github.GHEmail, error) {
	path := "/user/emails"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, g.Provider.APIBase+path, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2026-03-10")

	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("github02: failed to get user emails: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github02: GET %s: %s", path, resp.Status)
	}

	var emails []github.GHEmail
	if err = json.UnmarshalRead(resp.Body, &emails); err != nil {
		return nil, fmt.Errorf("github02: failed to unmarshal user emails response body: %w", err)
	}
	return emails, nil
}

func (g *Github02Scenario) Run(ctx context.Context) error {
	g.Logger.Info("Running scenario Github 02 - Authorization Code Flow with Proof Key for Code Exchange (PKCE)",
		slog.String("clientID", g.Provider.ClientID),
		slog.String("scopes", strings.Join(g.Provider.Scopes, ",")),
	)

	ctx = context.WithValue(ctx, oauth2.HTTPClient, g.HTTPClient)

	// This Prepare step is a no-op for Github because no OIDC discovery is needed.
	if err := g.Provider.Prepare(ctx); err != nil {
		return fmt.Errorf("github02: failed to prepare provider: %w", err)
	}

	sess := &provider.Session{
		State:        randomString(32),
		PKCEVerifier: oauth2.GenerateVerifier(), // 32 random bytes, base64url → 43 chars
	}

	// Start loopback listener for the redirect.
	srv, err := loopback.Listen("/callback")
	if err != nil {
		return fmt.Errorf("github02: failed to start loopback listener: %w", err)
	}
	sess.RedirectURL = srv.RedirectURL
	// RFC 8252: native apps receive the code on http://127.0.0.1:<any port>.
	// GitHub and Google both ignore the port when matching loopback redirect URIs.
	g.Logger.Info("github02: loopback listener started", slog.String("redirectURL", sess.RedirectURL))

	cfg := g.Provider.OAuth2Config(srv.RedirectURL)
	authOpts := append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(sess.PKCEVerifier)}, g.Provider.AuthCodeOptions()...)
	// Build the authorization URL (front channel).
	authURL := cfg.AuthCodeURL(sess.State, authOpts...)

	if g.Options.NoBrowser || browser.OpenURL(authURL) != nil {
		g.Logger.Warn("github02: browser not available, please open the following URL in your browser: %s", slog.String("authURL", authURL))
	} else {
		g.Logger.Info("github02: browser opened, please complete the authentication in the browser")
	}

	waitCtx, cancel := context.WithTimeout(ctx, g.Options.Timeout)
	defer cancel()
	res, err := srv.Wait(waitCtx, sess.State, g.Provider.ExpectedIssuer())
	if err != nil {
		return fmt.Errorf("github02: failed to wait for redirect: %w", err)
	}
	// state matched ✓. The code is short-lived (≈10 min) and single-use.

	// Exchange the code for tokens (back channel, server-to-server).
	tok, err := cfg.Exchange(ctx, res.Code, oauth2.VerifierOption(sess.PKCEVerifier))
	if err != nil {
		return fmt.Errorf("github02: failed to exchange code for tokens: %w", err)
	}
	g.Logger.Info("github02: tokens exchanged", slog.String("accessToken", tok.AccessToken), slog.String("refreshToken", tok.RefreshToken))

	// The HTTPClient returned from oauth2.NewClient will set the Authorization header for each request from the token source with this function:
	// https://pkg.go.dev/golang.org/x/oauth2#Token.SetAuthHeader
	// func (t *Token) SetAuthHeader(r *http.Request) {
	//   r.Header.Set("Authorization", t.Type()+" "+t.AccessToken)
	// }
	hc := oauth2.NewClient(ctx, oauth2.StaticTokenSource(tok))

	// Get the user details from the Github API. Ask the Github API who this token belongs to because there is no ID token in this scenario.
	// The only way to learn the user's identity is to call GET /user with it. That is exactly the gap that OpenID Connect was invented to close.
	user, err := g.getUser(ctx, hc)
	if err != nil {
		return fmt.Errorf("github02: failed to get user: %w", err)
	}
	fmt.Printf("\n--- github02\nUser: %+v\n", user)

	// Get the user's emails from the Github API. Returns an array.
	emails, err := g.getUserEmails(ctx, hc)
	if err != nil {
		return fmt.Errorf("github02: failed to get user emails: %w", err)
	}
	fmt.Printf("\n--- github02\nUser emails: %+v\n", emails)

	return nil
}

// randomString returns nBytes of crypto randomness, base64url-encoded.
// (crypto/rand.Text() from Go 1.24 is a fine alternative: 128 bits, base32.)
func randomString(nBytes int) string {
	b := make([]byte, nBytes)
	rand.Read(b) // never returns an error since Go 1.24
	return base64.RawURLEncoding.EncodeToString(b)
}
