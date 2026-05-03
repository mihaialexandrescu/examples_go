package scenario

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/mihaialexandrescu/examples_go/oauth_oidc_02/provider/github"
	"golang.org/x/oauth2"
)

// Github01Scenario is a scenario that demonstrates using the Github API using the OAuth 2.0 Device Authorization Flow.
type Github01Scenario struct {
	Code       int
	Provider   *github.Provider
	HTTPClient *http.Client
	Logger     *slog.Logger
}

func NewGithub01Scenario(clientID, apiBase string, hc *http.Client, logger *slog.Logger) *Github01Scenario {
	return &Github01Scenario{
		Code:       Github01Code,
		Provider:   github.New(clientID, "", apiBase), // clientSecret is not needed for the device flow
		HTTPClient: hc,
		Logger:     logger,
	}
}

// Documentation link: https://docs.github.com/en/rest/users/users?apiVersion=2026-03-10#get-the-authenticated-user
// apiVersion 2026-03-10 is the latest version at the time of writing.
// We need to have the read:user scope to get this information.
func (g *Github01Scenario) getUser(ctx context.Context, hc *http.Client) (github.GHUser, error) {
	var user github.GHUser
	path := "/user"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, g.Provider.APIBase+path, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2026-03-10")

	resp, err := hc.Do(req)
	if err != nil {
		return user, fmt.Errorf("github01: failed to get user: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return user, fmt.Errorf("github01:GET %s: %s", path, resp.Status)
	}

	if err = json.UnmarshalRead(resp.Body, &user); err != nil {
		return user, fmt.Errorf("github01: failed to unmarshal user response body: %w", err)
	}
	return user, nil
}

// Documentation link: https://docs.github.com/en/rest/users/emails?apiVersion=2026-03-10#list-email-addresses-for-the-authenticated-user
// apiVersion 2026-03-10 is the latest version at the time of writing.
// We need to have the user:email scope to get this information.
func (g *Github01Scenario) getUserEmails(ctx context.Context, hc *http.Client) ([]github.GHEmail, error) {
	path := "/user/emails"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, g.Provider.APIBase+path, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2026-03-10")

	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("github01: failed to get user emails: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", path, resp.Status)
	}

	var emails []github.GHEmail
	if err = json.UnmarshalRead(resp.Body, &emails); err != nil {
		return nil, fmt.Errorf("github01: failed to unmarshal user emails response body: %w", err)
	}
	return emails, nil
}

func (g *Github01Scenario) Run(ctx context.Context) error {
	g.Logger.Info("Running scenario Github 01 - Device Flow",
		slog.String("clientID", g.Provider.ClientID),
		slog.String("scopes", strings.Join(g.Provider.Scopes, ",")))

	ctx = context.WithValue(ctx, oauth2.HTTPClient, g.HTTPClient)

	cfg := g.Provider.OAuth2Config("") // redirectURI is not needed for the device flow

	da, err := cfg.DeviceAuth(ctx) // Request a device code + user code
	if err != nil {
		return fmt.Errorf("github01: failed to get device authorization: %w", err)
	}
	g.Logger.Info("github01: device authorization response", slog.String("response", fmt.Sprintf("%+v", da)))

	g.Logger.Info("github01: Now open the browser at the VerificationURI and type the UserCode.", slog.String("verificationURI", da.VerificationURI), slog.String("userCode", da.UserCode))

	tok, err := cfg.DeviceAccessToken(ctx, da) // polls the server to exchange a device code for a token.
	if err != nil {
		return fmt.Errorf("github01: failed to get device access token: %w", err)
	}
	g.Logger.Info("github01: device access token response", slog.String("response", fmt.Sprintf("%+v", tok)))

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
		return fmt.Errorf("github01: failed to get user: %w", err)
	}
	fmt.Printf("\n--- github01\nUser: %+v\n", user)

	// Get the user's emails from the Github API. Returns an array.
	emails, err := g.getUserEmails(ctx, hc)
	if err != nil {
		return fmt.Errorf("github01: failed to get user emails: %w", err)
	}
	fmt.Printf("\n--- github01\nUser emails: %+v\n", emails)

	return nil
}
