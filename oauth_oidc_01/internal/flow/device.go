package flow

import (
	"context"
	"fmt"
	"net/http"

	"golang.org/x/oauth2"

	"authdemo/internal/narrate"
	"authdemo/internal/provider"
)

// Device runs the OAuth 2.0 Device Authorization Grant (RFC 8628).
// For GitHub this needs no client secret and no local web server — it is
// what `gh auth login` uses. Must be enabled in the app's settings first.
func Device(ctx context.Context, p provider.Provider, n *narrate.Narrator, hc *http.Client) (*provider.Identity, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, hc)
	if err := p.Prepare(ctx); err != nil {
		return nil, err
	}
	cfg := p.OAuth2Config("")
	cfg.ClientSecret = "" // prove the point: device flow works without it on GitHub

	n.Step("Request a device code + user code")
	da, err := cfg.DeviceAuth(ctx)
	if err != nil {
		return nil, err
	}
	n.KV("user_code", da.UserCode) // meant to be shown to the human
	n.KV("verification_uri", da.VerificationURI)
	n.Secret("device_code", da.DeviceCode)
	n.KV("poll interval", fmt.Sprintf("%ds", da.Interval))
	n.KV("expires", da.Expiry.Format("15:04:05"))
	n.Explain("Open %s on ANY device and type %s. Meanwhile we poll the token endpoint.", da.VerificationURI, da.UserCode)

	n.Step("Poll the token endpoint until the user approves")
	n.Explain("Expect several 'authorization_pending' responses below; 'slow_down' adds 5s to the interval.")
	tok, err := cfg.DeviceAccessToken(ctx, da) // handles pending/slow_down, honours da.Expiry
	if err != nil {
		return nil, err
	}
	describeToken(n, tok)
	return p.Identify(ctx, tok, &provider.Session{})
}
