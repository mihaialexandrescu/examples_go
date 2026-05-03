// Package discovery fetches and explains an OpenID Connect discovery document
// (OpenID Connect Discovery 1.0, /.well-known/openid-configuration).
package discovery

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"

	"authdemo/internal/narrate"
)

// What each well-known field is for, in one line.
var fields = []struct{ key, why string }{
	{"issuer", "must equal the URL we asked for, and every ID token's iss"},
	{"authorization_endpoint", "front channel: where the browser goes"},
	{"token_endpoint", "back channel: where we swap the code for tokens"},
	{"userinfo_endpoint", "returns profile claims for an access token"},
	{"jwks_uri", "public keys that verify ID-token signatures"},
	{"device_authorization_endpoint", "RFC 8628 device flow, if supported"},
	{"revocation_endpoint", "RFC 7009 token revocation"},
	{"scopes_supported", "scopes this provider understands"},
	{"response_types_supported", "'code' is the one native apps should use"},
	{"code_challenge_methods_supported", "PKCE methods; we want S256"},
	{"id_token_signing_alg_values_supported", "algs to allow-list when verifying"},
	{"token_endpoint_auth_methods_supported", "how clients authenticate (basic, post, private_key_jwt…)"},
	{"authorization_response_iss_parameter_supported", "RFC 9207: callback includes iss (mix-up defence)"},
	{"claims_supported", "claims that may appear in ID tokens / UserInfo"},
}

// Run fetches and narrates the discovery document for issuer.
func Run(ctx context.Context, n *narrate.Narrator, hc *http.Client, issuer string) error {
	issuer = strings.TrimSuffix(issuer, "/")
	n.Step("Fetch " + issuer + "/.well-known/openid-configuration")
	op, err := oidc.NewProvider(oidc.ClientContext(ctx, hc), issuer)
	if err != nil {
		n.Explain(`Discovery failed. Either this is not an OIDC issuer (e.g. https://github.com
is OAuth 2.0 only), or the document's "issuer" field doesn't match the URL
exactly — go-oidc rejects that to stop one provider impersonating another.`)
		// go-oidc puts the whole response body in the error (a full HTML page
		// for a 404), so keep just the start of it.
		msg, _, _ := strings.Cut(err.Error(), "\n")
		if len(msg) > 120 {
			msg = msg[:120] + "…"
		}
		return fmt.Errorf("discovery: %s", msg)
	}

	var doc map[string]any
	if err := op.Claims(&doc); err != nil {
		return err
	}
	n.Step("What the important fields mean")
	for _, f := range fields {
		v, ok := doc[f.key]
		if !ok {
			continue
		}
		n.KV(f.key, v)
		n.Explain("%s", f.why)
	}
	n.Explain(`With discovery, a relying party only needs the issuer URL; everything else
is learned at runtime. Key rotation is handled by refetching jwks_uri.`)
	return nil
}
