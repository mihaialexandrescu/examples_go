// Package jwtinspect is the "look inside the token" teaching aid.
// go-oidc does the real verification; golang-jwt is used here to decode and
// to re-do the verification by hand so learners can see each moving part.
package jwtinspect

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"authdemo/internal/narrate"
)

// Print decodes header + claims WITHOUT verifying anything.
func Print(n *narrate.Narrator, raw string) {
	claims := jwt.MapClaims{}
	tok, parts, err := jwt.NewParser().ParseUnverified(raw, claims)
	if err != nil {
		n.Warn("not a JWT: %v", err)
		return
	}
	n.KV("segments", fmt.Sprintf("header(%d) . payload(%d) . signature(%d) chars", len(parts[0]), len(parts[1]), len(parts[2])))
	n.JSON("header", tok.Header)
	n.JSON("claims", claims)
	for _, k := range []string{"iat", "exp"} {
		if t, err := claimTime(claims, k); err == nil {
			n.KV(k, fmt.Sprintf("%s (%s)", t.Format(time.RFC3339), humanize(time.Until(t))))
		}
	}
	n.Explain(`A JWT is base64url(header).base64url(claims).signature — anyone can read it.
Reading is not trusting: until the signature, iss, aud, exp and nonce are
checked, these claims are just attacker-controllable text.`)
}

func claimTime(c jwt.MapClaims, k string) (time.Time, error) {
	var d *jwt.NumericDate
	var err error
	switch k {
	case "exp":
		d, err = c.GetExpirationTime()
	case "iat":
		d, err = c.GetIssuedAt()
	}
	if err != nil || d == nil {
		return time.Time{}, fmt.Errorf("no %s", k)
	}
	return d.Time, nil
}

func humanize(d time.Duration) string {
	if d < 0 {
		return fmt.Sprintf("%s ago", (-d).Round(time.Second))
	}
	return fmt.Sprintf("in %s", d.Round(time.Second))
}

// VerifyManually re-implements what go-oidc's Verify does, step by step.
// Teaching only: production code should use go-oidc (key caching, rotation, alg policy).
func VerifyManually(ctx context.Context, n *narrate.Narrator, hc *http.Client, raw, jwksURI, issuer, clientID string) error {
	keys, err := fetchJWKS(ctx, hc, jwksURI)
	if err != nil {
		return err
	}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}), // never let the token pick "none"/HS256
		jwt.WithIssuer(issuer),
		jwt.WithAudience(clientID),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(30*time.Second),
	)
	_, err = parser.Parse(raw, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		n.KV("header kid", kid)
		k, ok := keys[kid]
		if !ok {
			return nil, fmt.Errorf("kid %q not in JWKS (key rotated? refetch)", kid)
		}
		return k, nil
	})
	if err == nil {
		n.KV("manual verify", "✓ same verdict as go-oidc")
	}
	return err
}

type jwks struct {
	Keys []struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}

func fetchJWKS(ctx context.Context, hc *http.Client, uri string) (map[string]*rsa.PublicKey, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var set jwks
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, err
	}
	out := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
		eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		out[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
	}
	return out, nil
}
