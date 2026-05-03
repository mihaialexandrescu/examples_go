// Package httplog provides an http.RoundTripper that narrates every
// request the OAuth/OIDC libraries make on our behalf.
package httplog

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"authdemo/internal/narrate"
)

// Fields whose values must never be printed in full.
var sensitive = map[string]bool{
	"client_secret": true, "code": true, "code_verifier": true, "device_code": true,
	"access_token": true, "refresh_token": true, "id_token": true,
}

// Response headers worth teaching about.
var interesting = []string{
	"Content-Type", "Cache-Control",
	"X-OAuth-Scopes", "X-Accepted-OAuth-Scopes", // GitHub: granted vs needed scopes
	"X-GitHub-Api-Version-Selected", "X-RateLimit-Remaining",
}

type Transport struct {
	Base http.RoundTripper
	N    *narrate.Narrator
}

func NewClient(n *narrate.Narrator) *http.Client {
	return &http.Client{Transport: &Transport{Base: http.DefaultTransport, N: n}}
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.N.KV("→ HTTP", req.Method+" "+t.redactURL(req.URL))
	if auth := req.Header.Get("Authorization"); auth != "" {
		scheme, cred, _ := strings.Cut(auth, " ")
		t.N.KV("  Authorization", scheme+" "+t.N.Redact(cred))
	}
	if req.Body != nil && req.GetBody != nil {
		if body, err := req.GetBody(); err == nil { // re-readable copy; original body untouched
			raw, _ := io.ReadAll(body)
			if form, err := url.ParseQuery(string(raw)); err == nil && len(form) > 0 {
				t.N.KV("  form body", t.redactValues(form))
			}
		}
	}

	resp, err := t.Base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	t.N.KV("← status", resp.Status)
	for _, h := range interesting {
		if v := resp.Header.Get(h); v != "" {
			t.N.KV("  "+h, v)
		}
	}
	// Buffer the body so we can print it AND hand it back to the caller.
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	t.printBody(resp.Header.Get("Content-Type"), raw)
	return resp, nil
}

func (t *Transport) printBody(ct string, raw []byte) {
	switch {
	case strings.Contains(ct, "json"):
		var v any
		if json.Unmarshal(raw, &v) == nil {
			t.N.JSON("  body", t.redactJSON(v))
		}
	case strings.Contains(ct, "x-www-form-urlencoded"): // GitHub's default token response
		if form, err := url.ParseQuery(string(raw)); err == nil {
			t.N.KV("  body (form)", t.redactValues(form))
		}
	}
}

func (t *Transport) redactURL(u *url.URL) string {
	c := *u
	c.RawQuery = t.redactValues(u.Query())
	return c.String()
}

func (t *Transport) redactValues(v url.Values) string {
	out := url.Values{}
	for k, vs := range v {
		for _, s := range vs {
			if sensitive[k] {
				s = t.N.Redact(s)
			}
			out.Add(k, s)
		}
	}
	s, _ := url.QueryUnescape(out.Encode())
	return s
}

func (t *Transport) redactJSON(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if s, ok := val.(string); ok && sensitive[k] {
				x[k] = t.N.Redact(s)
			} else {
				x[k] = t.redactJSON(val)
			}
		}
	case []any:
		for i := range x {
			x[i] = t.redactJSON(x[i])
		}
	}
	return v
}
