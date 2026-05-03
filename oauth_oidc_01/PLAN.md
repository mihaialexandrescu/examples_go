# authdemo: a narrated OAuth 2.0 / OpenID Connect login CLI in Go

> Status: research + design plan (2026-11-26). The code snippets below are
> excerpts from a throwaway prototype that compiles, passes `go vet`, and passes its loopback
> tests against the library versions in §4 (Go 1.27.4). Lines marked `// …` are
> elided for brevity. A real login has **not** been run yet, because no app registrations exist.

---

## 1. Goal

A small Go CLI that logs a user in through an external provider (GitHub first,
Google next) and **narrates every step** as it happens: what is being generated,
what goes over the wire, what comes back, and *why* each check exists. At the end
it prints the user's verified profile.

```
authdemo login -provider github                # Authorization Code + PKCE via the browser
authdemo login -provider github -flow device   # Device flow (no browser redirect, no client secret)
authdemo login -provider google                # Full OpenID Connect
authdemo decode <jwt>                          # Look inside any JWT (decode only)
authdemo discover https://accounts.google.com  # Print and explain an OIDC discovery document
```

What a learner should take away:

1. The difference between **OAuth 2.0** (delegated *authorization*: "this token can
   call API X") and **OpenID Connect** (*authentication* on top of OAuth: "this
   signed token says user Y just logged in to *you*").
2. Why the authorization-code flow has a **front channel** (browser redirect)
   and a **back channel** (direct token exchange), and what `state`, PKCE and
   `nonce` each defend against.
3. How an ID token is verified: JWKS, `kid`, `alg`, `iss`, `aud`, `exp`, `nonce`, `at_hash`.
4. Practical identity hygiene: stable subject IDs, verified e-mails, token lifetimes.

---

## 2. Research findings that shape the design

### 2.1 GitHub is not an OpenID Connect provider for user login

This affects the whole design, and it is the best lesson in the demo.

| | GitHub | Google |
|---|---|---|
| Protocol for user login | OAuth 2.0 only | OpenID Connect |
| Discovery doc | `https://github.com/.well-known/openid-configuration` → **404** (checked) | `https://accounts.google.com/.well-known/openid-configuration` |
| ID token | **none** | yes (RS256 JWT) |
| JWKS | none for users | `https://www.googleapis.com/oauth2/v3/certs` |
| How you learn who logged in | call `GET https://api.github.com/user` with the access token | verify the ID token (+ optional UserInfo call) |
| `coreos/go-oidc` applicable? | **No** | Yes |

`token.actions.githubusercontent.com` *is* an OIDC issuer, but only for
**GitHub Actions workload identity** (CI jobs proving who they are to AWS, GCP and others),
not for people. The app's narration should say this explicitly. People often get it wrong.

**Design consequence:** a `provider.Provider` interface with a `Kind()` of either
`OAuth2Only` or `OIDC`. The shared flow engine does steps 1–7 (secrets, redirect,
code exchange); each provider implements `Identify()` differently. For GitHub that
means REST calls. For Google it means ID-token verification.

### 2.2 GitHub specifics (from docs.github.com, read 2026-11-26)

- **PKCE is supported since July 2025** (S256 only, `plain` rejected). It is "strongly
  recommended" but not enforced. **The `client_secret` is still required for the
  code exchange**, because GitHub does not distinguish public from confidential clients.
  A CLI that ships its secret is a known trade-off. Make the narration say so.
- **Loopback redirect, any port:** register the callback as `http://127.0.0.1/callback`.
  GitHub's docs say the `redirect_uri` "does not need to match the port specified in the
  callback URL". So we can bind `127.0.0.1:0` (random port). Use `127.0.0.1`, not
  `localhost` (RFC 8252 §8.3).
- **Authorize params:** `client_id`, `redirect_uri`, `scope`, `state`, `code_challenge`,
  `code_challenge_method=S256`, `login`, `allow_signup`, `prompt=select_account`.
- **Token response** is form-encoded by default and JSON with `Accept: application/json`.
  `x/oauth2` handles both. Errors come back as **HTTP 200 with an `error` field**
  (`bad_verification_code`, …). `x/oauth2` v0.38 turns these into `*oauth2.RetrieveError`.
- **Device flow** (`POST https://github.com/login/device/code`, then poll the token
  endpoint): **no client secret needed**. It must be **enabled in the app's
  settings** or you get `device_flow_disabled`. Polling errors: `authorization_pending`,
  `slow_down` (+5 s), `expired_token`, `access_denied`. This is what `gh auth login` does.
- **Token lifetimes:**
  - *OAuth App* tokens (`gho_…`) **don't expire** by default. Expiring tokens with a
    refresh token are opt-in (app setting, or the `offline_access` scope).
  - *GitHub App* user tokens (`ghu_…`) expire after **8 h** (`expires_in=28800`). The
    refresh token (`ghr_…`) lasts **6 months** and is **single-use** (rotated on refresh).
  - Limit: 10 tokens per user/app/scope combination, and 10 tokens created per hour.
- **Identity:** `GET /user` returns `id` (numeric, stable), `login` (renameable),
  `email` (**null unless public**). For a reliable e-mail, request the `user:email` scope and
  call `GET /user/emails`, then pick `primary && verified`.
- Useful response headers to narrate: `X-OAuth-Scopes` (scopes the token has),
  `X-Accepted-OAuth-Scopes` (scopes the endpoint wants), `X-RateLimit-Remaining`.

**OAuth App vs GitHub App:** start with an **OAuth App**. It is simpler, uses classic scopes
(`read:user user:email`), and needs no installation. Add a GitHub App later as a
"modern" variant. It has fine-grained permissions instead of scopes, expiring tokens, and
refresh-token rotation, which is good material for a "refresh" lesson.

### 2.3 Google specifics

- Full OIDC. Discovery (fetched live) advertises: `code_challenge_methods_supported:
  [plain, S256]`, `id_token_signing_alg_values_supported: [RS256]`,
  `authorization_response_iss_parameter_supported: true` (RFC 9207: the callback carries
  `iss`, so we can check it to block mix-up attacks).
- Register a **"Desktop app"** OAuth client. Loopback `http://127.0.0.1:<any port>` is
  allowed. Google treats desktop clients as **public clients**: the issued
  "client secret" can't be kept confidential, but the token endpoint may still expect
  it, so send it. PKCE is always recommended.
- Scopes `openid email profile`. `openid` is what turns OAuth into OIDC.
- Refresh token: `access_type=offline`. It is usually returned only on first consent, so
  add `prompt=consent` in the demo.
- ID token lifetime is about 1 h. Access tokens look like `ya29.…` (opaque to us).
- Device flow on Google needs a separate client type ("TVs and Limited Input devices")
  and only allows a small set of scopes. Out of scope for v1.

### 2.4 Library roles

| Concern | Library | Notes |
|---|---|---|
| OAuth 2.0 client (auth URL, code exchange, device flow, refresh, PKCE) | `golang.org/x/oauth2` | `GenerateVerifier`, `S256ChallengeOption`, `VerifierOption`, `DeviceAuth`, `DeviceAccessToken`, `oauth2/github.Endpoint` |
| OIDC discovery, JWKS caching, ID-token verification, UserInfo | `github.com/coreos/go-oidc/v3/oidc` | Uses `go-jose/v4` internally. **Does not check `nonce` for you.** |
| JWT decoding and a hand-rolled "verify it yourself" lesson | `github.com/golang-jwt/jwt/v5` | `ParseUnverified` for display; `Parse` + `WithValidMethods/WithIssuer/WithAudience` for manual verification. Teaching only, not the trust path. |
| Opening the system browser | `github.com/cli/browser` | Same package `gh` uses. Fall back to printing the URL. |
| CLI flags | stdlib `flag` | Keeps the dependency list about auth. Swap in `cobra` later if wanted. |
| Logging the HTTP traffic | custom `http.RoundTripper` | Injected via `context.WithValue(ctx, oauth2.HTTPClient, hc)` and `oidc.ClientContext(ctx, hc)`. |

Both `x/oauth2` and `go-oidc` take their `*http.Client` from the **context**, not a
struct field. That is how one logging transport gets to see every request: discovery, JWKS,
token exchange, UserInfo, the GitHub API, refresh.

---

## 3. The flows, step by step

### 3.1 Authorization Code + PKCE (loopback redirect)

```mermaid
sequenceDiagram
    autonumber
    participant CLI as authdemo (CLI)
    participant B as Browser
    participant AS as Provider (GitHub / Google)
    participant API as Provider API

    opt OIDC only
      CLI->>AS: GET /.well-known/openid-configuration
      AS-->>CLI: endpoints, jwks_uri, algs
    end
    CLI->>CLI: state, code_verifier (+ nonce)
    CLI->>CLI: listen 127.0.0.1:0 → redirect_uri
    CLI->>B: open /authorize?client_id&redirect_uri&scope&state&code_challenge[&nonce]
    B->>AS: user signs in + consents
    AS-->>B: 302 → http://127.0.0.1:PORT/callback?code&state[&iss]
    B->>CLI: GET /callback (front channel ends)
    CLI->>CLI: check state (and iss)
    CLI->>AS: POST /token code + code_verifier + client creds (back channel)
    AS-->>CLI: access_token [+ refresh_token] [+ id_token]
    alt OIDC (Google)
      CLI->>AS: GET jwks_uri (cached)
      CLI->>CLI: verify id_token sig/iss/aud/exp + nonce + at_hash
      CLI->>API: GET userinfo (Bearer) – check sub matches
    else OAuth2-only (GitHub)
      CLI->>API: GET /user, GET /user/emails (Bearer)
    end
    CLI->>CLI: print normalised Identity
```

The narration steps the CLI prints (each is a `n.Step(...)`):

| # | Step | What's shown | What's explained |
|---|---|---|---|
| 1 | Provider kind | "github speaks plain OAuth 2.0 (no ID token)" | OAuth vs OIDC |
| 2 | Endpoints / discovery | hard-coded GitHub URLs *or* fetched Google discovery doc | why discovery exists |
| 3 | Per-login secrets | `state`, `code_verifier` (redacted), `code_challenge`, `nonce` | CSRF, PKCE, replay |
| 4 | Loopback listener | `redirect_uri=http://127.0.0.1:53127/callback` | RFC 8252, any-port matching |
| 5 | Authorization URL | each query parameter with a one-line "why" | front channel |
| 6 | Browser | opened / URL printed | — |
| 7 | Callback | full query (code/state redacted), state ✓, iss ✓ | single-use, short-lived code |
| 8 | Token exchange | redacted form body, response body, granted scope, expiry | back channel, client auth |
| 9a | (OIDC) ID token decoded | header (`alg`, `kid`), claims, human-readable `iat`/`exp` | "reading ≠ trusting" |
| 9b | (OIDC) ID token verified | ✓ sig, iss, aud, exp, nonce, at_hash | each check's purpose |
| 9c | (OIDC) UserInfo | `sub` matches | ID token vs access token |
| 9 | (GitHub) `/user`, `/user/emails` | profile, scopes header | why OIDC was invented |
| 10 | Result | normalised identity | use `sub`/`id`, not e-mail or login |

### 3.2 Device Authorization Grant (GitHub, phase 2)

`POST /login/device/code` returns `user_code`, `verification_uri`, `device_code` and `interval`.
The user types the code at `https://github.com/login/device` on any device. Meanwhile the CLI
polls `/login/oauth/access_token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`.
The logging transport shows the `authorization_pending` responses arriving, which is a good
visual. Teaching points: no client secret, no local server, works over SSH.

---

## 4. Dependencies (current as of 2026-11-26, checked via the Go proxy)

```
go 1.24+            (1.27.4 installed; 1.24 needed for crypto/rand.Read never failing / rand.Text)
golang.org/x/oauth2          v0.38.0
github.com/coreos/go-oidc/v3 v3.21.0   (pulls github.com/go-jose/go-jose/v4)
github.com/golang-jwt/jwt/v5 v5.3.1
github.com/cli/browser       v1.3.0
```

---

## 5. Code organisation

```
authdemo/
├── cmd/authdemo/main.go          # flag parsing, subcommand dispatch, wiring
├── internal/
│   ├── narrate/                  # Step / KV / Explain / Warn / JSON + redaction
│   │   └── narrate.go
│   ├── httplog/                  # logging RoundTripper (redacts secrets)
│   │   └── transport.go
│   ├── loopback/                 # one-shot 127.0.0.1:0 callback server + state/iss checks
│   │   ├── server.go
│   │   └── server_test.go
│   ├── flow/                     # provider-agnostic orchestration
│   │   ├── authcode.go           # Authorization Code + PKCE
│   │   ├── device.go             # RFC 8628 device flow
│   │   └── refresh.go            # (phase 3) force-expire + refresh lesson
│   ├── provider/
│   │   ├── provider.go           # Provider interface, Kind, Session, Identity
│   │   ├── github/github.go      # OAuth2-only: /user, /user/emails
│   │   └── google/google.go      # OIDC: discovery, verify, nonce, userinfo
│   └── jwtinspect/               # decode + manual JWKS verification (golang-jwt)
│       └── inspect.go
├── .env.example                  # GITHUB_CLIENT_ID=… (real .env git-ignored)
├── README.md                     # app registration walkthroughs (§7)
└── go.mod
```

Design rules:

- **`flow` knows nothing about GitHub or Google.** Adding a provider (GitLab, Microsoft,
  Okta, a local Keycloak) means one new package that implements `provider.Provider`.
  A generic `provider/oidcgeneric` that takes just an issuer URL is a cheap follow-up
  once Google works.
- **All narration goes through `*narrate.Narrator`.** That gives one place for redaction,
  formatting, `-quiet` (hide explanations) and a possible `-json` mode.
- **All HTTP goes through one `*http.Client`** carried in the context, so nothing escapes the log.
- No global state. The narrator and client are passed explicitly, which keeps things testable.

---

## 6. Key code

### 6.1 `provider/provider.go`: the seam between flow and provider

```go
type Kind int

const (
	OAuth2Only Kind = iota // access token only; ask an API who the user is (GitHub)
	OIDC                   // signed ID token + discovery + JWKS (Google)
)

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
	Name, Email   string
	EmailVerified bool
	AvatarURL     string
	Raw           map[string]any
}

type Provider interface {
	Name() string
	Kind() Kind
	Prepare(ctx context.Context) error                     // OIDC discovery; no-op for GitHub
	OAuth2Config(redirectURL string) *oauth2.Config
	ExpectedIssuer() string                                // checked against callback `iss` ("" = skip)
	AuthCodeOptions(s *Session) []oauth2.AuthCodeOption    // nonce, prompt, access_type…
	Identify(ctx context.Context, tok *oauth2.Token, s *Session) (*Identity, error)
}
```

### 6.2 `narrate/narrate.go`: narration and redaction

```go
type Narrator struct {
	mu          sync.Mutex
	w           io.Writer
	step        int
	ShowSecrets bool // -show-secrets: print tokens in full (never the default)
	Teach       bool // false with -quiet
}

func (n *Narrator) Step(title string)            // "━━ STEP 3 ━━ Build the authorization URL"
func (n *Narrator) KV(key string, val any)       // aligned "key: value"
func (n *Narrator) Secret(key, val string)       // KV with Redact applied
func (n *Narrator) Explain(format string, a ...any) // "│ why this matters…" (hidden by -quiet)
func (n *Narrator) Warn(format string, a ...any)
func (n *Narrator) JSON(label string, v any)

// Redact keeps a short prefix so learners can recognise token types
// (gho_…, ghu_…, ya29.…, eyJ…) without leaking a usable credential.
func (n *Narrator) Redact(s string) string {
	if n.ShowSecrets || s == "" {
		return s
	}
	const keep = 8
	if len(s) <= keep {
		return strings.Repeat("•", len(s))
	}
	return fmt.Sprintf("%s…(%d chars, redacted)", s[:keep], len(s))
}
```

> Why not `log/slog`? `slog` suits structured machine logs. This app's output is
> *prose for humans*. Keep `Narrator` as the API. A `-json` flag can later add a
> `slog.JSONHandler`-backed implementation behind a small interface.

### 6.3 `httplog/transport.go`: see every request the libraries make

```go
var sensitive = map[string]bool{
	"client_secret": true, "code": true, "code_verifier": true, "device_code": true,
	"access_token": true, "refresh_token": true, "id_token": true,
}

var interesting = []string{"Content-Type", "Cache-Control",
	"X-OAuth-Scopes", "X-Accepted-OAuth-Scopes", "X-RateLimit-Remaining"}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.N.KV("→ HTTP", req.Method+" "+t.redactURL(req.URL))
	if auth := req.Header.Get("Authorization"); auth != "" {
		scheme, cred, _ := strings.Cut(auth, " ") // Basic (client creds) or Bearer (token)
		t.N.KV("  Authorization", scheme+" "+t.N.Redact(cred))
	}
	if req.Body != nil && req.GetBody != nil { // GetBody = re-readable copy; original untouched
		if body, err := req.GetBody(); err == nil {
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
	raw, err := io.ReadAll(resp.Body) // buffer so we can print AND hand it back
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	t.printBody(resp.Header.Get("Content-Type"), raw) // JSON or form; redacted recursively
	return resp, nil
}
```

Wiring (one client, three libraries):

```go
hc := httplog.NewClient(n)
ctx = context.WithValue(ctx, oauth2.HTTPClient, hc) // x/oauth2: Exchange, DeviceAuth, refresh, NewClient
ctx = oidc.ClientContext(ctx, hc)                   // go-oidc: discovery, JWKS, UserInfo
```

### 6.4 `loopback/server.go`: the one-shot redirect receiver

```go
// Listen binds 127.0.0.1 on an OS-chosen port: not 0.0.0.0 (LAN-reachable)
// and not "localhost" (DNS / IPv6 ambiguity).
func Listen(path string) (*Server, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	return &Server{ln: ln,
		RedirectURL: fmt.Sprintf("http://127.0.0.1:%d%s", port, path),
		results:     make(chan resultOrErr, 1)}, nil
}

// Wait serves exactly one callback, validates it, then shuts the server down.
func (s *Server) Wait(ctx context.Context, expectedState, expectedIss string) (Result, error) {
	cbURL, _ := url.Parse(s.RedirectURL)
	mux := http.NewServeMux()
	mux.HandleFunc(cbURL.Path, func(w http.ResponseWriter, r *http.Request) {
		res, err := validate(r.URL.Query(), expectedState, expectedIss)
		if err != nil {
			http.Error(w, "Login failed: "+err.Error(), http.StatusBadRequest)
		} else {
			fmt.Fprint(w, "<h1>Login complete</h1><p>You can close this tab.</p>")
		}
		select { // first callback wins; reloads/late requests are ignored
		case s.results <- resultOrErr{res, err}:
		default:
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(s.ln)
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	select {
	case r := <-s.results:
		return r.res, r.err
	case <-ctx.Done():
		return Result{}, fmt.Errorf("waiting for browser callback: %w", ctx.Err())
	}
}

func validate(q url.Values, expectedState, expectedIss string) (Result, error) {
	res := Result{Query: q}
	if e := q.Get("error"); e != "" { // user pressed Cancel, invalid scope, …
		return res, fmt.Errorf("provider returned error=%q description=%q", e, q.Get("error_description"))
	}
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(expectedState)) != 1 {
		return res, errors.New("state mismatch: possible CSRF, refusing the code")
	}
	if expectedIss != "" && q.Has("iss") && q.Get("iss") != expectedIss { // RFC 9207
		return res, fmt.Errorf("iss mismatch: got %q want %q", q.Get("iss"), expectedIss)
	}
	if res.Code = q.Get("code"); res.Code == "" {
		return res, errors.New("callback had no code")
	}
	return res, nil
}
```

### 6.5 `flow/authcode.go`: the provider-agnostic engine (core)

```go
func AuthCode(ctx context.Context, p provider.Provider, n *narrate.Narrator, hc *http.Client, opt Options) (*provider.Identity, error) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, hc)

	n.Step(fmt.Sprintf("Provider %q speaks %s", p.Name(), p.Kind()))
	if err := p.Prepare(ctx); err != nil {
		return nil, err
	}

	n.Step("Generate per-login secrets: state, PKCE verifier, nonce")
	sess := &provider.Session{
		State:        randomString(32),
		PKCEVerifier: oauth2.GenerateVerifier(), // 32 random bytes → 43-char base64url
	}
	if p.Kind() == provider.OIDC {
		sess.Nonce = randomString(32)
	}
	n.KV("state", sess.State) // travels through the browser anyway; only the verifier is secret
	n.Secret("code_verifier", sess.PKCEVerifier)
	n.KV("code_challenge", s256(sess.PKCEVerifier)) // recomputed only to SHOW the derivation
	// … n.Explain(state / PKCE / nonce) …

	n.Step("Start loopback listener for the redirect")
	srv, err := loopback.Listen("/callback")
	if err != nil {
		return nil, err
	}
	sess.RedirectURL = srv.RedirectURL

	cfg := p.OAuth2Config(srv.RedirectURL)
	opts := append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(sess.PKCEVerifier)},
		p.AuthCodeOptions(sess)...)
	authURL := cfg.AuthCodeURL(sess.State, opts...)

	n.Step("Build the authorization URL (front channel)")
	explainAuthURL(n, authURL) // one line per query param + why it's there

	n.Step("Send the user to the browser")
	if opt.NoBrowser || browser.OpenURL(authURL) != nil {
		n.Warn("Open this URL manually:\n   %s", authURL)
	}

	n.Step("Wait for the redirect back to 127.0.0.1")
	waitCtx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	res, err := srv.Wait(waitCtx, sess.State, p.ExpectedIssuer())
	// … narrate res.Query (code/state redacted) …
	if err != nil {
		return nil, err
	}

	n.Step("Exchange the code for tokens (back channel)")
	tok, err := cfg.Exchange(ctx, res.Code, oauth2.VerifierOption(sess.PKCEVerifier))
	if err != nil {
		return nil, fmt.Errorf("token exchange: %w", err) // *oauth2.RetrieveError has ErrorCode
	}
	describeToken(n, tok) // access/refresh (redacted), granted scope, expiry, id_token presence

	return p.Identify(ctx, tok, sess)
}

func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
```

`describeToken` details worth narrating:

```go
if s, ok := tok.Extra("scope").(string); ok {
	n.KV("granted scope", s) // can differ from what was requested!
}
if tok.Expiry.IsZero() {
	n.KV("expires", "never (GitHub OAuth App tokens don't expire by default)")
}
if id, ok := tok.Extra("id_token").(string); ok { n.Secret("id_token", id) }
```

### 6.6 `provider/github/github.go`: OAuth2-only identity

```go
func (p *Provider) OAuth2Config(redirectURL string) *oauth2.Config {
	return &oauth2.Config{
		ClientID: p.ClientID, ClientSecret: p.ClientSecret, // secret required even with PKCE
		Endpoint:    ghendpoint.Endpoint, // golang.org/x/oauth2/github: authorize, token, device
		RedirectURL: redirectURL,
		Scopes:      []string{"read:user", "user:email"},
	}
}

func (p *Provider) Identify(ctx context.Context, tok *oauth2.Token, _ *provider.Session) (*provider.Identity, error) {
	p.N.Step("Ask the GitHub API who this token belongs to")
	// oauth2.NewClient reuses the *http.Client in ctx as its base transport,
	// so these calls are logged too.
	hc := oauth2.NewClient(ctx, oauth2.StaticTokenSource(tok))

	var u ghUser // {ID int64; Login, Name, Email, AvatarURL string}
	raw, err := p.get(ctx, hc, "/user", &u)
	if err != nil {
		return nil, err
	}
	id := &provider.Identity{Provider: "github", Subject: strconv.FormatInt(u.ID, 10),
		Username: u.Login, Name: u.Name, Email: u.Email, AvatarURL: u.AvatarURL, Raw: raw}

	p.N.Step("Fetch verified e-mail addresses (needs user:email scope)")
	var emails []ghEmail // {Email string; Primary, Verified bool}
	if _, err := p.get(ctx, hc, "/user/emails", &emails); err != nil {
		p.N.Warn("could not list e-mails: %v", err)
	}
	for _, e := range emails {
		if e.Primary && e.Verified {
			id.Email, id.EmailVerified = e.Email, true
		}
	}
	return id, nil
}

func (p *Provider) get(ctx context.Context, hc *http.Client, path string, into any) (map[string]any, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, p.APIBase+path, nil) // APIBase overridable for tests/GHES
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	// … Do, check 200, decode …
}
```

Use plain `net/http` rather than `google/go-github` here. The point is to *see*
the raw REST call, and it avoids a heavy dependency for two endpoints.

### 6.7 `provider/google/google.go`: full OIDC relying party

```go
const Issuer = "https://accounts.google.com"

func (p *Provider) Prepare(ctx context.Context) error {
	ctx = oidc.ClientContext(ctx, p.HTTP)
	op, err := oidc.NewProvider(ctx, Issuer) // GET discovery, checks doc's "issuer" == Issuer
	if err != nil {
		return fmt.Errorf("discovery: %w", err)
	}
	p.oidc = op
	_ = op.Claims(&p.meta) // jwks_uri, algs, PKCE methods, iss-param support
	p.verifier = op.Verifier(&oidc.Config{ClientID: p.ClientID}) // aud must contain our client_id
	return nil
}

func (p *Provider) OAuth2Config(redirectURL string) *oauth2.Config {
	return &oauth2.Config{ClientID: p.ClientID, ClientSecret: p.ClientSecret,
		Endpoint: p.oidc.Endpoint(), RedirectURL: redirectURL,
		Scopes: []string{oidc.ScopeOpenID, "email", "profile"}}
}

func (p *Provider) AuthCodeOptions(s *provider.Session) []oauth2.AuthCodeOption {
	return []oauth2.AuthCodeOption{
		oidc.Nonce(s.Nonce),
		oauth2.AccessTypeOffline,                    // ask for a refresh token
		oauth2.SetAuthURLParam("prompt", "consent"), // Google only re-issues one on consent
	}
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
	idt, err := p.verifier.Verify(ctx, rawID) // signature (JWKS by kid), iss, aud, exp
	if err != nil {
		return nil, fmt.Errorf("id_token verification: %w", err)
	}
	if idt.Nonce != s.Nonce { // go-oidc does NOT do this for you
		return nil, errors.New("nonce mismatch: ID token was not minted for this login")
	}
	if idt.AccessTokenHash != "" {
		if err := idt.VerifyAccessToken(tok.AccessToken); err != nil { // at_hash
			return nil, err
		}
	}
	var c struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
		Picture       string `json:"picture"`
		HD            string `json:"hd"` // Workspace domain
	}
	_ = idt.Claims(&c)

	p.N.Step("Call the UserInfo endpoint with the access token")
	ui, err := p.oidc.UserInfo(ctx, oauth2.StaticTokenSource(tok))
	if err == nil && ui.Subject != idt.Subject { // OIDC Core §5.3.2
		return nil, errors.New("userinfo sub != id_token sub")
	}
	return &provider.Identity{Provider: "google", Subject: idt.Subject, Name: c.Name,
		Email: c.Email, EmailVerified: c.EmailVerified, AvatarURL: c.Picture}, nil
}
```

### 6.8 `jwtinspect/inspect.go`: where `golang-jwt` earns its place

`go-oidc` already verifies ID tokens (with `go-jose`), so `golang-jwt` is not
needed on the trust path. It is useful in two teaching roles:

```go
// 1. Decode for display: header (alg, kid, typ) + claims, NO verification.
claims := jwt.MapClaims{}
tok, parts, err := jwt.NewParser().ParseUnverified(raw, claims)
// print tok.Header, claims, exp/iat as "in 59m12s" via claims.GetExpirationTime()

// 2. Re-do verification by hand (-manual-verify flag) to show the moving parts.
parser := jwt.NewParser(
	jwt.WithValidMethods([]string{"RS256"}), // never let the token choose "none"/HS256
	jwt.WithIssuer(issuer),
	jwt.WithAudience(clientID),
	jwt.WithExpirationRequired(),
	jwt.WithIssuedAt(),
	jwt.WithLeeway(30*time.Second),
)
_, err = parser.Parse(raw, func(t *jwt.Token) (any, error) {
	kid, _ := t.Header["kid"].(string)
	k, ok := keys[kid] // map[string]*rsa.PublicKey built from jwks_uri (n, e base64url → big.Int)
	if !ok {
		return nil, fmt.Errorf("kid %q not in JWKS (key rotated? refetch)", kid)
	}
	return k, nil
})
```

Lessons this gives: `alg` confusion attacks, key rotation through `kid`, clock-skew
leeway, and why you should use a maintained library (`go-oidc`'s `RemoteKeySet`
caches keys and refetches on an unknown `kid`).

### 6.9 `flow/device.go`: device flow

```go
cfg := p.OAuth2Config("")
cfg.ClientSecret = "" // make the point: GitHub's device flow doesn't need it

da, err := cfg.DeviceAuth(ctx) // POST https://github.com/login/device/code
n.KV("user_code", da.UserCode)
n.KV("verification_uri", da.VerificationURI)
tok, err := cfg.DeviceAccessToken(ctx, da) // polls; handles authorization_pending / slow_down; honours expiry
```

---

## 7. Registering the apps (goes in README)

**GitHub OAuth App:** Settings → Developer settings → OAuth Apps → *New OAuth App*
- Homepage URL: anything (for example the repo URL)
- Authorization callback URL: `http://127.0.0.1/callback` (no port, so any port works)
- Tick **Enable Device Flow** (needed for `-flow device`)
- Generate a client secret. Put `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` in `.env`, which is git-ignored.

**Google:** Google Cloud console → Google Auth Platform
- Branding / Audience: *External*, publishing status *Testing*, add yourself as a test user
- Clients → *Create client* → Application type **Desktop app**
- Scopes `openid email profile` are non-sensitive, so no verification is needed
- `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` go in `.env`

Load the variables with `set -a; source .env; set +a`. This avoids a dotenv dependency.

---

## 8. Example narration (target UX, GitHub)

```
━━ STEP 1 ━━ Provider "github" speaks plain OAuth 2.0 (no ID token)
   authorize:             https://github.com/login/oauth/authorize
   token:                 https://github.com/login/oauth/access_token
   │ GitHub publishes no /.well-known/openid-configuration for user login …

━━ STEP 2 ━━ Generate per-login secrets: state, PKCE verifier, nonce
   state:                 q3V0bm9tZXRoaW5nLXJhbmRvbS1hbmQtdW5pcXVl
   code_verifier:         Yk2x8Pqa…(43 chars, redacted)
   code_challenge:        E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM

━━ STEP 3 ━━ Start loopback listener for the redirect
   redirect_uri:          http://127.0.0.1:53127/callback
…
━━ STEP 7 ━━ Exchange the code for tokens (back channel, server-to-server)
   → HTTP:                POST https://github.com/login/oauth/access_token
     form body:           client_id=Ov23li…&client_secret=3f9a1c2b…(40 chars, redacted)&code=…&code_verifier=…&grant_type=authorization_code&redirect_uri=…
   ← status:              200 OK
     body:                { "access_token": "gho_AbCd…(40 chars, redacted)", "scope": "read:user,user:email", "token_type": "bearer" }
   expires:               never (GitHub OAuth App tokens don't expire by default)
…
━━ STEP 10 ━━ Logged in 🎉
   subject (stable id):   1234567
   username:              octocat
   email:                 octocat@example.com (verified=true)
```

---

## 9. Security notes (even for a demo)

- Redact by default. `-show-secrets` is opt-in and prints a warning.
- Bind `127.0.0.1` only. Accept a single callback. Use a 5-minute timeout. Shut the server down afterwards.
- `state`, verifier and nonce come from `crypto/rand`, are used once, are held in memory only, and are compared in constant time.
- Never use `ParseUnverified` output for decisions. Label it "decoded, NOT trusted" in the output.
- Key accounts on `sub` / GitHub `id`, never on e-mail or login. Only trust `email_verified=true` addresses.
- Don't persist tokens in v1. If a later phase adds `whoami`/refresh, use the OS keychain
  (for example `github.com/zalando/go-keyring`), never a plaintext file.
- `.env` in `.gitignore`. Note in the README that the shipped GitHub client secret is not
  really secret for a CLI, which is why the device flow (no secret) is a better fit for real CLIs.

---

## 10. Testing strategy

| Package | How |
|---|---|
| `loopback` | Real listener + `http.Get` to the redirect URL. Cases: ok, bad state, `error=access_denied`, `iss` mismatch. (Written and passing in the prototype.) |
| `narrate`, `httplog` | Golden-output tests into a `bytes.Buffer`. Assert that secrets never appear unredacted. |
| `provider/github` | `httptest.Server` faking `/user` and `/user/emails`. Set `APIBase` to its URL. |
| `provider/google` | Fake OIDC issuer on `httptest.Server` serving discovery + JWKS. Mint ID tokens in the test with **golang-jwt** + a generated RSA key. Cover bad signature, wrong `aud`, expired, nonce mismatch and `at_hash` mismatch. Use `oidc.InsecureIssuerURLContext` only if the issuer URL must differ. |
| `flow` | End-to-end against the fake issuer: the test plays the browser by following `AuthCodeURL` → fake `/authorize` → 302 to the loopback. |

---

## 11. Milestones

1. **M0 – Skeleton:** `go mod init`, `narrate`, `httplog`, `loopback` + tests, `decode` subcommand.
2. **M1 – GitHub auth code + PKCE:** `flow/authcode.go`, `provider/github`, README registration steps. *First real login.*
3. **M2 – GitHub device flow:** `flow/device.go`, `-flow device`.
4. **M3 – Google OIDC:** `provider/google`, `discover` subcommand, nonce/at_hash/UserInfo checks.
5. **M4 – JWT deep dive:** `jwtinspect.VerifyManually` behind `-manual-verify`. Show JWKS keys and `kid` selection.
6. **M5 – Token lifecycle:** refresh lesson (Google refresh; GitHub App with 8 h tokens and rotating `ghr_` refresh). `revoke` subcommand
   (GitHub `DELETE /applications/{client_id}/token`, Google `POST https://oauth2.googleapis.com/revoke`).
7. **M6 – Generic OIDC provider:** `-issuer https://…` works with Keycloak / Dex / Okta dev and makes local, offline demos easy.

---

## 12. Open decisions

- **CLI framework:** stdlib `flag` (recommended for focus) vs `cobra` (nicer help/completion).
- **Output styling:** plain Unicode (current) vs colours (`fatih/color`) vs a TUI (`charmbracelet/lipgloss`).
  Recommendation: plain first, with colour behind `NO_COLOR`-aware detection later.
- **GitHub App variant:** separate provider (`github-app`) or a flag on `github`? Recommendation: separate
  provider, because the token lifecycle differs enough to be its own lesson.

---

## 13. References

- GitHub: [Authorizing OAuth apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps) ·
  [PKCE support changelog (2025-07-14)](https://github.blog/changelog/2025-07-14-pkce-support-for-oauth-and-github-app-authentication/) ·
  [GitHub App user access tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app) ·
  [Callback URL rules](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/about-the-user-authorization-callback-url)
- Google: [OAuth 2.0 for Desktop Apps](https://developers.google.com/identity/protocols/oauth2/native-app) ·
  [Loopback flow migration guide](https://developers.google.com/identity/protocols/oauth2/resources/loopback-migration) ·
  discovery doc `https://accounts.google.com/.well-known/openid-configuration`
- RFCs: 6749 (OAuth 2.0), 7636 (PKCE), 8252 (Native apps / loopback), 8628 (Device grant),
  9207 (`iss` in authorization response), 9700 (OAuth 2.0 Security BCP); OpenID Connect Core 1.0
- Go: [`golang.org/x/oauth2`](https://pkg.go.dev/golang.org/x/oauth2) ·
  [`coreos/go-oidc/v3`](https://pkg.go.dev/github.com/coreos/go-oidc/v3/oidc) ·
  [`golang-jwt/jwt/v5`](https://pkg.go.dev/github.com/golang-jwt/jwt/v5) ·
  [`cli/browser`](https://pkg.go.dev/github.com/cli/browser)
