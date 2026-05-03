# authdemo

A teaching CLI that logs you in with GitHub or Google and **narrates every step**
of the OAuth 2.0 / OpenID Connect flow: the secrets it generates, each URL
parameter, every HTTP request and response (with secrets redacted), and the
checks that make the result trustworthy.

See [PLAN.md](PLAN.md) for the design, research notes and roadmap.

## Quick start

```bash
go build -o authdemo ./cmd/authdemo
cp .env.example .env          # then fill it in (see below)
set -a; source .env; set +a

./authdemo login -provider github                 # Authorization Code + PKCE in the browser
./authdemo login -provider github -flow device    # Device flow: no redirect, no client secret
./authdemo login -provider google -manual-verify  # OpenID Connect, ID token verified twice
./authdemo discover https://accounts.google.com   # explain a discovery document
./authdemo decode eyJhbGciOi...                   # look inside any JWT (decode only)
```

Login flags: `-show-secrets` (print tokens in full, demo machines only),
`-no-browser` (print the URL instead of opening it), `-quiet` (hide explanations),
`-timeout 5m`.

## Registering the apps

### GitHub (OAuth App)

1. GitHub → Settings → Developer settings → **OAuth Apps** → *New OAuth App*.
2. Homepage URL: anything. **Authorization callback URL: `http://127.0.0.1/callback`**.
   Leave out the port: for loopback callbacks GitHub accepts any port, and authdemo picks a random one.
3. Tick **Enable Device Flow** if you want `-flow device`.
4. Copy the Client ID, generate a client secret, and put both in `.env`.

> GitHub requires the client secret for the code exchange even with PKCE. A CLI
> can't really keep a secret, which is why real CLIs (like `gh`) prefer the
> device flow. The device flow doesn't use the secret at all.

### Google (Desktop app client)

1. Google Cloud console → **Google Auth Platform**.
2. *Branding* / *Audience*: User type **External**, status **Testing**, and add your
   account as a **test user**.
3. *Clients* → *Create client* → Application type **Desktop app**.
4. Put the client ID and secret in `.env`. Google treats desktop clients as public,
   so the "secret" isn't confidential, but the token endpoint still expects it.

Scopes used: `openid email profile`. These are non-sensitive, so no app verification is needed.

## Layout

```
cmd/authdemo/            CLI entry point and flag parsing
internal/narrate/        numbered steps, explanations, redaction
internal/httplog/        logging http.RoundTripper shared by all libraries
internal/loopback/       one-shot 127.0.0.1:<random> callback server (state / iss checks)
internal/flow/           provider-agnostic Authorization Code + PKCE, Device flow
internal/provider/       Provider interface; github (OAuth 2.0 only), google (OIDC)
internal/jwtinspect/     JWT decoding + by-hand verification with golang-jwt
internal/discovery/      OIDC discovery document explainer
```

## Tests

```bash
go test ./...
```
