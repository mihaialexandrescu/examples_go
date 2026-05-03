# OAuth 2.0 and OpenID Connect by hand with `curl`

A macOS/Linux walkthrough of three interactive flows: GitHub Device Authorization, GitHub Authorization Code with PKCE, and Google OpenID Connect Authorization Code with PKCE. The goal is to see the protocol messages and claims directly; this is a learning exercise, not production authentication code.

## Before starting

You need `curl`, `jq`, `openssl`, and a browser. Install `jq` with `brew install jq` on macOS or your Linux package manager. The examples use Bash-compatible syntax and work in Bash or Zsh.

Use the **OAuth App client ID**, not a GitHub App ID. For GitHub Device Flow, enable Device Flow in the OAuth App settings. For GitHub Code Flow, configure a callback URL you control in the OAuth App; this example uses `http://127.0.0.1:8765/callback`. Google needs an OAuth client of type **Desktop app**. The Google Desktop app flow uses a loopback redirect such as `http://127.0.0.1:8765/`; Google's current docs support loopback redirects for macOS/Linux/Windows desktop apps. Google no longer supports the old copy/paste out-of-band redirect.

Set client IDs in your current shell. You can paste secrets when prompted by `read -s`; avoid putting them directly in commands, shell history, screenshots, or source control. The examples keep responses in files with restrictive permissions because tokens are bearer credentials.

```bash
umask 077
export GITHUB_CLIENT_ID='YOUR_GITHUB_OAUTH_APP_CLIENT_ID'
export GOOGLE_CLIENT_ID='YOUR_GOOGLE_DESKTOP_CLIENT_ID'
```

For steps that require a secret, prompt without echoing:

```bash
printf 'GitHub client secret: '
IFS= read -r -s GITHUB_CLIENT_SECRET; printf '\n'
export GITHUB_CLIENT_SECRET
```

```bash
printf 'Google client secret (optional for Desktop client): '
IFS= read -r -s GOOGLE_CLIENT_SECRET; printf '\n'
export GOOGLE_CLIENT_SECRET
```

Google documents `client_secret` as optional for the installed-app token exchange. A Desktop app is a public client: its secret cannot be kept confidential. PKCE is the protection to understand here; do not treat a bundled client secret as proof that the app is confidential.

## Flow 1 — GitHub OAuth 2.0 Device Authorization

Provider instructions: [GitHub device flow for OAuth Apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps#device-flow).

This grant is designed for a CLI or device with limited ability to open or use a browser. The CLI asks GitHub for a device code; you authenticate in a browser using a separate short user code; the CLI polls until approval.

### 1. Ask for a device and user code

The response contains:

| Field | Meaning |
|---|---|
| `device_code` | Secret, short-lived value the CLI presents when polling. Keep it private. |
| `user_code` | Short code you type into the verification page. It is not an access token. |
| `verification_uri` | GitHub page where you enter `user_code`, normally `https://github.com/login/device`. |
| `expires_in` | Lifetime in seconds for the codes (normally 900 seconds). |
| `interval` | Minimum seconds between token polls (normally 5). |

Save the response as JSON, then capture fields without printing the device code:

```bash
curl --silent --show-error --fail-with-body \
  -X POST 'https://github.com/login/device/code' \
  -H 'Accept: application/json' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "client_id=$GITHUB_CLIENT_ID" \
  --data-urlencode 'scope=read:user' > gh-device.json

GITHUB_DEVICE_CODE=$(jq -r .device_code gh-device.json)
GITHUB_USER_CODE=$(jq -r .user_code gh-device.json)
GITHUB_VERIFY_URI=$(jq -r .verification_uri gh-device.json)
GITHUB_POLL_INTERVAL=$(jq -r .interval gh-device.json)
printf 'Open %s and enter code %s\n' "$GITHUB_VERIFY_URI" "$GITHUB_USER_CODE"
```

Open the printed URL in a browser, sign into GitHub, and approve the app. Do not share the user code with anyone else.

### 2. Poll for the access token

Each poll must use the `device_code` and the Device Grant `grant_type`. Respect `interval`; GitHub returns `slow_down` if polling too quickly. This one-shot command is useful to see the response before approval (often `authorization_pending`) and again after approval:

```bash
curl --silent --show-error \
  -X POST 'https://github.com/login/oauth/access_token' \
  -H 'Accept: application/json' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "client_id=$GITHUB_CLIENT_ID" \
  --data-urlencode "device_code=$GITHUB_DEVICE_CODE" \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:device_code' | jq .
```

Repeat only after waiting at least `$GITHUB_POLL_INTERVAL` seconds. Common `error` values include `authorization_pending` (not approved yet), `slow_down` (increase wait time), `access_denied` (user declined), and `expired_token` (restart with a new device code). Do not loop faster than GitHub's supplied interval.

After approval, save the token response securely:

```bash
curl --silent --show-error \
  -X POST 'https://github.com/login/oauth/access_token' \
  -H 'Accept: application/json' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "client_id=$GITHUB_CLIENT_ID" \
  --data-urlencode "device_code=$GITHUB_DEVICE_CODE" \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:device_code' > gh-device-token.json
GITHUB_ACCESS_TOKEN=$(jq -r .access_token gh-device-token.json)
```

Depending on app settings and requested access, the response may also include `token_type`, `scope`, `expires_in`, `refresh_token`, and `refresh_token_expires_in`. GitHub documents `offline_access` for GitHub Apps to request expiring tokens/refresh tokens; do not assume that scope is supported for a classic OAuth App. A token response's `scope` may be empty when permissions are represented by app/user grants.

### 3. Use the access token

```bash
curl --silent --show-error --fail-with-body \
  -H "Authorization: Bearer $GITHUB_ACCESS_TOKEN" \
  -H 'Accept: application/vnd.github+json' \
  -H 'X-GitHub-Api-Version: 2026-03-10' \
  https://api.github.com/user | jq '{login, id, name, email}'
```

`X-GitHub-Api-Version` selects a version of GitHub's REST API; it does not select an OAuth protocol version. `2026-03-10` is the current REST API version. GitHub still supports `2022-11-28` through March 10, 2028, and also uses it by default when the header is omitted. See [GitHub REST API versions](https://docs.github.com/en/rest/about-the-rest-api/api-versions) for the supported version list and upgrade notes.

An access token is an OAuth credential for calling GitHub APIs. It is not an OpenID Connect ID Token; GitHub OAuth Apps do not provide an OIDC ID Token through this flow.

## Flow 2 — GitHub OAuth 2.0 Authorization Code with PKCE

Provider instructions: [GitHub web application flow](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps#web-application-flow), including its [PKCE parameters and token exchange](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps#2-users-are-redirected-back-to-your-site-by-github).

GitHub supports PKCE for OAuth Apps and strongly recommends it for public clients. GitHub supports `S256`; `plain` is not supported. PKCE binds the authorization code to a verifier held by this CLI, so an intercepted code alone cannot be exchanged. `state` separately correlates the callback to this authorization request and helps prevent CSRF.

Set the callback URI to exactly the callback configured in the GitHub OAuth App:

```bash
export GITHUB_REDIRECT_URI='http://127.0.0.1:8765/callback'
```

Generate verifier, challenge, and state. These values must remain available until code exchange:

```bash
GITHUB_CODE_VERIFIER=$(openssl rand -base64 64 | tr '+/' '-_' | tr -d '=\n' | cut -c1-64)
GITHUB_CODE_CHALLENGE=$(printf '%s' "$GITHUB_CODE_VERIFIER" | openssl dgst -sha256 -binary | openssl base64 | tr '+/' '-_' | tr -d '=\n')
GITHUB_STATE=$(openssl rand -hex 24)
```

Create the authorization URL (request only the access you need; `read:user` is sufficient for the `/user` example):

```bash
python3 - "$GITHUB_CLIENT_ID" "$GITHUB_REDIRECT_URI" "$GITHUB_CODE_CHALLENGE" "$GITHUB_STATE" <<'PY'
import sys, urllib.parse
client_id, redirect_uri, challenge, state = sys.argv[1:]
params = {
    "client_id": client_id,
    "redirect_uri": redirect_uri,
    "scope": "read:user",
    "state": state,
    "code_challenge": challenge,
    "code_challenge_method": "S256",
}
print("https://github.com/login/oauth/authorize?" + urllib.parse.urlencode(params))
PY
```

Open the printed URL in a browser and approve. GitHub redirects to the callback with `code` and `state`. If there is no listener on the chosen loopback port, the browser may display a connection error, but its address bar will contain the redirect URL. Copy the full URL locally; do not paste it into chat or a ticket. In a real CLI/app, run a loopback listener and capture the callback automatically.

Check the returned `state` against the generated value before using the code. Extract the values from the callback URL without echoing the code:

```bash
printf 'Paste the full callback URL: '
IFS= read -r GITHUB_CALLBACK_URL
eval "$(python3 - "$GITHUB_CALLBACK_URL" <<'PY'
import sys, urllib.parse, shlex
q = urllib.parse.parse_qs(urllib.parse.urlparse(sys.argv[1]).query)
for name in ("code", "state", "error", "error_description"):
    if name in q:
        print("GITHUB_CB_" + name.upper() + "=" + shlex.quote(q[name][0]))
PY
)"
test "$GITHUB_CB_STATE" = "$GITHUB_STATE" || { echo 'state mismatch; abort'; return 1 2>/dev/null || exit 1; }
```

If the callback has `error=access_denied`, the user declined. If state is missing or does not match, abort; do not exchange the code.

Exchange the short-lived, single-use authorization code. GitHub supports a JSON response when `Accept: application/json` is sent:

```bash
curl --silent --show-error --fail-with-body \
  -X POST 'https://github.com/login/oauth/access_token' \
  -H 'Accept: application/json' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "client_id=$GITHUB_CLIENT_ID" \
  --data-urlencode "client_secret=$GITHUB_CLIENT_SECRET" \
  --data-urlencode "code=$GITHUB_CB_CODE" \
  --data-urlencode "redirect_uri=$GITHUB_REDIRECT_URI" \
  --data-urlencode "code_verifier=$GITHUB_CODE_VERIFIER" > gh-code-token.json
GITHUB_ACCESS_TOKEN=$(jq -r .access_token gh-code-token.json)
```

`client_secret` is needed for the typical GitHub OAuth App token exchange, though it must not be embedded in a public application. A CLI distributing a shared secret cannot keep it confidential; PKCE protects the authorization code but does not make that secret safe. For API use, repeat the GitHub `/user` curl from Flow 1.

## Flow 3 — Google OpenID Connect Authorization Code with PKCE

Provider instructions: [Google OAuth 2.0 for Desktop Apps](https://developers.google.com/identity/protocols/oauth2/native-app) and [Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect).

OIDC is an identity layer on OAuth 2.0. The `openid` scope requests authentication and an ID Token. The access token is for APIs such as UserInfo; the ID Token carries identity claims for the client. Here we request `openid profile email` and obtain identity data from both sources.

### 1. Generate PKCE and anti-forgery values

Use a unique verifier, state, and nonce per authorization attempt. The verifier is high entropy and private; the challenge is its Base64URL-encoded SHA-256 hash. The `nonce` is returned inside the ID Token and should match the value generated here.

```bash
GOOGLE_REDIRECT_URI='http://127.0.0.1:8765/'
GOOGLE_CODE_VERIFIER=$(openssl rand -base64 64 | tr '+/' '-_' | tr -d '=\n' | cut -c1-64)
GOOGLE_CODE_CHALLENGE=$(printf '%s' "$GOOGLE_CODE_VERIFIER" | openssl dgst -sha256 -binary | openssl base64 | tr '+/' '-_' | tr -d '=\n')
GOOGLE_STATE=$(openssl rand -hex 24)
GOOGLE_NONCE=$(openssl rand -hex 24)
```

### 2. Build the authorization URL and approve

```bash
python3 - "$GOOGLE_CLIENT_ID" "$GOOGLE_REDIRECT_URI" "$GOOGLE_CODE_CHALLENGE" "$GOOGLE_STATE" "$GOOGLE_NONCE" <<'PY'
import sys, urllib.parse
client_id, redirect_uri, challenge, state, nonce = sys.argv[1:]
params = {
    "client_id": client_id,
    "redirect_uri": redirect_uri,
    "response_type": "code",
    "scope": "openid profile email",
    "state": state,
    "nonce": nonce,
    "code_challenge": challenge,
    "code_challenge_method": "S256",
}
print("https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode(params))
PY
```

Open that URL in your system browser (`open 'URL'` on macOS or `xdg-open 'URL'` on Linux, or paste it into a browser). Sign in and consent. Google redirects to the loopback URI. As in the GitHub example, without a local listener the browser may show a connection failure; copy the full redirected URL from the address bar. In a real desktop client, bind a temporary loopback HTTP listener before opening the browser.

Parse and verify the callback's `state` before proceeding:

```bash
printf 'Paste the full Google callback URL: '
IFS= read -r GOOGLE_CALLBACK_URL
eval "$(python3 - "$GOOGLE_CALLBACK_URL" <<'PY'
import sys, urllib.parse, shlex
q = urllib.parse.parse_qs(urllib.parse.urlparse(sys.argv[1]).query)
for name in ("code", "state", "error", "error_description"):
    if name in q:
        print("GOOGLE_CB_" + name.upper() + "=" + shlex.quote(q[name][0]))
PY
)"
test "$GOOGLE_CB_STATE" = "$GOOGLE_STATE" || { echo 'state mismatch; abort'; return 1 2>/dev/null || exit 1; }
```

### 3. Exchange the code for tokens

Use the same redirect URI and PKCE verifier as the authorization request. Google documents the Desktop app client secret as optional in this request. If your Cloud Console credentials provide one, this example sends it; remove that form field if omitted.

```bash
curl --silent --show-error --fail-with-body \
  -X POST 'https://oauth2.googleapis.com/token' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "client_id=$GOOGLE_CLIENT_ID" \
  --data-urlencode "client_secret=$GOOGLE_CLIENT_SECRET" \
  --data-urlencode "code=$GOOGLE_CB_CODE" \
  --data-urlencode "code_verifier=$GOOGLE_CODE_VERIFIER" \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode "redirect_uri=$GOOGLE_REDIRECT_URI" > google-token.json

GOOGLE_ACCESS_TOKEN=$(jq -r .access_token google-token.json)
GOOGLE_ID_TOKEN=$(jq -r .id_token google-token.json)
```

Typical token response fields include `access_token`, `token_type`, `expires_in`, `scope`, `id_token`, and sometimes `refresh_token`. The access token authorizes resource requests. The ID Token is a signed JWT. A refresh token may be omitted, especially if consent was previously granted; refresh-token behavior is not needed for this walkthrough.

### 4. Decode the ID Token payload for learning

See Google's [ID Token validation guidance](https://developers.google.com/identity/openid-connect/openid-connect#validatinganidtoken) for the production checks that go beyond decoding.

A JWT has three Base64URL segments: header, payload, and signature. Decoding the payload is **not verification**. This command decodes the claims for inspection with Python 3 (available by default on many systems, but install it if needed):

```bash
python3 - "$GOOGLE_ID_TOKEN" <<'PY'
import sys, json, base64
token = sys.argv[1]
parts = token.split('.')
if len(parts) != 3:
    raise SystemExit("Not a three-part JWT")
def decode(part):
    part += "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part))
print("JWT header:")
print(json.dumps(decode(parts[0]), indent=2))
print("JWT payload (claims):")
print(json.dumps(decode(parts[1]), indent=2))
PY
```

Claims to inspect include:

| Claim | What it means / what to check |
|---|---|
| `iss` | Issuer; Google commonly returns `https://accounts.google.com`. |
| `sub` | Stable, unique subject identifier for this Google account. Use this as the account key, not email. |
| `aud` | Intended audience; should include your Google OAuth client ID. |
| `exp`, `iat` | Expiration and issue timestamps (Unix seconds). Reject expired tokens. |
| `nonce` | Must equal `$GOOGLE_NONCE`, binding this ID Token to the login request. |
| `email`, `email_verified` | Present with the `email` scope; treat email as an attribute, not the durable identifier. |
| `name`, `picture`, `given_name`, `family_name` | Profile claims may appear with `profile`; availability depends on account data and consent. |

For production, validate the ID Token signature against Google's JWKS, along with issuer, audience, expiry, and nonce. The discovery document at `https://accounts.google.com/.well-known/openid-configuration` supplies the current `jwks_uri`, `token_endpoint`, and `userinfo_endpoint`. Google's `tokeninfo` endpoint can help debug a token, but decoding alone and `tokeninfo` alone are not a substitute for complete local validation in production.

Optional debug check:

```bash
curl --silent --show-error --fail-with-body --get \
  --data-urlencode "id_token=$GOOGLE_ID_TOKEN" \
  https://oauth2.googleapis.com/tokeninfo | jq .
```

### 5. Fetch the OIDC UserInfo claims

Endpoint and claims reference: [Google OpenID Connect API reference](https://developers.google.com/identity/openid-connect/reference#userinfo).

```bash
curl --silent --show-error --fail-with-body \
  -H "Authorization: Bearer $GOOGLE_ACCESS_TOKEN" \
  https://openidconnect.googleapis.com/v1/userinfo | jq .
```

UserInfo is a protected resource requested with the **access token**, not the ID Token. Compare its `sub` to the ID Token's `sub`; OIDC requires that they identify the same user. Common fields include `sub`, `name`, `given_name`, `family_name`, `picture`, `email`, and `email_verified`. A claim may be absent if it was not requested, not available, or not shared.

## What each flow demonstrated

| Flow | Browser role | Credential exchanged for token | Result |
|---|---|---|---|
| GitHub Device Authorization | Enter a short user code and approve | `device_code` + Device Grant `grant_type` | GitHub API access token |
| GitHub Authorization Code + PKCE | Approve; callback returns a one-time `code` | Code + client credentials + `code_verifier` | GitHub API access token |
| Google OIDC Authorization Code + PKCE | Sign in/consent; callback returns a one-time `code` | Code + client ID (+ optional desktop secret) + `code_verifier` | Access token, ID Token, optionally refresh token |

## Clean up

These files contain bearer tokens or temporary authorization values. After the exercise, revoke app access from the provider account settings if appropriate, unset variables, and remove local response files:

```bash
unset GITHUB_DEVICE_CODE GITHUB_USER_CODE GITHUB_ACCESS_TOKEN GITHUB_CODE_VERIFIER GITHUB_CODE_CHALLENGE GITHUB_STATE
unset GOOGLE_ACCESS_TOKEN GOOGLE_ID_TOKEN GOOGLE_CODE_VERIFIER GOOGLE_CODE_CHALLENGE GOOGLE_STATE GOOGLE_NONCE
rm -f gh-device.json gh-device-token.json gh-code-token.json google-token.json
```

## Provider references

- [GitHub: Authorizing OAuth apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps) — authorization code, PKCE, device flow, and access-token exchange.
- [GitHub: Best practices for creating an OAuth app](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/best-practices-for-creating-an-oauth-app) — public clients, secrets, and device flow considerations.
- [GitHub REST API versions](https://docs.github.com/en/rest/about-the-rest-api/api-versions) — supported REST API versions and retirement policy.
- [Google: OAuth 2.0 for Desktop Apps](https://developers.google.com/identity/protocols/oauth2/native-app) — loopback redirect and installed-app PKCE.
- [Google: OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect) — OIDC scopes, ID Tokens, UserInfo, discovery, and token validation.
- [Google: OpenID Connect API reference](https://developers.google.com/identity/openid-connect/reference) — claims and UserInfo endpoint.
