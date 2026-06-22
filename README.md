# oidc-pkce-demo

A minimal, readable implementation of the **OAuth 2.0 / OpenID Connect Authorization Code flow with PKCE** (RFC 7636) — the recommended flow for browser and mobile apps that can't safely hold a client secret.

The goal is clarity: every security-relevant step is small and commented, so you can see *why* each check exists rather than hiding it inside an SDK.

## What it shows

- Generating a PKCE `code_verifier` + `code_challenge` (S256, never `plain`)
- Using `state` as a single-use anti-CSRF token
- Exchanging the authorization code **plus** the verifier for tokens
- Where `id_token` (JWT) validation belongs — signature via JWKS, plus `iss` / `aud` / `exp` / `nonce`

## Run

```bash
npm install
npm start        # serves the flow at http://localhost:3000
npm test         # runs the PKCE unit tests (no install needed for these)
```

Point it at any OIDC provider with environment variables:

```bash
OIDC_ISSUER, OIDC_AUTH_ENDPOINT, OIDC_TOKEN_ENDPOINT,
OIDC_CLIENT_ID, OIDC_REDIRECT_URI
```

## Files

| File | Purpose |
|------|---------|
| `pkce.js` | Dependency-free PKCE + state primitives (the security core) |
| `server.js` | Express routes wiring the flow together |
| `pkce.test.js` | Unit tests proving the challenge is `S256(verifier)` and is URL-safe |

## Notes / production hardening

This is a learning demo. For production: store transient `state`/`code_verifier`
in a server-side session keyed by a `HttpOnly`, `Secure`, `SameSite` cookie;
fully validate the `id_token`; and add a `nonce` to bind the token to the session.
