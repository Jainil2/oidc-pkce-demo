/**
 * Minimal OAuth 2.0 / OpenID Connect Authorization Code + PKCE flow.
 *
 * This implements the *client* side of an Authorization Code flow with PKCE
 * (RFC 7636), the recommended flow for apps that cannot keep a secret safe in
 * the browser. The goal is to show each security-relevant step explicitly,
 * with comments explaining WHY each check matters — not to be a production SDK.
 *
 * Flow:
 *   1. /login   -> generate code_verifier + code_challenge + state, redirect to IdP
 *   2. IdP authenticates the user and redirects back to /callback?code=...&state=...
 *   3. /callback -> verify state, exchange code (+ code_verifier) for tokens
 */
const express = require("express");
const { base64url, createPkcePair, createState } = require("./pkce");

const app = express();

// --- Configuration (point these at any OIDC provider) ---
const CONFIG = {
  issuer: process.env.OIDC_ISSUER || "https://example-idp.com",
  authorizationEndpoint: process.env.OIDC_AUTH_ENDPOINT || "https://example-idp.com/authorize",
  tokenEndpoint: process.env.OIDC_TOKEN_ENDPOINT || "https://example-idp.com/oauth/token",
  clientId: process.env.OIDC_CLIENT_ID || "demo-client-id",
  redirectUri: process.env.OIDC_REDIRECT_URI || "http://localhost:3000/callback",
  scope: "openid profile email",
};

// In a real app these transient values live in a server-side session keyed by a
// secure cookie. An in-memory map keeps this demo single-file and readable.
const pendingAuth = new Map(); // state -> { codeVerifier, createdAt }

app.get("/login", (req, res) => {
  const { codeVerifier, codeChallenge } = createPkcePair();

  // `state` is an anti-CSRF token. We check it on the way back to ensure the
  // callback corresponds to a login WE initiated, not one forged by an attacker.
  const state = createState();
  pendingAuth.set(state, { codeVerifier, createdAt: Date.now() });

  const params = new URLSearchParams({
    response_type: "code",
    client_id: CONFIG.clientId,
    redirect_uri: CONFIG.redirectUri,
    scope: CONFIG.scope,
    state,
    code_challenge: codeChallenge,
    code_challenge_method: "S256", // never "plain" — S256 is the secure method
  });

  res.redirect(`${CONFIG.authorizationEndpoint}?${params.toString()}`);
});

app.get("/callback", async (req, res) => {
  const { code, state, error } = req.query;

  if (error) return res.status(400).send(`Authorization failed: ${error}`);
  if (!code || !state) return res.status(400).send("Missing code or state");

  // 1. Validate state (CSRF protection). Reject anything we didn't initiate.
  const entry = pendingAuth.get(state);
  if (!entry) return res.status(400).send("Invalid or expired state");
  pendingAuth.delete(state); // one-time use

  // 2. Reject stale authorizations (limits the replay window).
  if (Date.now() - entry.createdAt > 5 * 60 * 1000) {
    return res.status(400).send("Authorization expired");
  }

  // 3. Exchange the code + verifier for tokens. The IdP recomputes
  //    SHA-256(code_verifier) and compares it to the challenge it stored at /login.
  try {
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: CONFIG.redirectUri,
      client_id: CONFIG.clientId,
      code_verifier: entry.codeVerifier,
    });

    const resp = await fetch(CONFIG.tokenEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });

    if (!resp.ok) {
      const text = await resp.text();
      return res.status(502).send(`Token exchange failed: ${text}`);
    }

    const tokens = await resp.json();
    // tokens.id_token (a JWT) should still be validated: signature against the
    // IdP's JWKS, plus `iss`, `aud`, `exp`, and `nonce` claims. See README.
    res.json({
      message: "Token exchange succeeded. Validate the id_token before trusting it.",
      received: Object.keys(tokens),
    });
  } catch (err) {
    res.status(500).send(`Unexpected error: ${err.message}`);
  }
});

app.get("/", (_req, res) => res.send('OIDC PKCE demo. Start at <a href="/login">/login</a>.'));

if (require.main === module) {
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log(`Listening on http://localhost:${port}`));
}

module.exports = { app };
