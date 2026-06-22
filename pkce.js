/**
 * PKCE (Proof Key for Code Exchange, RFC 7636) primitives.
 *
 * Kept dependency-free and separate from the HTTP layer so the security-critical
 * logic can be unit-tested with no install step and reused anywhere.
 */
const crypto = require("crypto");

/** base64url encoding (RFC 4648 §5): URL-safe, no padding. */
function base64url(buf) {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Create a PKCE pair.
 * The challenge is base64url(SHA-256(verifier)). The verifier stays on our side
 * until the token exchange, so intercepting the authorization code is not enough
 * to redeem it — this is the attack PKCE defends against.
 */
function createPkcePair() {
  const codeVerifier = base64url(crypto.randomBytes(32)); // 43 chars, within RFC 7636's 43-128
  const codeChallenge = base64url(crypto.createHash("sha256").update(codeVerifier).digest());
  return { codeVerifier, codeChallenge, codeChallengeMethod: "S256" };
}

/** A high-entropy, single-use anti-CSRF token for the `state` parameter. */
function createState() {
  return base64url(crypto.randomBytes(16));
}

module.exports = { base64url, createPkcePair, createState };
