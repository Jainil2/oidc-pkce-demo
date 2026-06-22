/**
 * Tests for the PKCE helper. Run: node pkce.test.js
 * No test framework needed — keeps the repo dependency-light and the logic obvious.
 */
const crypto = require("crypto");
const assert = require("assert");
const { createPkcePair, base64url } = require("./pkce");

// 1. The challenge must equal base64url(SHA-256(verifier)) with the S256 method.
{
  const { codeVerifier, codeChallenge } = createPkcePair();
  const recomputed = base64url(crypto.createHash("sha256").update(codeVerifier).digest());
  assert.strictEqual(codeChallenge, recomputed, "challenge must be S256 of verifier");
}

// 2. base64url output must contain no '+', '/', or '=' padding (RFC 4648 §5).
{
  const out = base64url(Buffer.from([251, 252, 253, 254, 255]));
  assert.ok(!/[+/=]/.test(out), "base64url must be URL-safe with no padding");
}

// 3. Verifier length must satisfy RFC 7636 (43-128 chars).
{
  const { codeVerifier } = createPkcePair();
  assert.ok(codeVerifier.length >= 43 && codeVerifier.length <= 128, "verifier length in range");
}

// 4. Two pairs must differ (high entropy, not deterministic).
{
  const a = createPkcePair();
  const b = createPkcePair();
  assert.notStrictEqual(a.codeVerifier, b.codeVerifier, "verifiers must be random");
}

console.log("All PKCE tests passed.");
