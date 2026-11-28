// Test-Aussteller (Einstieg google-id-token/test-issuer): eigener „Google“-Aussteller mit RSA-Schlüssel, damit Tests und
// E2E echte RS256-Signaturen prüfen, ohne Netz. Schlüssel entstehen bei jedem Aufruf neu. Nie im Dienst verwenden.

import { generateKeyPairSync, sign } from 'node:crypto';
import { createGoogleKeys } from '../../src/index.js';

export const TEST_CLIENT_ID = '123456789-test.apps.googleusercontent.com';
export const TEST_DOMAIN = 'example.com';
export const TEST_EMAIL = 'user@example.com';

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

/**
 * Schlüsselpaar mit kid; `jwks` wie unter https://www.googleapis.com/oauth2/v3/certs.
 * `domain` und `email` sind die Standardwerte für `hd` und `email` in jedem Token dieses Ausstellers
 * (ohne `email`: `user@<domain>`).
 */
export function testIssuer(kid = 'test-key-1', { domain = TEST_DOMAIN, email = domain === TEST_DOMAIN ? TEST_EMAIL : `user@${domain}` } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' };
  return {
    kid, privateKey, jwks: { keys: [jwk] },
    /** Signiertes Token; `claims` überschreibt die Standardwerte, `header` den Kopf. */
    token(claims = {}, { header = {}, key = privateKey, nowMs = Date.now() } = {}) {
      const now = Math.floor(nowMs / 1000);
      const body = { iss: 'https://accounts.google.com', aud: TEST_CLIENT_ID, azp: TEST_CLIENT_ID, sub: '1000001', email,
        email_verified: true, hd: domain, iat: now - 10, exp: now + 3590, ...claims };
      for (const [k, v] of Object.entries(body)) if (v === undefined) delete body[k];
      const input = `${b64({ alg: 'RS256', kid, typ: 'JWT', ...header })}.${b64(body)}`;
      return `${input}.${sign('RSA-SHA256', Buffer.from(input), key).toString('base64url')}`;
    },
  };
}

/** Schlüssel-Quelle mit Attrappe statt fetch; zählt Abrufe. `fail` = Abruf scheitert. */
export function testKeys(issuers, { clock = () => Date.now(), fail = () => false, cacheControl = 'public, max-age=20000' } = {}) {
  const calls = { n: 0 };
  const keys = createGoogleKeys({
    clock,
    fetch: async () => {
      calls.n++;
      if (fail()) throw new Error('offline');
      const list = (Array.isArray(issuers) ? issuers : [issuers]).flatMap((i) => i.jwks.keys);
      return { ok: true, status: 200, headers: { get: (h) => (h === 'cache-control' ? cacheControl : null) }, json: async () => ({ keys: list }) };
    },
  });
  keys.calls = calls;
  return keys;
}
