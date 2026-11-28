// Test-Aussteller (Einstieg google-id-token/test-issuer): neutrale Standardwerte, Domain und Adresse wählbar, damit
// nutzende Apps ihre eigenen Auth-Tests mit ihrer Domain fahren, ohne dass das öffentliche Paket echte Adressen enthält.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decodeIdToken, verifyGoogleIdToken } from '../src/index.js';
import { testIssuer, testKeys, TEST_CLIENT_ID, TEST_DOMAIN, TEST_EMAIL } from './helpers/google-token.mjs';

test('Standardwerte sind neutrale Beispielwerte (example.com)', () => {
  assert.equal(TEST_DOMAIN, 'example.com');
  assert.equal(TEST_EMAIL, 'user@example.com');
  const { claims } = decodeIdToken(testIssuer().token());
  assert.equal(claims.hd, TEST_DOMAIN);
  assert.equal(claims.email, TEST_EMAIL);
});

test('Domain und Adresse je Aussteller wählbar; das Token besteht die Prüfung mit dieser Domain', async () => {
  const iss = testIssuer('k-own', { domain: 'example.org', email: 'anna@example.org' });
  const { claims } = decodeIdToken(iss.token());
  assert.equal(claims.hd, 'example.org');
  assert.equal(claims.email, 'anna@example.org');
  const who = await verifyGoogleIdToken(iss.token(), { keys: testKeys(iss), clientId: TEST_CLIENT_ID, email: 'anna@example.org', domain: 'example.org' });
  assert.deepEqual(who, { sub: '1000001', email: 'anna@example.org', hd: 'example.org' });
});

test('nur domain angegeben: Standardadresse liegt auf dieser Domain, Token ist gültig', async () => {
  const iss = testIssuer('k-dom', { domain: 'example.org' });
  assert.equal(decodeIdToken(iss.token()).claims.email, 'user@example.org');
  assert.ok(await verifyGoogleIdToken(iss.token(), { keys: testKeys(iss), clientId: TEST_CLIENT_ID, email: 'user@example.org', domain: 'example.org' }));
});
