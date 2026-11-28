// Googles Prüfliste für ID-Tokens als Grenzfall-Tests, ergänzend zu test/google-id-token.test.mjs.
// Quelle der Liste: https://developers.google.com/identity/openid-connect/openid-connect#validatinganidtoken
// (Signatur, iss, aud = eigene Client-ID, exp, hd bei Beschränkung auf eine Workspace-Domain). Die Blöcke sind mit einer
// Mutationsprobe belegt: Wird die jeweilige Prüfung in src/index.js entfernt oder abgeschwächt, wird der Block rot.
// Zwei Fälle fehlen in den Tests der Vorlage: exp ohne Typprüfung und Adresse nur „endet auf domain“.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verifyGoogleIdToken, IdTokenError, DEFAULT_SKEW_S } from '../src/index.js';
import { testIssuer, testKeys, TEST_CLIENT_ID, TEST_DOMAIN } from './helpers/google-token.mjs';

const NOW_MS = Date.UTC(2026, 10, 28, 12, 0, 0);
const NOW = NOW_MS / 1000;
const iss = testIssuer('kid-checklist');
const keys = testKeys(iss, { clock: () => NOW_MS });
const tok = (claims = {}, o = {}) => iss.token(claims, { nowMs: NOW_MS, ...o });
const opts = (over = {}) => ({ keys, clientId: TEST_CLIENT_ID, email: 'user@example.com', domain: TEST_DOMAIN, nowMs: NOW_MS, ...over });
const code = async (p, c) => {
  await assert.rejects(p, (e) => { assert.ok(e instanceof IdTokenError, e.message); assert.equal(e.code, c, e.message); return true; });
};

test('Signatur: abgeschnitten, Nullen, leer, Kopf getauscht, alg klein geschrieben', async () => {
  const [h, p, s] = tok().split('.');
  await code(verifyGoogleIdToken(`${h}.${p}.${s.slice(0, -4)}`, opts()), 'signature');
  await code(verifyGoogleIdToken(`${h}.${p}.${'A'.repeat(s.length)}`, opts()), 'signature');
  await code(verifyGoogleIdToken(`${h}.${p}.`, opts()), 'malformed'); // leerer dritter Teil
  // Kopf eines anderen gültigen Tokens: signiert ist Kopf + Inhalt, also passt die Signatur nicht mehr
  const [h2] = tok({}, { header: { typ: 'at+jwt' } }).split('.');
  await code(verifyGoogleIdToken(`${h2}.${p}.${s}`, opts()), 'signature');
  await code(verifyGoogleIdToken(tok({}, { header: { alg: 'rs256' } }), opts()), 'alg');
});

test('iss: fehlt, http statt https, Subdomain, Liste', async () => {
  for (const v of [undefined, 'http://accounts.google.com', 'https://accounts.google.com.evil.example', 'https://evil.accounts.google.com', ['https://accounts.google.com']]) {
    await code(verifyGoogleIdToken(tok({ iss: v }), opts()), 'iss');
  }
});

test('aud: fehlt, Präfix, Groß-/Kleinschreibung, Client-ID fehlt in der Konfiguration', async () => {
  for (const v of [undefined, TEST_CLIENT_ID.slice(0, -1), TEST_CLIENT_ID.toUpperCase(), `${TEST_CLIENT_ID} `]) {
    await code(verifyGoogleIdToken(tok({ aud: v }), opts()), 'aud');
  }
  // azp allein genügt nicht: Google prüft aud
  await code(verifyGoogleIdToken(tok({ aud: 'andere.apps.googleusercontent.com', azp: TEST_CLIENT_ID }), opts()), 'aud');
  await code(verifyGoogleIdToken(tok(), opts({ clientId: '' })), 'config');
});

test('exp: Grenze der Toleranz sekundengenau, fehlt, als Text', async () => {
  assert.ok(await verifyGoogleIdToken(tok({ exp: NOW - DEFAULT_SKEW_S }), opts()), 'genau an der Toleranzgrenze noch gültig');
  await code(verifyGoogleIdToken(tok({ exp: NOW - DEFAULT_SKEW_S - 1 }), opts()), 'expired');
  await code(verifyGoogleIdToken(tok({ exp: undefined }), opts()), 'expired');
  await code(verifyGoogleIdToken(tok({ exp: String(NOW + 600) }), opts()), 'expired');
  await code(verifyGoogleIdToken(tok({ exp: NOW - 1 }), opts({ skewS: 0 })), 'expired');
  await code(verifyGoogleIdToken(tok({ iat: undefined }), opts()), 'iat');
});

test('hd: Subdomain, Groß-/Kleinschreibung, Adresse auf Subdomain, Domain-Konfiguration ungültig', async () => {
  await code(verifyGoogleIdToken(tok({ hd: 'mail.example.com' }), opts()), 'hd');
  await code(verifyGoogleIdToken(tok({ hd: 'example.com.evil.example' }), opts()), 'hd');
  await code(verifyGoogleIdToken(tok({ hd: '' }), opts()), 'hd');
  await code(verifyGoogleIdToken(tok({ hd: ['example.com'] }), opts()), 'hd');
  await code(verifyGoogleIdToken(tok({ email: 'x@mail.example.com' }), opts({ email: 'x@mail.example.com' })), 'hd');
  await code(verifyGoogleIdToken(tok({ email: 'x@evilexample.com' }), opts({ email: 'x@evilexample.com' })), 'hd');
  assert.equal((await verifyGoogleIdToken(tok({ hd: 'EXAMPLE.COM' }), opts())).hd, 'example.com');
  await code(verifyGoogleIdToken(tok(), opts({ domain: 'example' })), 'config');
  await code(verifyGoogleIdToken(tok(), opts({ domain: '' })), 'config');
});

