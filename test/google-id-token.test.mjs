// Tests der Vorlage (ArmagnacDE/shipping@2bd771a3, test/google-id-token.test.mjs) für src/index.js: Prüfung des
// Google-ID-Tokens, vor allem der hd-Claim (Workspace-Konto statt privates Google-Konto mit Firmenadresse).
// Ohne Netz: eigener Aussteller (test/helpers/google-token.mjs). Gegenüber der Vorlage nur Importpfade und neutrale
// Beispieldomains (example.com statt echter Adressen).

import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { verifyGoogleIdToken, checkClaims, decodeIdToken, bearerToken, keysTtlMs, IdTokenError, MAX_TOKEN_LENGTH, KEYS_MIN_TTL_MS, KEYS_MAX_TTL_MS, KEYS_MAX_STALE_MS } from '../src/index.js';
import { testIssuer, testKeys, TEST_CLIENT_ID, TEST_DOMAIN } from './helpers/google-token.mjs';

const iss = testIssuer();
const keys = testKeys(iss);
const opts = (over = {}) => ({ keys, clientId: TEST_CLIENT_ID, email: 'user@example.com', domain: TEST_DOMAIN, ...over });
const code = async (p, c) => {
  await assert.rejects(p, (e) => { assert.ok(e instanceof IdTokenError, e.message); assert.equal(e.code, c, e.message); return true; });
};

test('gültiges Workspace-Token: Identität mit sub, E-Mail klein, hd', async () => {
  const who = await verifyGoogleIdToken(iss.token({ email: 'User@Example.com' }), opts({ email: ' user@EXAMPLE.com ' }));
  assert.deepEqual(who, { sub: '1000001', email: 'user@example.com', hd: 'example.com' });
});

test('teuerster Fehler: privates Google-Konto mit @example.com-Adresse (kein hd) kommt nicht durch', async () => {
  await code(verifyGoogleIdToken(iss.token({ hd: undefined }), opts()), 'hd');
  await code(verifyGoogleIdToken(iss.token({ hd: 'other.example' }), opts()), 'hd');
  // Workspace-Konto einer anderen Domain mit einer Adresse auf @example.com (Alias einer fremden Organisation)
  await code(verifyGoogleIdToken(iss.token({ hd: 'other.example', email: 'x@example.com' }), opts({ email: 'x@example.com' })), 'hd');
  // hd stimmt, Adresse liegt aber auf einer anderen Domain
  await code(verifyGoogleIdToken(iss.token({ email: 'x@gmail.com' }), opts({ email: 'x@gmail.com' })), 'hd');
});

test('Signatur: fremder Schlüssel, verändertes Token, alg none/HS256, unbekannte kid', async () => {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  await code(verifyGoogleIdToken(iss.token({}, { key: privateKey }), opts()), 'signature');
  const [h, , s] = iss.token().split('.');
  const forged = Buffer.from(JSON.stringify({ iss: 'https://accounts.google.com', aud: TEST_CLIENT_ID, sub: '1', email: 'user@example.com', email_verified: true, hd: 'example.com', iat: 1, exp: 9e9 })).toString('base64url');
  await code(verifyGoogleIdToken(`${h}.${forged}.${s}`, opts()), 'signature');
  await code(verifyGoogleIdToken(iss.token({}, { header: { alg: 'none' } }), opts()), 'alg');
  await code(verifyGoogleIdToken(iss.token({}, { header: { alg: 'HS256' } }), opts()), 'alg');
  await code(verifyGoogleIdToken(iss.token({}, { header: { kid: undefined } }), opts()), 'kid');
  await code(verifyGoogleIdToken(iss.token({}, { header: { kid: 'fremd' } }), opts()), 'kid');
});

test('Inhalt: Aussteller, Empfänger, Ablauf, Zukunft, bestätigte und passende E-Mail, sub', async () => {
  await code(verifyGoogleIdToken(iss.token({ iss: 'https://evil.example' }), opts()), 'iss');
  await code(verifyGoogleIdToken(iss.token({ aud: 'andere.apps.googleusercontent.com' }), opts()), 'aud');
  await code(verifyGoogleIdToken(iss.token({ aud: [TEST_CLIENT_ID] }), opts()), 'aud');
  const now = Date.now();
  await code(verifyGoogleIdToken(iss.token({ exp: Math.floor(now / 1000) - 61 }), opts()), 'expired');
  assert.ok(await verifyGoogleIdToken(iss.token({ exp: Math.floor(now / 1000) - 30 }), opts()), '30 s nach Ablauf noch in der Toleranz');
  await code(verifyGoogleIdToken(iss.token({ iat: Math.floor(now / 1000) + 300 }), opts()), 'iat');
  await code(verifyGoogleIdToken(iss.token({ email_verified: false }), opts()), 'email-unverified');
  await code(verifyGoogleIdToken(iss.token({ email_verified: 'true' }), opts()), 'email-unverified');
  await code(verifyGoogleIdToken(iss.token({ email: 'anna@example.com' }), opts()), 'email-mismatch');
  await code(verifyGoogleIdToken(iss.token(), opts({ email: undefined })), 'email-mismatch');
  await code(verifyGoogleIdToken(iss.token({ sub: '' }), opts()), 'sub');
  assert.ok(await verifyGoogleIdToken(iss.token({ iss: 'accounts.google.com' }), opts()), 'iss ohne https ist bei Google zulässig');
});

test('Form: kaputte, zu lange und leere Tokens; Bearer-Kopfzeile', async () => {
  for (const t of ['', 'a.b', 'a.b.c.d', 'ä.b.c', '!!.e30.x', null, 42, 'x'.repeat(MAX_TOKEN_LENGTH + 1)]) {
    await code(verifyGoogleIdToken(t, opts()), 'malformed');
  }
  await code(verifyGoogleIdToken(`${Buffer.from('[1]').toString('base64url')}.e30.abc`, opts()), 'malformed');
  assert.throws(() => decodeIdToken('e30.bm9qc29u.abc'), (e) => e.code === 'malformed');
  assert.equal(bearerToken('Bearer abc.def.ghi'), 'abc.def.ghi');
  for (const h of [undefined, '', 'Basic abc', 'Bearer', 'Bearer a b', 'bearer abc']) assert.equal(bearerToken(h), null, String(h));
});

test('hd-Regel workspaceDomains: Freelancer ohne hd ja, @example.com ohne hd nein', () => {
  const now = Date.now();
  const c = (claims) => ({ iss: 'https://accounts.google.com', aud: TEST_CLIENT_ID, sub: '5', email_verified: true, iat: Math.floor(now / 1000), exp: Math.floor(now / 1000) + 600, ...claims });
  const g = (claims, email) => checkClaims(c(claims), { clientId: TEST_CLIENT_ID, email, workspaceDomains: ['example.com'], nowMs: now });
  assert.equal(g({ email: 'freelancer@gmail.com' }, 'freelancer@gmail.com').hd, null);
  assert.equal(g({ email: 'pr@agency.example', hd: 'agency.example' }, 'pr@agency.example').hd, 'agency.example');
  assert.equal(g({ email: 'user@example.com', hd: 'example.com' }, 'user@example.com').hd, 'example.com');
  assert.throws(() => g({ email: 'user@example.com' }, 'user@example.com'), (e) => e.code === 'hd');
  assert.throws(() => g({ email: 'x@gmail.com', hd: 'example.com' }, 'x@gmail.com'), (e) => e.code === 'hd');
  assert.throws(() => checkClaims(c({ email: 'a@b.example' }), { clientId: TEST_CLIENT_ID, email: 'a@b.example', nowMs: now }), (e) => e.code === 'config', 'ohne hd-Regel: Konfigurationsfehler');
});

test('Schlüssel: Zwischenspeicher, unbekannte kid lädt höchstens einmal je Minute nach, Ausfall = keys-unavailable', async () => {
  let t = 1_000_000;
  const clock = () => t;
  let down = false;
  const a = testIssuer('k-a');
  const k = testKeys(a, { clock, fail: () => down });
  const o = { keys: k, clientId: TEST_CLIENT_ID, email: 'user@example.com', domain: TEST_DOMAIN, nowMs: Date.now() };
  await verifyGoogleIdToken(a.token(), o);
  await verifyGoogleIdToken(a.token(), o);
  assert.equal(k.calls.n, 1, 'zweites Token aus dem Speicher');
  const b = testIssuer('k-b');
  await code(verifyGoogleIdToken(b.token(), o), 'kid');
  assert.equal(k.calls.n, 1, 'unbekannte kid direkt nach dem Laden: kein zweiter Abruf (Drossel)');
  t += 61_000;
  await code(verifyGoogleIdToken(b.token(), o), 'kid');
  assert.equal(k.calls.n, 2, 'unbekannte kid nach einer Minute: ein Nachladen');
  await code(verifyGoogleIdToken(b.token(), o), 'kid');
  assert.equal(k.calls.n, 2, 'gleich danach kein weiteres Nachladen (Drossel)');
  t += 61_000;
  await code(verifyGoogleIdToken(b.token(), o), 'kid');
  assert.equal(k.calls.n, 3, 'nach einer Minute wieder');
  // Abruf scheitert nach Ablauf des Speichers: alte Schlüssel bleiben gültig
  down = true;
  t += 30_000_000;
  await verifyGoogleIdToken(a.token(), o);
  // im Ausfall höchstens ein Abruf je Minute, nicht je Anfrage
  const n0 = k.calls.n;
  for (let i = 0; i < 10; i++) await verifyGoogleIdToken(a.token(), o);
  assert.equal(k.calls.n, n0, 'zehn Anfragen im Ausfall, kein weiterer Abruf in derselben Minute');
  t += 61_000;
  await verifyGoogleIdToken(a.token(), o);
  assert.equal(k.calls.n, n0 + 1, 'nach einer Minute wieder ein Versuch');
  // alte Schlüssel nicht unbegrenzt: über 24 h nach Fristende → keys-unavailable
  t += KEYS_MAX_STALE_MS + 1;
  await code(verifyGoogleIdToken(a.token(), o), 'keys-unavailable');
  // ganz ohne Schlüssel: keys-unavailable (fail closed)
  const empty = testKeys(a, { clock, fail: () => true });
  await code(verifyGoogleIdToken(a.token(), { ...o, keys: empty }), 'keys-unavailable');
});

test('keysTtlMs: Cache-Control begrenzt auf 5 min bis 24 h, ohne Angabe 1 h', () => {
  assert.equal(keysTtlMs('public, max-age=19000, must-revalidate'), 19_000_000);
  assert.equal(keysTtlMs('max-age=1'), KEYS_MIN_TTL_MS);
  assert.equal(keysTtlMs('max-age=9999999'), KEYS_MAX_TTL_MS);
  assert.equal(keysTtlMs(null), 3600_000);
});
