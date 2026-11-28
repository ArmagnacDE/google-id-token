// Härtung v1.0.0 gegenüber der Vorlage: `exp` und `iat` müssen endliche ganze Zahlen sein (Number.isSafeInteger).
// Vorher galt jede JavaScript-Zahl: JSON `1e309` wird beim Parsen zu Infinity und ein so signiertes Token liefe nie ab,
// `-1e309` (−Infinity) als `iat` bestünde „nicht aus der Zukunft“, NaN bestünde beide Vergleiche. Ohne Googles Signatur
// nicht ausnutzbar, aber die Prüfung soll nicht vom Aussteller abhängen. Die Fehlercodes bleiben `expired` und `iat`.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sign } from 'node:crypto';
import { verifyGoogleIdToken, checkClaims, IdTokenError } from '../src/index.js';
import { testIssuer, testKeys, TEST_CLIENT_ID, TEST_DOMAIN, TEST_EMAIL } from './helpers/google-token.mjs';

const NOW_MS = Date.UTC(2026, 10, 28, 12, 0, 0);
const NOW = NOW_MS / 1000;
const iss = testIssuer('kid-hardening');
const keys = testKeys(iss, { clock: () => NOW_MS });
const opts = { keys, clientId: TEST_CLIENT_ID, email: TEST_EMAIL, domain: TEST_DOMAIN, nowMs: NOW_MS };
const b64 = (s) => Buffer.from(s).toString('base64url');

/** Signiertes Token mit wörtlichem JSON für exp und iat (JSON.stringify kann Infinity nicht ausdrücken). */
function rawToken({ exp = String(NOW + 600), iat = String(NOW - 10) } = {}) {
  const body = `{"iss":"https://accounts.google.com","aud":"${TEST_CLIENT_ID}","sub":"1000001","email":"${TEST_EMAIL}",`
    + `"email_verified":true,"hd":"${TEST_DOMAIN}","iat":${iat},"exp":${exp}}`;
  const input = `${b64(JSON.stringify({ alg: 'RS256', kid: iss.kid, typ: 'JWT' }))}.${b64(body)}`;
  return `${input}.${sign('RSA-SHA256', Buffer.from(input), iss.privateKey).toString('base64url')}`;
}
const code = async (p, c) => {
  await assert.rejects(p, (e) => { assert.ok(e instanceof IdTokenError, e.message); assert.equal(e.code, c, e.message); return true; });
};

test('Gegenprobe: wörtlich gebautes Token mit ganzen Zahlen ist gültig', async () => {
  assert.equal((await verifyGoogleIdToken(rawToken(), opts)).email, TEST_EMAIL);
});

test('exp: signiertes 1e309 (Infinity), 1e20 (keine sichere ganze Zahl) und Bruchzahl werden abgelehnt', async () => {
  await code(verifyGoogleIdToken(rawToken({ exp: '1e309' }), opts), 'expired');
  await code(verifyGoogleIdToken(rawToken({ exp: '1e20' }), opts), 'expired');
  await code(verifyGoogleIdToken(rawToken({ exp: String(NOW + 600.5) }), opts), 'expired');
});

test('iat: signiertes -1e309 (−Infinity) und Bruchzahl werden abgelehnt', async () => {
  await code(verifyGoogleIdToken(rawToken({ iat: '-1e309' }), opts), 'iat');
  await code(verifyGoogleIdToken(rawToken({ iat: String(NOW - 10.5) }), opts), 'iat');
  await code(verifyGoogleIdToken(rawToken({ iat: '-9007199254740993' }), opts), 'iat'); // unter MIN_SAFE_INTEGER
});

test('Toleranz unverändert: iat genau skewS in der Zukunft gilt, eine Sekunde mehr nicht', async () => {
  assert.ok(await verifyGoogleIdToken(rawToken({ iat: String(NOW + 60) }), opts));
  await code(verifyGoogleIdToken(rawToken({ iat: String(NOW + 61) }), opts), 'iat');
});

test('checkClaims: NaN und Infinity in exp oder iat werden abgelehnt', () => {
  const c = (over) => ({ iss: 'https://accounts.google.com', aud: TEST_CLIENT_ID, sub: '5', email: TEST_EMAIL, email_verified: true,
    hd: TEST_DOMAIN, iat: NOW - 10, exp: NOW + 600, ...over });
  const o = { clientId: TEST_CLIENT_ID, email: TEST_EMAIL, domain: TEST_DOMAIN, nowMs: NOW_MS };
  for (const exp of [NaN, Infinity]) assert.throws(() => checkClaims(c({ exp }), o), (e) => e.code === 'expired', String(exp));
  for (const iat of [NaN, -Infinity]) assert.throws(() => checkClaims(c({ iat }), o), (e) => e.code === 'iat', String(iat));
});

test('Domain ist Parameter: Token einer Domain besteht nur mit genau dieser Domain', async () => {
  const org = testIssuer('kid-org', { domain: 'example.org', email: 'anna@example.org' });
  const k = testKeys(org, { clock: () => NOW_MS });
  const o = (domain) => ({ keys: k, clientId: TEST_CLIENT_ID, email: 'anna@example.org', domain, nowMs: NOW_MS });
  assert.equal((await verifyGoogleIdToken(org.token({}, { nowMs: NOW_MS }), o('example.org'))).hd, 'example.org');
  await code(verifyGoogleIdToken(org.token({}, { nowMs: NOW_MS }), o('example.com')), 'hd');
});

test('Konfiguration fail-closed: nowMs und skewS nur als endliche Zahl, sonst config', () => {
  const c = { iss: 'https://accounts.google.com', aud: TEST_CLIENT_ID, sub: '5', email: TEST_EMAIL, email_verified: true,
    hd: TEST_DOMAIN, iat: NOW - 10, exp: NOW - 100 };
  const o = (over) => ({ clientId: TEST_CLIENT_ID, email: TEST_EMAIL, domain: TEST_DOMAIN, nowMs: NOW_MS, ...over });
  for (const nowMs of [NaN, Infinity, '1795880000000', null]) assert.throws(() => checkClaims(c, o({ nowMs })), (e) => e.code === 'config', String(nowMs));
  // skewS als Text würde zur String-Verkettung (exp + '60') und ließe ein abgelaufenes Token durch
  for (const skewS of ['60', NaN, Infinity, -1, null]) assert.throws(() => checkClaims(c, o({ skewS })), (e) => e.code === 'config', String(skewS));
  assert.throws(() => checkClaims(c, o({ skewS: 0 })), (e) => e.code === 'expired', 'skewS 0 bleibt erlaubt');
  // undefined heißt Standardwert (Date.now(), 60 s), kein Konfigurationsfehler
  assert.throws(() => checkClaims(c, o({ nowMs: undefined, skewS: undefined })), (e) => e.code === 'expired');
  assert.equal(checkClaims({ ...c, exp: Math.floor(Date.now() / 1000) + 600, iat: Math.floor(Date.now() / 1000) }, o({ nowMs: undefined, skewS: undefined })).email, TEST_EMAIL);
});

test('workspaceDomains: Einträge wie domain geprüft, leere Liste ist ein Konfigurationsfehler', () => {
  const c = { iss: 'https://accounts.google.com', aud: TEST_CLIENT_ID, sub: '5', email: TEST_EMAIL, email_verified: true,
    iat: NOW - 10, exp: NOW + 600 };
  const o = (workspaceDomains) => ({ clientId: TEST_CLIENT_ID, email: TEST_EMAIL, workspaceDomains, nowMs: NOW_MS });
  // ' example.com' mit Leerzeichen hätte die hd-Pflicht für @example.com still aufgehoben
  // new Array(1): length 1, aber .every() überspringt die Lücke; die Liste ist faktisch leer
  for (const list of [[], [' example.com'], ['example'], [''], [42], new Array(1), ['example.com', , 'example.org']]) assert.throws(() => checkClaims(c, o(list)), (e) => e.code === 'config', JSON.stringify(list));
  assert.throws(() => checkClaims(c, o(['EXAMPLE.COM'])), (e) => e.code === 'hd', 'Großschreibung bleibt erlaubt, Regel greift');
});
