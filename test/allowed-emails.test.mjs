// Einzeln freigegebene Adressen (allowedEmails, v1.1.0). Vorlage: die Tests dazu aus ArmagnacDE/shipping@c22f01d2
// (test/google-id-token.test.mjs), mit erfundenen Adressen auf reservierten Domains (*.example, example.com).
// Dazu: Was ohne allowedEmails gilt, bleibt wie in v1.0.0, einzige Ausnahme ist die Ablehnung von Nicht-ASCII.

import { test } from 'node:test';
import assert from 'node:assert/strict';
// Als Namensraum, damit gegen einen Stand ohne die neuen Exporte einzelne Tests rot werden statt der ganzen Datei.
import * as pkg from '../src/index.js';
import { testIssuer, testKeys, TEST_CLIENT_ID, TEST_DOMAIN, TEST_EMAIL } from './helpers/google-token.mjs';

const { verifyGoogleIdToken, checkClaims, IdTokenError } = pkg;
const NOW_MS = Date.UTC(2026, 11, 27, 12, 0, 0);
const NOW = NOW_MS / 1000;
const FREELANCER = 'freelancer7@mail.example';
const iss = testIssuer('kid-allowed');
const keys = testKeys(iss, { clock: () => NOW_MS });
const tok = (claims = {}) => iss.token(claims, { nowMs: NOW_MS });
const opts = (over = {}) => ({ keys, clientId: TEST_CLIENT_ID, email: TEST_EMAIL, domain: TEST_DOMAIN, nowMs: NOW_MS, ...over });
const code = async (p, c) => {
  await assert.rejects(p, (e) => { assert.ok(e instanceof IdTokenError, e.message); assert.equal(e.code, c, e.message); return true; });
};
const claims = (over = {}) => ({ iss: 'https://accounts.google.com', aud: TEST_CLIENT_ID, sub: '5', email: FREELANCER, email_verified: true,
  iat: NOW, exp: NOW + 600, ...over });
const check = (over, o = {}) => checkClaims(claims(over), { clientId: TEST_CLIENT_ID, email: over.email ?? FREELANCER, nowMs: NOW_MS, ...o });

test('allowedEmails: Adresse auf der Liste ohne hd durch, Groß/klein egal, als listed markiert', async () => {
  const allowedEmails = [FREELANCER];
  const who = await verifyGoogleIdToken(tok({ email: FREELANCER, hd: undefined }), opts({ email: FREELANCER, allowedEmails }));
  assert.deepEqual(who, { sub: '1000001', email: FREELANCER, hd: null, listed: true });
  const upper = await verifyGoogleIdToken(tok({ email: 'FreeLancer7@Mail.example', hd: undefined }), opts({ email: 'FREELANCER7@mail.example', allowedEmails }));
  assert.equal(upper.email, FREELANCER);
  assert.equal(upper.listed, true);
  // eigenes Workspace-Konto der Adresse: hd passt zur Adresse
  assert.deepEqual(await verifyGoogleIdToken(tok({ email: FREELANCER, hd: 'mail.example' }), opts({ email: FREELANCER, allowedEmails })),
    { sub: '1000001', email: FREELANCER, hd: 'mail.example', listed: true });
  // Workspace-Konto der Domain wie bisher, nicht als listed; auch bei leerer Liste
  for (const list of [allowedEmails, []]) {
    assert.deepEqual(await verifyGoogleIdToken(tok(), opts({ allowedEmails: list })), { sub: '1000001', email: TEST_EMAIL, hd: TEST_DOMAIN, listed: false });
  }
});

test('allowedEmails: andere Adresse, unbestätigt, fremdes hd, eigene Domain ohne hd → abgewiesen', async () => {
  const o = (email, over = {}) => opts({ email, allowedEmails: [FREELANCER], ...over });
  const t = (email, over = {}) => tok({ email, hd: undefined, ...over });
  await code(verifyGoogleIdToken(t('fremd@mail.example'), o('fremd@mail.example')), 'hd');
  await code(verifyGoogleIdToken(t('freelancer7@mail2.example'), o('freelancer7@mail2.example')), 'hd');
  await code(verifyGoogleIdToken(t(`x${FREELANCER}`), o(`x${FREELANCER}`)), 'hd');
  await code(verifyGoogleIdToken(t(FREELANCER), o(FREELANCER, { allowedEmails: [] })), 'hd');
  await code(verifyGoogleIdToken(t(FREELANCER, { email_verified: false }), o(FREELANCER)), 'email-unverified');
  await code(verifyGoogleIdToken(t(FREELANCER), o('fremd@mail.example')), 'email-mismatch');
  await code(verifyGoogleIdToken(t(FREELANCER, { hd: TEST_DOMAIN }), o(FREELANCER)), 'hd');
  await code(verifyGoogleIdToken(t(FREELANCER, { hd: 'other.example' }), o(FREELANCER)), 'hd');
  // Die Liste hebt die hd-Pflicht für die eigene Domain und ihre Subdomains nie auf, auch wenn jemand die Adresse einträgt.
  await code(verifyGoogleIdToken(t(TEST_EMAIL), opts({ allowedEmails: [TEST_EMAIL] })), 'hd');
  await code(verifyGoogleIdToken(t('x@lager.example.com'), opts({ email: 'x@lager.example.com', allowedEmails: ['x@lager.example.com'] })), 'hd');
  await code(verifyGoogleIdToken(t('x@lager.example.com', { hd: 'lager.example.com' }), opts({ email: 'x@lager.example.com', allowedEmails: ['x@lager.example.com'] })), 'hd');
});

test('allowedEmails: Härtung aus v1.0.0 gilt auch für Adressen auf der Liste', () => {
  const o = { domain: TEST_DOMAIN, allowedEmails: [FREELANCER] };
  assert.equal(check({}, o).listed, true);
  for (const exp of [Infinity, NaN, NOW + 0.5, NOW - 61]) assert.throws(() => check({ exp }, o), (e) => e.code === 'expired', String(exp));
  for (const iat of [-Infinity, NaN, NOW + 61]) assert.throws(() => check({ iat }, o), (e) => e.code === 'iat', String(iat));
  assert.throws(() => check({}, { ...o, nowMs: NaN }), (e) => e.code === 'config');
  assert.throws(() => check({}, { ...o, skewS: '60' }), (e) => e.code === 'config');
  assert.throws(() => check({}, { ...o, domain: ' example.com' }), (e) => e.code === 'config');
});

test('allowedEmails: Joker, Domain-Einträge, Großschreibung, Lücken und fehlendes domain sind ein Konfigurationsfehler', () => {
  for (const bad of [['*'], ['@mail.example'], ['mail.example'], ['*@mail.example'], [FREELANCER, '*'], ['Freelancer7@mail.example'], [` ${FREELANCER}`],
    [`${FREELANCER}\n`], [42], [[FREELANCER]], [null], new Array(1), [FREELANCER, , 'b@mail.example'], FREELANCER, new Set([FREELANCER]), false, {}]) {
    assert.throws(() => check({}, { domain: TEST_DOMAIN, allowedEmails: bad }), (e) => e.code === 'config', JSON.stringify(bad));
  }
  assert.throws(() => check({}, { workspaceDomains: [TEST_DOMAIN], allowedEmails: [FREELANCER] }), (e) => e.code === 'config', 'nur mit domain');
  assert.throws(() => check({}, { allowedEmails: [FREELANCER] }), (e) => e.code === 'config', 'ersetzt keine hd-Regel');
});

test('E-Mail im Token nur ASCII, in jeder Regel (Kelvin-Zeichen faltet sonst auf k und träfe einen Listeneintrag)', async () => {
  assert.equal('K'.toLowerCase(), 'k');
  await code(verifyGoogleIdToken(tok({ email: 'Kate@mail.example', hd: undefined }), opts({ email: 'kate@mail.example', allowedEmails: ['kate@mail.example'] })), 'email');
  await code(verifyGoogleIdToken(tok({ email: 'üser@example.com' }), opts({ email: 'üser@example.com' })), 'email');
  assert.throws(() => check({ email: 'üser@mail.example' }, { workspaceDomains: [TEST_DOMAIN] }), (e) => e.code === 'email');
});

test('ohne allowedEmails: Ergebnis und Fehlercode wie v1.0.0 (kein listed, ASCII-Leerzeichen unverändert)', async () => {
  for (const allowedEmails of [undefined, null]) {
    assert.deepEqual(await verifyGoogleIdToken(tok(), opts({ allowedEmails })), { sub: '1000001', email: TEST_EMAIL, hd: TEST_DOMAIN });
    assert.deepEqual(check({}, { workspaceDomains: [TEST_DOMAIN], allowedEmails }), { sub: '5', email: FREELANCER, hd: null });
  }
  await code(verifyGoogleIdToken(tok({ email: FREELANCER, hd: undefined }), opts({ email: FREELANCER })), 'hd');
  // Leer- und Steuerzeichen sind ASCII, also keine Ausnahme: ohne Liste wie bisher
  const spaced = 'a b@example.com';
  assert.equal((await verifyGoogleIdToken(tok({ email: spaced }), opts({ email: spaced }))).email, spaced);
  await code(verifyGoogleIdToken(tok({ email: `${TEST_EMAIL} ` }), opts()), 'email-mismatch');
  for (const c of ['\x00', '\t', '\x7f']) assert.equal((await verifyGoogleIdToken(tok({ email: `a${c}b@example.com` }), opts({ email: `a${c}b@example.com` }))).email, `a${c}b@example.com`);
});

test('mit allowedEmails: E-Mail im Token nur aus sichtbaren ASCII-Zeichen (Regel der Vorlage)', async () => {
  const spaced = 'a b@example.com';
  await code(verifyGoogleIdToken(tok({ email: spaced }), opts({ email: spaced, allowedEmails: [] })), 'email');
  await code(verifyGoogleIdToken(tok({ email: `${TEST_EMAIL} ` }), opts({ allowedEmails: [] })), 'email');
  for (const c of ['\x00', '\t', '\x7f']) await code(verifyGoogleIdToken(tok({ email: `a${c}b@example.com` }), opts({ email: `a${c}b@example.com`, allowedEmails: [] })), 'email');
});

test('EXTERN_EMAIL_RE: nur eine einzelne, klein geschriebene Adresse', () => {
  for (const good of [FREELANCER, 'anna.b+lager@mail.example', 'x_1%y-z@a-b.mail.example']) assert.ok(pkg.EXTERN_EMAIL_RE.test(good), good);
  for (const bad of ['*', '*@mail.example', '@mail.example', 'mail.example', '.mail.example', '*.mail.example', 'x@*', 'x@mail', 'x y@mail.example',
    'x@mail.example,y@mail.example', 'x@mail.example # Kommentar', '"x"@mail.example', 'x@-', 'x@mail..example', 'x@mail.example.', 'x@y@mail.example',
    'X@mail.example', 'ä@mail.example', '﻿x@mail.example', 'x@mail.example\n', '']) {
    assert.equal(pkg.EXTERN_EMAIL_RE.test(bad), false, JSON.stringify(bad));
  }
});

test('onWorkspaceDomain: Domain und echte Subdomains, nicht „endet auf“', () => {
  for (const mail of ['x@example.com', 'X@EXAMPLE.COM', 'x@lager.example.com', 'x@a.b.example.com']) assert.equal(pkg.onWorkspaceDomain(mail, 'Example.com'), true, mail);
  for (const mail of ['x@notexample.com', 'x@example.com.evil.example', 'example.com@mail.example', FREELANCER]) assert.equal(pkg.onWorkspaceDomain(mail, 'example.com'), false, mail);
});
