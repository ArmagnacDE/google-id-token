// Google-ID-Token prüfen (Paket google-id-token; Herkunft ArmagnacDE/shipping@2bd771a3, lib/google-id-token.js).
//
// Wozu: Ein Login-Proxy, der nur prüft, ob die E-Mail auf eine Domain ENDET, lässt auch ein privates Google-Konto mit
// Firmenadresse durch („conflicting account“). Google sagt: Wer den Zugang auf eine Workspace-Domain beschränkt, muss
// den Claim `hd` prüfen; fehlt er, ist es kein Workspace-Konto
// (https://developers.google.com/identity/openid-connect/openid-connect). Darum prüft die App das ID-Token selbst,
// z. B. das, das der Proxy als `Authorization: Bearer` durchreicht.
//
// Geprüft: Form (drei Teile, base64url, höchstens 8 KiB), Algorithmus RS256 mit Schlüssel-ID, Signatur gegen Googles
// Schlüssel (JWKS, zwischengespeichert nach Cache-Control), `iss` Google, `aud` = eigene Client-ID, `exp`/`iat` als
// ganze Zahlen mit Toleranz, `sub`, `email` (nur ASCII) + `email_verified`, Gleichheit mit der Adresse des Proxys, `hd`-Regel.
// Ohne Dependency (node:crypto). Jeder Fehler wirft IdTokenError mit festem Code; der Text enthält nie das Token.
//
// hd-Regeln (die Domain gibt der Aufrufer vor, nichts ist fest eingebaut):
//   domain: 'example.com'               nur Workspace-Konten genau dieser Domain (hd = domain UND E-Mail auf @domain).
//   workspaceDomains: ['example.com']   auch Konten ohne Workspace (z. B. Freelancer); hd ist nur Pflicht für Adressen
//                                       auf diesen Domains.
//   allowedEmails: ['x@mail.example']   nur zusammen mit domain: einzeln freigegebene Adressen außerhalb der Domain kommen
//                                       ohne hd durch (email_verified und exakte Adresse bleiben Pflicht; trägt das Konto
//                                       doch ein hd, muss es zur Adresse passen). Für Adressen auf der Domain und ihren
//                                       Subdomains gilt immer die Domain-Regel; Joker oder Domain-Einträge = `config`.
//                                       Das Ergebnis trägt dann `listed` (true = über die Liste, z. B. fürs Audit).

import { createPublicKey, verify as cryptoVerify } from 'node:crypto';

export const GOOGLE_ISSUERS = Object.freeze(['https://accounts.google.com', 'accounts.google.com']);
export const GOOGLE_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
export const MAX_TOKEN_LENGTH = 8192;
export const DEFAULT_SKEW_S = 60;
/** Schlüssel höchstens so lange und mindestens so kurz behalten, egal was Cache-Control sagt. */
export const KEYS_MIN_TTL_MS = 5 * 60_000;
export const KEYS_MAX_TTL_MS = 24 * 3600_000;
/** Scheitert das Nachladen, gelten alte Schlüssel höchstens so lange über ihre Frist hinaus, danach 503 */
export const KEYS_MAX_STALE_MS = 24 * 3600_000;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const DOMAIN_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/;
/** Eine einzelne Adresse, klein, ohne Joker: Form der Einträge in `allowedEmails`. */
export const EXTERN_EMAIL_RE = /^[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+$/;

export class IdTokenError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}
const fail = (code, message) => { throw new IdTokenError(code, message); };

/** Token aus `Authorization: Bearer <token>`, sonst null. */
export function bearerToken(header) {
  const m = /^Bearer ([^\s]+)$/.exec(String(header ?? ''));
  return m ? m[1] : null;
}

/** Zerlegt das Token ohne Prüfung der Signatur. Wirft `malformed`. */
export function decodeIdToken(token) {
  if (typeof token !== 'string' || !token || token.length > MAX_TOKEN_LENGTH) fail('malformed', 'Token fehlt oder zu lang');
  const parts = token.split('.');
  if (parts.length !== 3 || !parts.every((p) => B64URL_RE.test(p))) fail('malformed', 'Token hat nicht die Form header.payload.signature');
  const json = (p, what) => {
    let v;
    try { v = JSON.parse(Buffer.from(p, 'base64url').toString('utf8')); } catch { fail('malformed', `${what} ist kein JSON`); }
    if (!v || typeof v !== 'object' || Array.isArray(v)) fail('malformed', `${what} ist kein Objekt`);
    return v;
  };
  return {
    header: json(parts[0], 'Kopf'), claims: json(parts[1], 'Inhalt'),
    signingInput: `${parts[0]}.${parts[1]}`, signature: Buffer.from(parts[2], 'base64url'),
  };
}

/** Domain-Teil einer Adresse, klein. */
const domainOf = (email) => String(email).slice(String(email).lastIndexOf('@') + 1).toLowerCase();

/** Liegt die Adresse auf der Workspace-Domain oder einer ihrer Subdomains? */
export function onWorkspaceDomain(email, domain) {
  const dom = domainOf(email);
  const d = String(domain).toLowerCase();
  return dom === d || dom.endsWith(`.${d}`);
}

/**
 * Inhalt prüfen (ohne Signatur). Liefert die Identität { sub, email, hd }, mit allowedEmails dazu `listed`.
 * @param opts.clientId          eigene Client-ID (aud)
 * @param opts.email             Adresse aus X-Forwarded-Email (Pflicht, muss gleich sein)
 * @param opts.domain            hd-Regel „genau diese Domain“ (s. Kopf)
 * @param opts.workspaceDomains  hd-Regel „Workspace nur für diese Domains“ (s. Kopf)
 * @param opts.allowedEmails     einzeln freigegebene Adressen zur Regel `domain` (s. Kopf)
 * @param opts.nowMs, opts.skewS
 */
export function checkClaims(claims, { clientId, email, domain = null, workspaceDomains = null, allowedEmails = null, nowMs = Date.now(), skewS = DEFAULT_SKEW_S } = {}) {
  if (typeof clientId !== 'string' || !clientId) fail('config', 'Client-ID fehlt');
  if (domain === null && !Array.isArray(workspaceDomains)) fail('config', 'hd-Regel fehlt (domain oder workspaceDomains)');
  // Array.from macht Lücken zu undefined, sonst überspränge every sie. Eine leere Liste ist erlaubt (nur Workspace-Konten).
  const allowed = Array.isArray(allowedEmails) ? Array.from(allowedEmails) : null;
  if (allowedEmails !== null && (domain === null || !allowed?.every((x) => typeof x === 'string' && EXTERN_EMAIL_RE.test(x)))) {
    fail('config', 'allowedEmails: nur einzelne Adressen, klein, zusammen mit domain');
  }
  // Optionen des Aufrufers fail-closed: NaN als Uhrzeit oder '60' als Toleranz (String-Verkettung) ließen abgelaufene Tokens durch.
  if (!Number.isFinite(nowMs)) fail('config', 'nowMs ungültig');
  if (!Number.isFinite(skewS) || skewS < 0) fail('config', 'skewS ungültig');
  if (!GOOGLE_ISSUERS.includes(claims.iss)) fail('iss', 'Aussteller ist nicht Google');
  if (claims.aud !== clientId) fail('aud', 'Token gehört zu einer anderen Anwendung');
  const now = nowMs / 1000;
  // Nur endliche ganze Zahlen: JSON 1e309 wird zu Infinity, NaN bestünde jeden Vergleich (Härtung v1.0.0).
  if (!Number.isSafeInteger(claims.exp) || now > claims.exp + skewS) fail('expired', 'Token abgelaufen');
  if (!Number.isSafeInteger(claims.iat) || claims.iat > now + skewS) fail('iat', 'Token aus der Zukunft');
  if (typeof claims.sub !== 'string' || !claims.sub || claims.sub.length > 255) fail('sub', 'sub fehlt');
  if (typeof claims.email !== 'string' || !claims.email.includes('@') || claims.email.length > 254) fail('email', 'E-Mail fehlt');
  // Nur ASCII: toLowerCase faltet sonst z. B. das Kelvin-Zeichen (U+212A) auf „k“ und träfe einen Listeneintrag.
  // Mit allowedEmails auch keine Leer- und Steuerzeichen; ohne Liste bleibt es dafür beim Verhalten von v1.0.0.
  if (!(allowed ? /^[\x21-\x7e]+$/ : /^[\x00-\x7f]+$/).test(claims.email)) fail('email', 'E-Mail nicht ASCII');
  if (claims.email_verified !== true) fail('email-unverified', 'E-Mail nicht bestätigt');
  const mail = claims.email.toLowerCase();
  if (typeof email !== 'string' || mail !== email.trim().toLowerCase()) fail('email-mismatch', 'E-Mail im Token passt nicht zur Anmeldung');
  const hd = typeof claims.hd === 'string' ? claims.hd.toLowerCase() : null;
  if (domain !== null) {
    const d = String(domain).toLowerCase();
    if (!DOMAIN_RE.test(d)) fail('config', 'Domain ungültig');
    // Auf der Liste und weder auf der Domain noch auf einer Subdomain: ohne hd erlaubt, mit hd nur passend.
    if (allowed?.includes(mail) && !onWorkspaceDomain(mail, d)) {
      if (hd !== null && hd !== domainOf(mail)) fail('hd', 'Workspace-Domain passt nicht zur Adresse');
      return { sub: claims.sub, email: mail, hd, listed: true };
    }
    if (hd !== d) fail('hd', `Kein Workspace-Konto von ${d}`);
    if (domainOf(mail) !== d) fail('hd', `Adresse nicht auf @${d}`);
    if (allowed) return { sub: claims.sub, email: mail, hd, listed: false };
  } else {
    // Einträge wie domain: ' example.com' (Leerzeichen) hätte die hd-Pflicht für @example.com still aufgehoben.
    // Array.from macht Lücken (new Array(1)) zu undefined, sonst übersprängen every/map sie.
    const list = Array.from(workspaceDomains, (x) => (typeof x === 'string' ? x.toLowerCase() : null));
    if (!list.length || !list.every((x) => x !== null && DOMAIN_RE.test(x))) fail('config', 'workspaceDomains ungültig');
    const dom = domainOf(mail);
    if (list.includes(dom) && hd !== dom) fail('hd', `Adresse auf @${dom} ohne Workspace-Konto`);
    if (hd !== null && hd !== dom) fail('hd', 'Workspace-Domain passt nicht zur Adresse');
  }
  return { sub: claims.sub, email: mail, hd };
}

/** Max-Age aus Cache-Control in ms, begrenzt; ohne Angabe 1 h. */
export function keysTtlMs(cacheControl) {
  const m = /max-age=(\d+)/i.exec(String(cacheControl ?? ''));
  const ms = m ? Number(m[1]) * 1000 : 3600_000;
  return Math.min(KEYS_MAX_TTL_MS, Math.max(KEYS_MIN_TTL_MS, ms));
}

/**
 * Googles Schlüssel mit Zwischenspeicher. `get(kid)` lädt bei abgelaufenem Speicher oder unbekannter Schlüssel-ID neu,
 * eine unbekannte ID aber höchstens einmal je `minRefetchMs` (sonst könnte jedes gefälschte Token einen Abruf auslösen).
 * Schlägt ein Abruf fehl, bleiben die alten Schlüssel höchstens KEYS_MAX_STALE_MS über ihre Frist, und der nächste Versuch
 * kommt frühestens nach `minRefetchMs` (sonst wartete bei einem Google-Ausfall jede Anfrage erneut bis zum Timeout).
 * Ohne Schlüssel wirft `get` den Code `keys-unavailable`.
 */
export function createGoogleKeys({ fetch: doFetch = globalThis.fetch, url = GOOGLE_JWKS_URL, clock = () => Date.now(), minRefetchMs = 60_000, timeoutMs = 5000 } = {}) {
  let keys = new Map(); // kid → KeyObject
  let until = 0;
  let lastFetch = -Infinity;
  let retryAt = 0;
  let inflight = null;
  let lastError = null;

  async function load() {
    lastFetch = clock();
    try {
      const res = await doFetch(url, { signal: AbortSignal.timeout(timeoutMs) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = await res.json();
      const next = new Map();
      for (const k of Array.isArray(body?.keys) ? body.keys : []) {
        if (k?.kty !== 'RSA' || typeof k.kid !== 'string' || (k.alg !== undefined && k.alg !== 'RS256') || (k.use !== undefined && k.use !== 'sig')) continue;
        try { next.set(k.kid, createPublicKey({ key: { kty: 'RSA', n: k.n, e: k.e }, format: 'jwk' })); } catch { /* kaputter Schlüssel: überspringen */ }
      }
      if (!next.size) throw new Error('keine RSA-Schlüssel in der Antwort');
      keys = next;
      until = clock() + keysTtlMs(res.headers?.get?.('cache-control'));
      retryAt = 0;
      lastError = null;
    } catch (e) {
      lastError = e?.message ?? String(e);
      retryAt = clock() + minRefetchMs;
    }
  }
  const refresh = () => (inflight ??= load().finally(() => { inflight = null; }));

  return {
    async get(kid) {
      if (clock() >= until) { if (clock() >= retryAt) await refresh(); }
      else if (!keys.has(kid) && clock() - lastFetch >= minRefetchMs) await refresh();
      if (keys.size && clock() >= until + KEYS_MAX_STALE_MS) keys = new Map();
      if (!keys.size) fail('keys-unavailable', `Google-Schlüssel nicht abrufbar${lastError ? ` (${lastError})` : ''}`);
      return keys.get(kid) ?? null;
    },
    /** Für Start und Tests: einmal laden. */
    prime: () => refresh(),
    get size() { return keys.size; },
  };
}

/**
 * Vollständige Prüfung (Signatur + Inhalt). Liefert { sub, email, hd } (mit allowedEmails dazu `listed`); wirft IdTokenError.
 * @param opts.keys  createGoogleKeys()-Ergebnis (oder { get(kid) } in Tests)
 * Weitere Optionen wie checkClaims.
 */
export async function verifyGoogleIdToken(token, { keys, ...opts } = {}) {
  const { header, claims, signingInput, signature } = decodeIdToken(token);
  if (header.alg !== 'RS256') fail('alg', 'Nur RS256');
  if (typeof header.kid !== 'string' || !header.kid || header.kid.length > 128) fail('kid', 'Schlüssel-ID fehlt');
  if (!keys?.get) fail('config', 'Schlüssel fehlen');
  const key = await keys.get(header.kid);
  if (!key) fail('kid', 'Unbekannte Schlüssel-ID');
  if (!cryptoVerify('RSA-SHA256', Buffer.from(signingInput), key, signature)) fail('signature', 'Signatur ungültig');
  return checkClaims(claims, opts);
}
