# google-id-token

Google-ID-Tokens (OpenID Connect) prüfen, ohne Fremd-Abhängigkeiten: nur Node ≥ 22 mit `node:crypto` und natives
`fetch`, kein Build. Dazu ein Test-Aussteller, der echte RS256-Signaturen erzeugt, damit nutzende Apps ihre
Anmelde-Tests ohne Netz fahren.

**Wozu:** Ein Login-Proxy, der nur prüft, ob eine E-Mail auf eine Domain *endet*, lässt auch ein privates Google-Konto
mit Firmenadresse durch („conflicting account“). Google verlangt bei einer Beschränkung auf eine Workspace-Domain die
Prüfung des Claims `hd`. Dieses Paket prüft das ID-Token vollständig selbst, z. B. das, das der Proxy als
`Authorization: Bearer` durchreicht.

**Herkunft:** `src/index.js` ist `lib/google-id-token.js` aus dem privaten Repo `ArmagnacDE/shipping`, Commit
`2bd771a3`, mit der Härtung unter „Änderungen gegenüber der Herkunft“. Die Historie bleibt dort.

## Einbinden (fester Tag)

```json
"dependencies": { "google-id-token": "github:ArmagnacDE/google-id-token#v1.0.0" }
```

```js
import { verifyGoogleIdToken, bearerToken, createGoogleKeys, IdTokenError } from 'google-id-token';

const keys = createGoogleKeys();            // einmal je Prozess, lädt Googles Schlüssel bei Bedarf
await keys.prime();                         // optional beim Start

try {
  const who = await verifyGoogleIdToken(bearerToken(req.headers.authorization), {
    keys,
    clientId: process.env.GOOGLE_CLIENT_ID, // eigene OAuth-Client-ID (aud)
    email: req.headers['x-forwarded-email'],// Adresse, die der Proxy meldet; muss gleich sein
    domain: 'example.com',                  // hd-Regel, s. u.
  });
  // who = { sub, email, hd }
} catch (e) {
  if (e instanceof IdTokenError) { /* e.code, z. B. 'hd', 'expired'; 403 bzw. 503 bei 'keys-unavailable' */ }
  throw e;
}
```

`npm ci --ignore-scripts` reicht: Das Paket hat keinen `prepare`-Schritt und braucht keinen Token zum Installieren.

## API

| Export | Inhalt |
|---|---|
| `verifyGoogleIdToken(token, { keys, clientId, email, domain \| workspaceDomains, nowMs?, skewS? })` | Vollständige Prüfung (Signatur und Inhalt). Liefert `{ sub, email, hd }` (E-Mail klein, `hd` klein oder `null`), wirft `IdTokenError`. |
| `checkClaims(claims, { clientId, email, domain \| workspaceDomains, nowMs?, skewS? })` | Nur der Inhalt, **ohne Signatur**. Für Tests und bereits geprüfte Inhalte, nie für eine Anmeldung. |
| `decodeIdToken(token)` | Zerlegt das Token ohne Prüfung: `{ header, claims, signingInput, signature }`; wirft `malformed`. |
| `bearerToken(header)` | Token aus `Authorization: Bearer <token>`, sonst `null`. |
| `createGoogleKeys({ fetch?, url?, clock?, minRefetchMs?, timeoutMs? })` | Googles Schlüssel (JWKS) mit Zwischenspeicher: `get(kid)`, `prime()`, `size`. |
| `keysTtlMs(cacheControl)` | Speicherdauer aus `Cache-Control: max-age`, begrenzt auf 5 min bis 24 h, ohne Angabe 1 h. |
| `IdTokenError` | Fehler mit festem `code`; der Text enthält nie das Token. |
| `GOOGLE_ISSUERS`, `GOOGLE_JWKS_URL`, `MAX_TOKEN_LENGTH`, `DEFAULT_SKEW_S`, `KEYS_MIN_TTL_MS`, `KEYS_MAX_TTL_MS`, `KEYS_MAX_STALE_MS` | Konstanten. |

Fehlercodes: `malformed`, `alg`, `kid`, `signature`, `iss`, `aud`, `expired`, `iat`, `sub`, `email`,
`email-unverified`, `email-mismatch`, `hd`, `config`, `keys-unavailable`.

### hd-Regeln (Pflicht, eine davon)

Die Domain gibt immer der Aufrufer vor; im Paket ist keine fest eingebaut. Sind beide gesetzt, gilt `domain`.

- `domain: 'example.com'`: nur Workspace-Konten genau dieser Domain. `hd` muss die Domain sein **und** die Adresse
  muss genau auf `@example.com` liegen (nicht `@mail.example.com`, nicht `@evilexample.com`).
- `workspaceDomains: ['example.com']`: auch Konten ohne Workspace (z. B. Freelancer mit `@gmail.com`). Für Adressen auf
  den genannten Domains ist `hd` Pflicht; ist `hd` gesetzt, muss es zur Domain der Adresse passen.

Ohne eine der beiden Regeln wirft die Prüfung `config`, ebenso bei ungültiger Domain, leerer oder ungültiger
`workspaceDomains`-Liste, `nowMs` ohne endliche Zahl und `skewS` ohne endliche Zahl ≥ 0.

### Test-Aussteller: `google-id-token/test-issuer`

```js
import { testIssuer, testKeys, TEST_CLIENT_ID } from 'google-id-token/test-issuer';

const iss = testIssuer('kid-1', { domain: 'example.com', email: 'user@example.com' });
const keys = testKeys(iss);                       // createGoogleKeys mit Attrappe statt fetch, zählt Abrufe (keys.calls.n)
const token = iss.token({ exp: 0 }, { header: { alg: 'none' } }); // Claims und Kopf überschreibbar, undefined entfernt
```

Jeder Aufruf von `testIssuer` erzeugt ein frisches RSA-Schlüsselpaar; im Repo liegen keine Schlüssel und keine Tokens.
Standardwerte: `TEST_CLIENT_ID` (erfundene Client-ID), `TEST_DOMAIN` = `example.com`, `TEST_EMAIL` =
`user@example.com`; mit nur `domain` ist die Adresse `user@<domain>`. Nie im Dienst verwenden.

## Was geprüft wird

Nach Googles Liste (https://developers.google.com/identity/openid-connect/openid-connect#validatinganidtoken):

| Google verlangt | Paket prüft |
|---|---|
| Signatur mit Googles Schlüssel | Form (drei Teile, base64url, höchstens 8 KiB), `alg` genau `RS256`, `kid` Pflicht, `crypto.verify` gegen das JWKS. Schlüssel nach `Cache-Control` zwischengespeichert; eine unbekannte `kid` lädt höchstens einmal je Minute nach; scheitert das Laden, gelten alte Schlüssel höchstens 24 h über ihre Frist, danach `keys-unavailable` (fail closed). |
| `iss` | genau `https://accounts.google.com` oder `accounts.google.com` |
| `aud` = eigene Client-ID | strikte Gleichheit (keine Liste, kein Präfix, keine andere Schreibweise); `azp` allein genügt nicht |
| `exp` nicht vorbei | sichere ganze Zahl (`Number.isSafeInteger`), abgelaufen erst nach der Toleranz `skewS` (Standard 60 s); dazu `iat` sichere ganze Zahl und höchstens `skewS` in der Zukunft |
| `hd` bei Workspace-Beschränkung | s. hd-Regeln; dazu `sub` Pflicht, `email_verified === true` und Adresse = die vom Proxy gemeldete (`email`, Groß-/Kleinschreibung egal) |

## Versionierung

SemVer-Tags `vX.Y.Z`. Nutzende Apps binden immer **einen festen Tag** ein, nie einen Bereich (`^1.0.0`), damit kein
Lauf unbemerkt eine andere Prüfung bekommt; `package-lock.json` hält den Commit fest. Jede Änderung an einer Prüfung ist
eine neue Version mit Review und wird in jeder App per PR (Tag-Wechsel) übernommen.

## Änderungen gegenüber der Herkunft

v1.0.0 (gegenüber `ArmagnacDE/shipping@2bd771a3`):

- **Härtung:** `exp` und `iat` müssen sichere ganze Zahlen sein (`Number.isSafeInteger`, also endlich und ohne Nachkommastellen). Vorher galt jede Zahl: JSON
  `1e309` wird beim Parsen zu `Infinity`, ein so signiertes Token liefe nie ab; `NaN` bestünde jeden Vergleich. Ohne
  Googles Signatur nicht ausnutzbar. Fehlercodes unverändert (`expired`, `iat`).
- **Optionen fail-closed:** `nowMs` und `skewS` müssen endliche Zahlen sein (`skewS` ≥ 0), Einträge in `workspaceDomains`
  gültige Domains und die Liste nicht leer, sonst `config`. Vorher ließen `nowMs: NaN` oder `skewS: '60'` (Text)
  abgelaufene Tokens durch, und ein Eintrag `' example.com'` hob die hd-Pflicht still auf. Kein Aufrufer war betroffen.
- **Test-Aussteller:** `testIssuer(kid, { domain, email })` wählt Domain und Adresse; Standardwerte neutral
  (`example.com`, neuer Export `TEST_EMAIL`). Wer bisher die Standardwerte der Vorlage nutzte, gibt seine Domain und
  Adresse jetzt mit.
- **Tests:** Googles Prüfliste als Grenzfall-Tests (`test/google-id-token-checklist.test.mjs`), darunter zwei Fälle,
  die in den Tests der Vorlage fehlten: `exp` ohne Typprüfung und Adresse nur „endet auf Domain“.
- Kommentare ohne interne Verweise; Code sonst unverändert.

## Tests

```
npm test
```

Ohne Netz; CI auf Node 22 und 24 (`.github/workflows/test.yml`).

## Lizenz

MIT, s. `LICENSE`.
