# @phoenixkeydid/phoenixkey-sdk

Identity & auth SDK for the **MagicLamp / Aladin** ecosystem. Sign in with **fingerprint or face** on the Aladin app — your app receives `session_token` + `user_did` without ever touching a private key.

---

## Install

No account and no token needed. The package is published on
[GitHub Releases](https://github.com/PhoenixKeyDID/PhoenixKey-SDK/releases) only,
not on the npm registry. Every release carries it as a tarball any package manager
installs from its address:

```bash
# pin the version you tested (recommended)
npm install https://github.com/PhoenixKeyDID/PhoenixKey-SDK/releases/download/v<version>/phoenixkey-sdk.tgz

# or always the newest release
npm install https://github.com/PhoenixKeyDID/PhoenixKey-SDK/releases/latest/download/phoenixkey-sdk.tgz
```

The package name stays `@phoenixkeydid/phoenixkey-sdk`, so imports are the same
as from a registry, and your lockfile records the tarball's `integrity`. `pnpm
add`, `yarn add` and `bun add` take the same address. The QR-code login in
Steps 1–2 further down also needs `npm install qrcode`.

Each release also has:

| Asset | What it is |
|---|---|
| `phoenixkey-sdk.tgz` | The npm package: CommonJS + ESM + type declarations, both entry points (`.` and `./verifier`). |
| `phoenixkey-sdk.browser.mjs` | The main entry point as one self-contained, minified ES module for pages without a bundler. Dependencies are bundled in. |
| `integrity.txt` | The SRI value (`sha384-…`) of `phoenixkey-sdk.browser.mjs`. |
| `SHA256SUMS` | SHA-256 of the three assets above (`sha256sum -c SHA256SUMS`). |

For the browser module, copy the file to your own site and load it with its
`integrity`. GitHub serves release assets as downloads (`application/octet-stream`),
and browsers refuse to run a module script with that content type, so do not
point a `<script>` at the GitHub address.

```html
<link rel="modulepreload" href="/vendor/phoenixkey-sdk.browser.mjs"
      integrity="sha384-<value from integrity.txt>" crossorigin="anonymous">
<script type="module">
  import { buildLoginUrl, createHandoffState } from "/vendor/phoenixkey-sdk.browser.mjs";
</script>
```

The `integrity` check rides on `modulepreload`. A browser without
`modulepreload` (before Chrome 66, Firefox 115, Safari 17) skips the preload
and loads the module through `import` without checking it. The file is served
from your own site, so check it once when you copy it in
(`sha256sum -c SHA256SUMS`) rather than relying on the browser alone.

`0.10.0` and earlier are on GitHub Packages only, which needs a GitHub token
with `read:packages`:

```bash
# .npmrc
@phoenixkeydid:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${NPM_TOKEN}
```

---

## Sign in with PhoenixKey in 5 minutes

The shortest working path for a website: send the person to `phoenixkey.me`,
they approve on their phone, `phoenixkey.me` sends them back to your callback
with a short-lived `app_token`, and **your server** checks that token. Your
page never sees a key, a seed or a password.

### 0. Get a ServiceDID and declare your addresses (once)

`app_token`s are minted for one audience, your **ServiceDID** (a DID of type
`SERVICE`), and are only handed to an origin PhoenixKey knows belongs to it.
Two declarations, both required:

1. **Your callback**, in your ServiceDID's DID Document: a service entry of
   `type: "SsoRedirect"` whose endpoint is your callback URL, exactly as you
   will pass it as `redirectUri` (the server compares strings: a trailing `/`
   more or less fails). Declare it with `POST /identity/{did}/services`,
   authenticated as that DID.
2. **Your origin** (`https://your-app.example`, scheme + host + port), paired
   with your ServiceDID, in the `phoenixkey.me` allow-list. There is no
   self-service form for this yet: ask the PhoenixKey team.

What each mistake looks like is in [INTEGRATION.md §4.2](./INTEGRATION.md#42-nối-một-trang-web-bên-thứ-ba--vòng-đầy-đủ).
In short: a person who stays on `phoenixkey.me/dashboard` after approving
means step 2 is missing; a person stopped on the login page with "callback
address isn't listed" means step 1.

### 1. The button (your page)

```ts
import { buildLoginUrl, createHandoffState } from "@phoenixkeydid/phoenixkey-sdk";

document.querySelector("#sign-in-with-phoenixkey")!.addEventListener("click", () => {
  const state = createHandoffState();
  sessionStorage.setItem("pk_state", state);
  location.assign(buildLoginUrl({ redirectUri: "https://your-app.example/callback", state }));
});
```

### 2. The callback (your page at `redirectUri`)

```ts
import { consumeHandoff } from "@phoenixkeydid/phoenixkey-sdk";

// Reads the token from the URL fragment, checks `state`, and wipes the fragment.
// No stored `state` means this browser did not start the sign-in: always pass the
// key, even when the value is undefined, and 0.13.0 or later throws `state_mismatch`.
const handoff = consumeHandoff({
  expectedState: sessionStorage.getItem("pk_state") ?? undefined,
});
if (!handoff) throw new Error("No pass in this address: sign in again");
sessionStorage.removeItem("pk_state");

const res = await fetch("/api/session", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ appToken: handoff.appToken }),
});
if (!res.ok) throw new Error("Your server refused this pass");
```

`handoff.userDid` is not signed by anything. The person's identity is what
your server reads out of the verified token, below.

### 3. Verify the `app_token` (your server)

The token is an EdDSA (Ed25519) JWT signed by PhoenixKey. Its public keys are
at `https://api.phoenixkey.me/api/v1/.well-known/jwks.json` (the `/api/v1` is
part of the address; the bare `/.well-known/jwks.json` returns 404).
`AppTokenVerifier` fetches and caches that JWKS, picks the key by `kid`, checks
the signature, `exp` and `aud`, and only then returns claims.

```ts
import { AppTokenVerifier } from "@phoenixkeydid/phoenixkey-sdk/verifier";

const MY_SERVICE_DID = "did:phoenix:…";          // your ServiceDID from step 0
const ISSUER = "https://api.phoenixkey.me";
const verifier = new AppTokenVerifier();         // add pinnedJwkThumbprints, see "Pin the signing key"
const seen = new Map<string, number>();          // jti -> exp; use Redis or your DB with more than one server

export async function signIn(appToken: string) {
  // signature, exp, and aud === MY_SERVICE_DID; throws PhoenixKeyError otherwise
  const claims = await verifier.verify(appToken, MY_SERVICE_DID);

  if (claims.iss !== ISSUER) throw new Error("token from another issuer");

  // gid = a delegated cross-app token, not a sign-in the user just approved: see below
  if (claims.gid !== undefined) throw new Error("cross-app token, not a sign-in");

  // one token, one sign-in: refuse a replay within its lifetime (15 minutes at most)
  if (!claims.jti) throw new Error("token without jti");
  const now = Math.floor(Date.now() / 1000);
  for (const [id, exp] of seen) if (exp <= now) seen.delete(id);
  if (seen.has(claims.jti)) throw new Error("token already used");
  seen.set(claims.jti, claims.exp);

  if (claims.subject_type !== "person") throw new Error(`not a person: ${claims.subject_type}`);

  // "owner" = the person's main device, "manager" = another device they added.
  // "viewer" only comes from a session older than role claims: treat it as "role unknown".
  const canSign = claims.key_role === "owner" || claims.key_role === "manager";

  return { userId: claims.sub, canSign };       // sub is the person's DID: use it as your user id
}
```

What the server puts in every `app_token`, and what each check above stands on:

| Claim | Value | Check |
|---|---|---|
| `iss` | `https://api.phoenixkey.me` | equal to that string |
| `sub` | the person's DID | your user id |
| `aud` | your ServiceDID | done by `verify(token, MY_SERVICE_DID)` |
| `type` | `app` | not returned or checked by `AppTokenVerifier`; what binds the token to your service is the `aud` check |
| `jti` | random UUID, new for every token | remember until `exp`, refuse a second use |
| `iat`, `exp` | issue time, expiry; at most 15 minutes apart | `exp` done by `verify` |
| `subject_type` | `person`, `org`, `service`, … from the server's record of the DID, never from the caller | accept the kinds your app serves |
| `key_role` | `owner` or `manager` for a sign-in approved on a phone; absent on old sessions, read as `viewer` | gate actions by role |
| `key_id` | id of the device key that approved, when known | optional: your own revocation list |
| `scope` | space-separated permissions, only when PhoenixKey configured some for your ServiceDID | optional |
| `gid` | id of a cross-app grant; **only** on a delegated cross-app token, never on a sign-in | reject it in `signIn` |

`jti`, `subject_type`, `scope` and `gid` are returned by `AppTokenVerifier` from
0.11.0. A `jti` or `gid` claim that is present but is not a non-empty string (number,
object, array, `null`, `""`) makes `verify` throw `PhoenixKeyError` with code
`malformed_token`, so neither `claims.gid !== undefined` nor a replay check on
`claims.jti` can be dodged by changing the claim's type (in 0.11.0 only a non-string
`gid` did; a non-string `jti` was dropped). A Python version of the same verifier is in [`python/`](./python).

**A token with `gid` is not a sign-in.** The server mints a second kind of
`app_token` (same `type: "app"`, same claims, plus `gid`, and no `nonce`) for
cross-app delegation: an app the person linked earlier exchanges a grant for a
fresh token at `POST /api/v1/auth/cross-app/session` and `/refresh`, without the
person approving anything on their phone at that moment. An app that needs a
real user sign-in must reject every token that carries `gid`, as `signIn` above
does.

How such a grant ends, as the server implements it today:

- The person revokes it: `POST /api/v1/auth/cross-app/grants/{gid}/revoke` with a
  session of role `owner` or `manager` (`GET /api/v1/auth/cross-app/grants`
  lists them).
- The app that holds it releases it: `POST /api/v1/auth/cross-app/release`,
  signed with the grant's app key.
- It expires on its own: a grant lives a fixed time from creation (30 days by
  default); `refresh` does not extend it. It also dies when the device key that
  opened it is revoked (`refresh` then answers `3016`).

After a revoke or release, `refresh` answers `1396`, but a token already minted
stays valid until its `exp` (at most 15 minutes, never past the grant's
expiry). There is no endpoint for the receiving app to ask whether a `gid` is
still live.

---

## Step 1 — Initialize client

```ts
import { PhoenixKeyClient } from "@phoenixkeydid/phoenixkey-sdk";

export const phoenix = new PhoenixKeyClient({
  appId: "orilife-web-v1", // unique within Aladin ecosystem
  appName: "OriLife", // shown in mobile approval screen
  domain: "orilife.com", // bound into auth challenge — anti-phishing
  environment: "preprod", // network your API serves: "preprod", "preview" or "mainnet"
});
```

---

## Step 2 — Login flow (login page)

> **Origin and the QR domain.** The server binds a login session to the
> `Origin` header of the `init` call. With **no** `Origin`, only the
> self-issued app label (`app.phoenixkey.self`) can approve it; any other
> `domain` is rejected with code **1316** `SESSION_DOMAIN_MISMATCH`. With an
> `Origin` that is a registered domain, the server authenticates that domain and
> the approve step must carry the same one — i.e. the `dom` in the QR
> (`config.domain`) must be the domain in `Origin`. Browsers attach `Origin`
> themselves (scripts cannot set it), so browser code calls `initSession()`
> as-is. A Node/server integration must pass it:
> `initSession({ origin: "https://orilife.com" })` — `https://host[:port]`, no
> path. The option is validated everywhere but only sent outside a browser.

```ts
import QRCode from "qrcode";

const init = await phoenix.auth.initSession();
// Node/server (no browser attaching `Origin`):
//   await phoenix.auth.initSession({ origin: "https://orilife.com" });

// Render QR
await QRCode.toCanvas(canvasEl, phoenix.auth.buildQrPayload(init), {
  width: 256,
});

// Listen for mobile approval
const stream = phoenix.auth.openStream(init.session_id, init.temp_token, {
  onMessage: ({ type, data }) => {
    if (type === "approved" && data.status === "approved") {
      phoenix.session.setSession(data.session_token!, data.user_did);
      if (data.linked_device_token) {
        phoenix.session.setLinkedDevice(data.linked_device_token);
      }
      stream.close();
      router.push("/dashboard");
    }
  },
  onReconnect: async () => {
    // Catch missed events after SSE reconnect
    const s = await phoenix.auth.getStatus(init.session_id, init.temp_token);
    if (s.status === "approved") stream.close();
  },
  onClose: (error) => {
    // `error` is set only when the server refused the stream (4xx); the SDK does not retry.
    // Without this branch the page keeps showing a QR that can no longer sign anyone in.
    if (error) showLoginError(error.code, error.message);
  },
});
await stream.connect();
```

**Skip QR on return visits** (when user has previously logged in):

```ts
if (phoenix.session.hasLinkedDevice()) {
  await phoenix.auth.pushLinkedDevice(init.session_id);
  // Show "check your phone" UI, fall back to QR after ~8s
}
```

### Page and app on the same phone

Nobody can scan a QR code shown on the phone they are holding. Offer a button that opens the app instead.
After approving, the app shows a 6-digit code and opens `https://<your domain>/login/complete`, which trades
that code for the tokens. Browser only; the server must support `delivery: "same_device"`.

```ts
// Login page
try {
  const { appLink } = await phoenix.auth.startSameDevice({
    // Aladin app; its iPhone and Android builds register different schemes.
    scheme: isIPhone ? "vn.aladinapp" : "com.aladincontract.company",
    context: "/orders",        // returned to you unchanged when sign-in completes
  });
  openAppButton.href = appLink; // must be tapped: iOS does not open apps from a script
} catch (e) {
  if (!(e instanceof PhoenixKeyError)) throw e;
  // The server is too old, or the browser blocks localStorage.
  if (e.code === "same_device_unsupported" || e.code === "same_device_storage_unavailable") showQr();
  else throw e;
}
```

Phones often reload a page left in the background. When the login page loads, pick up the sign-in it was
waiting for instead of starting another:

```ts
const sid = phoenix.auth.getPendingSameDeviceSid(); // null when there is none, or it has expired
if (sid) showCodeInput((code) => phoenix.auth.completeSameDevice({ sid, code }));
```

The page the app opens:

```ts
// https://<your domain>/login/complete
import { takeSameDeviceCompletion } from "@phoenixkeydid/phoenixkey-sdk";

const back = takeSameDeviceCompletion(); // reads #sid=…&code=… and removes it from the address bar
if (!back) return showLoginAgain();

try {
  const done = await phoenix.auth.completeSameDevice(back);
  if (done.status === "consumed") return showLoginAgain(); // tokens were already handed out once
  // A site outside PhoenixKey gets `app_token`: send it to your server and verify it there.
  await signInOnMyServer(done.app_token);
  router.push(done.context);
} catch (e) {
  if (!(e instanceof PhoenixKeyError)) throw e;
  if (e.code === "same_device_not_started_here") showOpenTheBrowserYouStartedIn();
  else if (e.code === "completion_code_invalid") showCodeInput(); // 5 wrong codes end the session
  else showLoginAgain(e.message);
}
```

`same_device_not_started_here` is a normal outcome: the app opens the page in the phone's default browser,
which may not be the one the person started in. Give the page they started on an input for the 6 digits and
call `completeSameDevice({ sid: init.session_id, code })` there. The code lasts 120 seconds.

**Tell people not to read the code to anyone.** Next to the input, write something like: "Type this code only
on this phone. Nobody from our company will ask you for it." Someone who starts a sign-in on their own phone
and gets another person to approve it needs only that code to enter the other person's account.

**Another app can claim the same scheme.** Neither iOS nor Android reserves `vn.aladinapp://` for one app, so
an impostor installed on the phone may open instead. It sees the session id, the challenge and your domain.
It does not get the tokens, which need this browser's cookie and `temp_token`, but it can show a fake approval
screen, or approve with its own account and leave the person signed in to that one. After sign-in, show which
account is in use. If the app publishes an Android App Link or an iOS Universal Link, prefer it: the system
checks those against the app's own domain. Build it from the same content, in the form the app documents:
`phoenix.auth.buildQrPayload(init, init.domain ?? undefined)`, with `init` from `startSameDevice`.

A site outside PhoenixKey needs a ServiceDID; without one the call fails with `service_did_missing`.

### Session storage is scoped per `appId` (v0.6.1+)

`localStorage` is per **origin**, not per app. Before v0.6.1 the SDK wrote three
fixed keys, so two apps on one domain — two sub-apps of a portal, two
environments on a staging host — overwrote each other's session: app A read the
ticket app B had just written, showed data under B's identity, and signed under
B's identity, with nothing reporting an error.

Keys are now suffixed with `appId` (`phoenix_session_token:orilife-web-v1`).
`PhoenixKeyClient` requires `appId` already, so **calling through the client
needs no change** — `phoenix.session.*` is pre-scoped to that instance. Only
code importing the free `session.*` functions directly passes the scope itself,
as a trailing argument:

```ts
import { setSession, getSessionToken } from "@phoenixkeydid/phoenixkey-sdk";

setSession(token, userDid, "orilife-web-v1");
getSessionToken("orilife-web-v1");
```

Omitting it is still allowed (the module stays usable standalone) and lands in
a `:default` bucket — it does **not** fall back to the old shared key.

**Upgrading costs one re-login.** The old unsuffixed entries are deleted on the
first `new PhoenixKeyClient(...)`, not migrated: a legacy blob carries no record
of which app wrote it, so adopting it would be a coin flip that hands app A the
session app B left behind — the very bug being fixed. Deleting also matters on
its own, because those entries hold a live 24 h session token and a 30 d
linked-device token that no scoped code path would ever clear again. The cost is
capped by TTLs that already exist: it shortens one cycle, it does not introduce a
new kind of interruption. Call `purgeLegacy()` yourself if you drive `session.*`
without ever constructing a client.

---

## Step 3 — Request a signature (after login)

When your app needs the user to authorize an action (transfer, settings change, etc.):

```ts
const sessionId = currentLoginSessionId; // from Step 2

const intent = phoenix.signRequest.buildIntent({
  type: "TRANSFER",
  body: { amount: "100 LAMP", to: "addr1q..." },
  display_text: "Transfer 100 LAMP to shop", // user sees this on phone
});

const stream = phoenix.signRequest.openStream(sessionId, sessionToken, {
  onMessage: ({ type, data }) => {
    if (type === "signed" && data.status === "approved") {
      // Forward to your backend → verify with verifier SDK (Step 4)
      submitToBackend({
        intent,
        signature: data.signature,
        public_key_hex: data.public_key_hex,
        user_did: phoenix.session.getSessionMeta()?.userDid,
      });
    }
    if (type === "cancelled") showToast("Signing cancelled");
  },
});
await stream.connect();

await phoenix.signRequest.create(sessionId, intent);
```

---

## Step 4 — Verify on your backend

Verify signatures locally — no PhoenixKey server roundtrip per request.

```ts
import { PhoenixKeyVerifier } from "@phoenixkeydid/phoenixkey-sdk/verifier";

const verifier = new PhoenixKeyVerifier({ network: "preprod" }); // the only network whose signatures pass
// With your own `phoenixkeyApiUrl`, `network` is required: the constructor throws without it.

// In your route handler
app.post("/orilife/transfer", async (req, res) => {
  const { user_did, intent, signature } = req.body;

  const result = await verifier.verifyIntent({ user_did, intent, signature });
  if (!result.valid) {
    return res.status(403).json({ error: result.reason });
  }

  // signature valid — process transaction
  await processTransfer(user_did, intent.body);
  res.json({ ok: true });
});
```

For the **login flow**, verify the auth proof similarly:

```ts
const r = await verifier.verifyAuthProof({
  user_did,
  signature,
  challenge,
  domain: "orilife.com",
  timestamp,
});
if (r.valid) {
  // Issue your own session for the user — they're authenticated
}
```

`verifyAuthProof` accepts only the `PHOENIXKEY_RP_AUTH:v1` signing envelope by default.
The legacy `challenge:domain:timestamp` form is refused (`valid: false`) because it is not
injective, so one signature can verify at two relying parties. If some signers have not moved
yet, opt in explicitly with `new PhoenixKeyVerifier({ acceptLegacyEnvelope: true })` and log
`r.envelope === "legacy"` to know when to switch it off (see `RP-AUTH-ENVELOPE.md`). This works
on Preprod only; with another `network` the constructor throws `legacy_envelope_preprod_only`.

A protocol that puts a signature purpose or a key algorithm in its signed bytes uses the fixed
numbers in [`signature-codes.md`](./signature-codes.md). `PhoenixKeyVerifier` does not apply
the suite rules in that file: it checks P-256 only, and accepts DER and any `s`.

### Revoked keys are rejected (v0.4.0+)

`GET /identity/{did}/pubkey` answers **200 for a revoked owner key too** — that is
deliberate, so a relying party can tell "this key was revoked" apart from "this DID
never existed" (404). **A 200 therefore does not mean the key is usable.**

The verifier reads `status` and refuses anything that is not `"active"`, so a
mathematically valid signature made with a key the user has already revoked comes
back as:

```ts
{ valid: false, user_did, reason: "key_revoked: 2026-08-01T00:00:00Z" }
```

Two things follow for integrators:

- If you call `verifier.resolvePubkey(did)` yourself, it now **throws**
  `PhoenixKeyError { code: "key_revoked" }` instead of handing back the hex of a
  revoked key. Use `verifier.resolveKey(did)` when you want the raw record —
  `{ public_key_hex, key_role, key_id, status, created_at, revoked_at }` — and want
  to decide for yourself.
- **Resolved keys are not cached by default** (`cacheTtlMs: 0`). A cached entry was
  fetched while the key was still active, so it carries `status: "active"` and passes
  the revocation gate — meaning any TTL above zero is a window in which a key the
  user has already rotated away still verifies. That window falls exactly on the
  event it matters for, because people rotate keys *after* a compromise.
  Turn caching on knowingly if the extra `GET /identity/{did}/pubkey` per
  verification is measurably too expensive:
  `new PhoenixKeyVerifier({ cacheTtlMs: 30_000 })` — and size the number against
  how long you are willing to accept a stolen key after its owner replaced it.

If you built your own verification path instead of using this SDK, check that it
reads `status` — reading only `public_key_hex` accepts revoked keys.

### Many devices, one DID — pass the signing key to `verifyIntent`

A DID can hold several `owner` keys at once (one per device). Without a key hint the
verifier can only ask the server for the **newest** owner key, so a signature made on
the user's other device comes back `signature_invalid`. The sign-request `signed` SSE
event already carries `public_key_hex`; forward it:

```ts
const r = await verifier.verifyIntent({
  user_did,
  intent,
  signature,
  public_key_hex,   // from the "signed" event — optional, backward compatible
});
```

With the hint the verifier calls `GET /identity/{did}/pubkey?key=<hex>`, then applies
the same gates as before (`status === "active"`) plus `key_role === "owner"` (this
lookup returns manager/viewer keys too, which must not be able to sign intents).
The hex is only a *lookup hint*: the signature is checked against the key the server
returns for that exact (DID, key) pair. A 404 fails the verification
(`resolve_failed`) — it never falls back to the newest key. On any non-2xx the thrown
`PhoenixKeyError` keeps the server's numeric error code in `rawCode` and its message
verbatim: `2094` `DID_HASH_PART_MISSING` (HTTP 400) means the `did:` string is missing
its 64-hex segment — fix it on your side; `3002` `KEY_NOT_FOUND` (HTTP 404) means the
DID/key does not exist. The cache is keyed by
(DID, key), so two devices never share an entry.

`verifyAuthProof` has no such hint yet: the login proof does not carry the signing
key, so it still verifies against the newest owner key only.

---

## Step 5 — Wallet & MAGIC accrual (v0.3.0+)

```ts
// Server-snapshot balance — needs the session of the SAME DID (Bearer token);
// throws "Not authenticated" without one, and the server answers 401 for any other DID.
// The server route is deprecated: prefer `wallet.getAll(userDid)` (wallets + MAGIC + vault).
const balance = await phoenix.wallet.getBalance(userDid);
// → { balance_lovelace, balance_lamp, balance_carp, balance_magic, magic_accrued, magic_rate_per_slot, last_accrual_slot, current_slot }
// Large quantities are decimal STRINGS on the wire (BigInt(balance.balance_lamp)); slots are numbers.
```

> MAGIC is not minted to a wallet: the old `claimMagic()` (`POST /wallet/magic/claim`)
> was removed in 0.8.0 because the server always answers `410 MAGIC_CLAIM_DEPRECATED`.
> Read the MAGIC balance from `wallet.getAll()` (`magic`) / the Wakeme vault instead —
> the deprecated balance route always returns its MAGIC fields as `0` / `""`.
>
> `WalletModule.extrapolateAccrued()` is likewise deprecated and slated for
> removal: it extrapolates the dropped per-wallet accrual model
> (`magic_rate_per_slot` — always `""` from the server), but MAGIC is an
> accounting number in the Vault, accrued per vault rather than at a per-slot
> wallet rate — there is nothing to extrapolate client-side. Read MAGIC from
> `wallet.getAll(userDid)` (`magic.available` / `magic.accrued`) or
> `wakeme.getVaultMagic(userDid)` (Step 6); see
> [INTEGRATION.md §2.1](INTEGRATION.md) for the live endpoint map.

---

## Step 6 — Wakeme (vault LAMP → MAGIC → vesting)

Wakeme is one name for what used to be two: *Activation* and *GetLAMP*. It runs
under `/wakeme/*`. The old *GetMAGIC* module (buy CARP with fiat) no longer
exists: the server answers `410 GETMAGIC_MODULE_RETIRED` since 2026-09-14 and the
SDK removed `quoteMagic` / `checkoutMagic` / `getMagicOrder` in 0.8.0 (see
`CHANGELOG.md`).

```ts
// 1. how much would a new user get right now?
const pot = await phoenix.wakeme.getPotStatus();
// → { pot_balance_lamp: "…", current_dlamp, d_cap, scale, saturated }
//   note: `current_dlamp`, not `current_d_lamp` — see the type's doc comment

// 2. build the activation batch. Each person activates Wakeme exactly ONCE, in the
//    DID-creation batch; there is no standalone GetLAMP call any more.
//    `eligibilityTicket` is optional (the service asks Knowme for the RING ticket itself).
const batch = await phoenix.wakeme.buildActivation({ userDid });
// → { batchId, network, n, expiresAtMs, txs: [{ index, kind, unsignedTxCbor, bodyHash, … }], ringStatus }
//   wire keys of this route are camelCase (not snake_case)

// 3. sign every tx in the Enclave, then hand all witnesses back in one call
const { batchId, state } = await phoenix.wakeme.submitActivation({
  batchId: batch.batchId,
  witnesses: batch.txs.map((t) => ({ kind: t.kind, bodyHash: t.bodyHash, witnessSetCbor: signInEnclave(t) })),
});

// 4. dashboard
const vault = await phoenix.wakeme.getVaultStatus(userDid);
// phase 1 = Daily (locked LAMP generates MAGIC; nothing settles, nothing is taken back)
// phase 2 = Epochy (an epoch with enough MAGIC spent moves 5 nightly units of
//           `conditional_lamp` into `owned_lamp` — 5 LAMP at the D = 1001 cap)
```

The vault is **keyless by design, once the validator is deployed**: the server holds no key that governs a user's LAMP.
`owned_lamp` is a record in the vault's datum that the LAMP can no longer be
reclaimed — it stays in the vault, and no transaction moves it to a wallet. Only
`conditional_lamp` can go back to the pot, and only after both the user's MAGIC
spending and the DID itself have been silent for 1001 epochs or more. The pot has no
withdraw path at all.

Locked LAMP is a **right of use**, not a loan — no interest, no ownership, no
voting weight until it vests. Nothing is borrowed, nothing is owed.

> **Endpoint status.** These routes are bound and their payloads are settled,
> but the service answers `501 NOT_YET_IMPLEMENTED` until the vault validator is
> deployed and the pot is funded. Build the UI now; the shapes will not move.

The SDK never builds or parses redeemer CBOR — the server assembles the
transaction, the Enclave signs it.

`phoenix.activation` still resolves to the same module, deprecated, for one
release. Every module reads the same `_getSessionToken` getter — call
`setSession(token, meta)` once.

The **200 k₫ → 1001 LAMP + 10 ADA package through a Genie agent is retired**.
`initiate()` / `mockConfirmPayment()` / `submitTx()` are marked `@deprecated`
and still call `/activation/*`, which has no `/wakeme/*` counterpart.

---

## Step 7 — One person, many devices (owner / manager / viewer)

A PhoenixKey user can be logged in on several devices at once (their phone as
`owner`, a second phone or a browser session as `manager`, a read-only client
as `viewer`). If your app receives an `app_token` — via
`POST /auth/token/exchange`, for a `ServiceDID` you own — there are three
things you need to know before you trust it.

**1. `app_token` carries `key_role` — you must gate on it yourself.**
Don't assume every session is a full-power owner session. Verify the token's
signature first (never read a JWT payload without verifying it — that's how
a forged token gets treated as real), then check the role before allowing a
sensitive action:

```ts
import { AppTokenVerifier } from "@phoenixkeydid/phoenixkey-sdk/verifier";
import { keyRoleAtLeast } from "@phoenixkeydid/phoenixkey-sdk";

const verifier = new AppTokenVerifier();

app.post("/orilife/transfer", async (req, res) => {
  const claims = await verifier.verify(req.headers.authorization?.slice(7) ?? "", "did:phoenix:svc:orilife");

  if (!keyRoleAtLeast(claims.key_role, "manager")) {
    return res.status(403).json({ error: "This device session cannot sign transactions" });
  }

  // claims.sub is the user's DID, claims.key_id identifies the device key
  await processTransfer(claims.sub, req.body);
  res.json({ ok: true });
});
```

**Pin the signing key.** By default `AppTokenVerifier` trusts whatever keys the
JWKS (`/api/v1/.well-known/jwks.json`) returns. TLS ends at the CDN edge, so a
bad or coerced CDN could add a key of its own and mint `app_token`s for any
DID. Pin the thumbprint(s) of the key you expect, taken from a JWKS you
checked out of band:

```bash
# RFC 7638 thumbprint of the first key in a saved jwks.json
jq -cj '.keys[0] | {crv, kty, x}' jwks.json | openssl dgst -sha256 -binary \
  | openssl base64 -A | tr '+/' '-_' | tr -d '='
```

```ts
import { AppTokenVerifier, ed25519JwkThumbprint } from "@phoenixkeydid/phoenixkey-sdk/verifier";

const verifier = new AppTokenVerifier({
  pinnedJwkThumbprints: ["<thumbprint from the command above>"],  // or ed25519JwkThumbprint(jwk)
});
```

Keys whose thumbprint is not listed are ignored; a token pointing at one fails
with `jwks_key_not_pinned` (no fallback to another key). An empty list throws
at construction. Without the option the old behaviour stays, with one
`console.warn` per instance (route it with `onWarning`). When PhoenixKey rotates
its signing key, verify the new JWKS out of band and add the new thumbprint
before the old key is retired.

**2. `key_role: "viewer"` from an old session means "role unknown", not "restricted on purpose".**
Sessions minted before PhoenixKey added role claims — or a token whose
`key_role` claim is missing/garbled — come back as `"viewer"` (the SDK's
`keyRoleFromClaim()` fail-safe never guesses `"owner"` for unclear input).
Don't treat every `"viewer"` as a suspicious or malicious client — it resolves
itself the next time that user logs in fresh. If your app has actions that a
genuine `viewer` role should never be blocked from (read-only stuff), keep
those open regardless of this ambiguity.

**3. A revoked device's `app_token` still works until it expires.**
Revoking a device key (`client.devices.revokeDevice(keyId)`, below) kills
that device's PhoenixKey *session* on its very next call — but any
`app_token` already minted from that session keeps verifying successfully
until its own `exp` (currently 15 minutes) — signature verification alone
can't know a session was revoked afterward. If your app needs near-immediate
revocation (e.g. a compromised device), don't rely on `exp` — re-check with
PhoenixKey (or keep your own short-lived cache of revoked `key_id`s) instead
of trusting the token for its full lifetime.

### Managing your own devices (requires an `owner` session)

```ts
const { devices } = await phoenix.devices.listDevices();
// [{ key_id, device_name, key_role, status, created_at, last_used_at, current }, ...]

await phoenix.devices.renameDevice(someKeyId, "Laptop văn phòng");

await phoenix.devices.revokeDevice(someOldKeyId);
// throws PhoenixKeyError({ code: "last_owner_key" }) if it's your last active owner key —
// go through account recovery instead of revoking your only way in.
```

A `manager`/`viewer` session calling any of these three gets
`PhoenixKeyError({ code: "key_role_forbidden" })` — device management is
owner-only, by backend design, not something the SDK can loosen.

---

## Give a VM, container or server its own DID

Run one command on the machine that needs an identity: a build runner, a server, a container where an AI agent works.

```bash
npx --package https://github.com/PhoenixKeyDID/PhoenixKey-SDK/releases/download/v<version>/phoenixkey-sdk.tgz \
  phoenixkey device enroll --owner did:phoenix:<you> --class ci_runner
```

1. The machine makes its own key in `~/.phoenixkey/device.json` (mode 600). The key never leaves it.
2. It prints a QR code, the same content as a link, and a check code.
3. You open the link in the Aladin app, compare the check code, and accept with your fingerprint or face.
4. The machine confirms you are the owner it was told to expect and becomes a DeviceDID you own.

To check the package before running it, download it with `SHA256SUMS` from the same release and run `sha256sum -c SHA256SUMS`.

Your phone key is never copied to the machine, and you can revoke the machine without touching your other devices.

| Option | Meaning |
|---|---|
| `--owner <did>` | The only owner to accept. Without it, the command asks at the terminal; with no terminal it stops. |
| `--class <name>` | What the machine is: `a-z`, `0-9`, `_` (default `server`). |
| `--key-file <path>` | Where the key lives. In a container, put it on a volume, or every start is a new machine. |
| `--network <name>` | Network the API serves: `preprod` (default), `preview`, `mainnet`. |
| `--json` | Result as one line of JSON on standard output. |

`phoenixkey device status` tells whether the machine is still accepted. Exit codes: `0` active, `1` error, `2` wrong usage, `3` not enrolled, refused, expired or revoked.

- Needs Node 18.3 or newer and an app version that can claim devices. Both the machine and the phone need the network; there is no offline mode.
- A DeviceDID says *which machine this is and who owns it*. It does not by itself allow the machine to spend or to sign for you.
- Enroll when the machine starts, not while building an image: every container from that image would hold the same key.
- The link is printed, so it ends up in the log of a CI job. A reader of the log can claim first; with `--owner` the machine refuses them, and you run the command again.
- For a key inside a TPM or HSM, use `client.enrollment` with your own `DeviceSigner`.

## Errors

All SDK methods throw `PhoenixKeyError`:

```ts
import { PhoenixKeyError } from "@phoenixkeydid/phoenixkey-sdk";

try {
  await phoenix.auth.initSession();
} catch (err) {
  if (err instanceof PhoenixKeyError) {
    // err.code:    "session_expired" | "signature_invalid" | "nonce_already_used" |
    //              "key_role_forbidden" | "last_owner_key" | "device_name_invalid" | ...
    // err.status:  HTTP status
    // err.userMessageKey: i18n key — "errors.unauthorized", etc.
  }
}
```

---

## Reference

- Integration declaration (endpoints, readiness, error codes): [INTEGRATION.md](INTEGRATION.md)
- Live API: `https://api.phoenixkey.me/api/v1/swagger-ui.html`
- Tokens — `temp_token` 5 min (login SSE), `session_token` 24 h (auth header), `linked_device_token` 30 days (skip QR), `app_token` 15 min (per-`ServiceDID` SSO via `POST /auth/token/exchange` — verify with `AppTokenVerifier`, see Step 7).

License: MIT.
