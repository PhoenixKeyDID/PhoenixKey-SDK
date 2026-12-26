# Signature codes for `did:phoenix`: purposes and suites

This file is the registry of two `u16` codes that verifiers put inside the bytes a
`did:phoenix` key signs, or inside the fingerprint of such a key:

- the **purpose code** says what a signature is for;
- the **suite code** says which algorithm the key belongs to.

This file fixes the codes and the key bytes. How a key fingerprint is computed is defined by
the protocol that uses it.

Both are encoded as two bytes, big-endian (`0x0001` is `00 01`).

## Rules

1. **A published number never changes meaning and is never reused.** A change would
   invalidate every signature and key fingerprint already made with it. A retired code
   stays in the table, marked retired.
2. **Unknown means reject.** A verifier compiles in the codes it accepts. It rejects any
   other value; it does not fall back to a default.
3. **The verifier supplies the purpose code itself**, from the protocol it is running. It
   never reads the purpose from the request.
4. New codes are added by a pull request to this file.

## Purpose codes

| Code | Name | DID Core relationship | Status |
|---|---|---|---|
| `0x0000` | none | none | invalid, always reject |
| `0x0001` | `AUTHENTICATE` | `authentication` | assigned |
| `0x0002` | `ASSERT` | `assertionMethod` | assigned |
| `0x0003` | `CAPABILITY_INVOKE` | `capabilityInvocation` | assigned |
| `0x0004` | `CAPABILITY_DELEGATE` | `capabilityDelegation` | assigned |
| `0x0005` | `KEY_AGREEMENT` | `keyAgreement` | assigned; never used to sign, reject any signature that carries it |
| `0x0006`–`0x00FF` | | | unassigned, reject |
| `0x0100`–`0x7FFF` | | | PhoenixKey-specific purposes, assigned one by one in this file; none yet, reject |
| `0x8000`–`0xFFFF` | | | reserved, reject |

A key may sign for a purpose only if the DID document lists that key under the matching
relationship. The relationships themselves are defined by
[W3C DID Core 1.0 §5.3](https://www.w3.org/TR/did-1.0/#verification-relationships).

## Suite codes

| Code | Name | Public key bytes | Signature bytes | Status |
|---|---|---|---|---|
| `0x0000` | none | | | invalid, always reject |
| `0x0001`–`0x0300` | | | | reserved, never a signature suite, reject |
| `0x0301` | `ED25519` | 32 bytes, [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) encoding | 64 bytes | assigned |
| `0x0302` | `ECDSA_P256` | 33 bytes, SEC1 compressed (`02` or `03`, then x) | 64 bytes, `r ‖ s`, each 32 bytes big-endian; not DER | assigned |
| `0x0303` | `ED25519_MLDSA44` | not specified yet | not specified yet | number reserved, reject until specified |
| `0x0304`–`0x03FF` | | | | unassigned signature suites, reject |
| `0x0400`–`0xFFFF` | | | | reserved, reject |

`ED25519` is pure Ed25519: the message is signed directly, without hashing it first. RFC
8032 leaves some edge cases to the implementation, so two verifiers could disagree on a
signature that was crafted on purpose. Here a verifier:

- rejects `S ≥ L`, and any `A` or `R` that is not a canonical point encoding;
- rejects a public key `A` of small order, and an `R` of small order;
- checks the equation without the cofactor, `[S]B = R + [k]A`. Some libraries multiply both
  sides by 8, so check which one yours does. `@noble/curves` always does, whatever options
  you pass; it never rejects a small-order `R`, and it rejects a small-order `A` only with
  `zip215: false`. The default, `zip215: true`, also accepts encodings of `A` and `R` that
  are not canonical. A verifier built on it must pass `zip215: false` and add the two checks
  that are still missing: `R` is not of small order, and the equation holds without the
  cofactor.

`ECDSA_P256` is ECDSA over P-256 with SHA-256 (ES256). The request signatures of the
PhoenixKey REST API are a separate format: there P-256 signatures are DER, see
[INTEGRATION.md](INTEGRATION.md). Three details matter for interoperability:

- **Low-S only.** A signature with `s > n/2` is rejected; the verifier does not normalize
  it. Secure Enclave and Android Keystore return DER with any `s`, so the signer must
  convert DER to `r ‖ s` and replace `s` with `n − s` when `s > n/2`. Many libraries accept
  both forms, so check this separately, before verifying.
- **The PhoenixKey app does not convert yet.** Today it sends the DER signature as the chip
  returns it, and `s` is high about half of the time. The conversion is tracked in
  [PhoenixKey-Core#523](https://github.com/PhoenixKeyDID/PhoenixKey-Core/issues/523). Do not
  put this suite in front of users before that issue is closed.
- **Fingerprints use the compressed key.** The DID document may carry `#device-key` in
  another encoding. Convert it to the 33-byte form first, so one key has one fingerprint.

### Why signature suites start at `0x0301`

Envelope encryption in the same ecosystem has its own `u16` suite field, and there
`0x0001` already names an X25519 suite. The two fields are separate and never share a
byte position. Signature suites still use their own range, so that a number copied into
the wrong field is unknown there instead of naming another algorithm.

## Which key signs in

The `authentication` relationship of a `did:phoenix` document lists `#device-key`. A sign-in
signature uses purpose `AUTHENTICATE` (`0x0001`) and the suite that matches the `type` of
that key. Never infer the suite from the purpose:

| `type` of the key in the DID document | Suite |
|---|---|
| `EcdsaSecp256r1VerificationKey2019` | `ECDSA_P256` (`0x0302`) |
| `Ed25519VerificationKey2020` | `ED25519` (`0x0301`) |
| anything else | reject |

Read the type from the document; do not infer it from the kind of DID. The phone app creates
P-256 keys, and a child DID, such as a service or a device, may have an Ed25519 `#device-key`.
Reject the signature when its suite does not match the key type.

`PhoenixKeyVerifier` in this SDK does not implement these suites. It checks P-256 only and
accepts DER and any `s`; for an Ed25519 `#device-key` it answers `signature_invalid`.

`#controller-key` is also Ed25519, but it is not listed under `authentication`, so it does
not sign in. See the example document in [`method.md`](./method.md#3-did-document), section 3.

These codes do not change the message format in
[`RP-AUTH-ENVELOPE.md`](./RP-AUTH-ENVELOPE.md), which carries neither code.

## Changes

| Date | Change |
|---|---|
| 2026-12-26 | First publication: purposes `0x0000`–`0x0005` and the ranges above; suites `0x0301`, `0x0302`; `0x0303` reserved |
| 2026-12-27 | Clarified which Ed25519 checks a verifier built on `@noble/curves` must add. No code or rule changed |
