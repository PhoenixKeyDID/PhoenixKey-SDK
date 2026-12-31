/**
 * PhoenixKey SDK — headless device enrollment
 *
 * A machine without a screen of its own (VM, container, CI runner, server)
 * gets a DeviceDID owned by a person or an organisation, without anyone's
 * private key leaving the place where it was made:
 *
 *   1. the machine makes its own key and posts an *offer* signed by that key;
 *   2. it shows a QR code and a check code;
 *   3. the owner scans the QR in the app, compares the check code, and claims;
 *   4. the machine sees who claimed it and confirms (or rejects);
 *   5. the server creates the DeviceDID.
 *
 * Neither side trusts the QR on its own. The owner compares a check code that
 * the app computes itself; the machine confirms only an owner it expects.
 *
 * No Node import here: this file is part of the browser entry point.
 */

import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, randomBytes } from "@noble/hashes/utils";

import { createFetcher, type FetchOptions } from "./fetcher";
import { canonicalMessage } from "./internal/canonicalMessage";
import { assertCardanoNetwork, wrapOffchainMessage, type CardanoNetwork } from "./internal/offchainNetwork";

export const DEVICE_POP_PREFIX = "PHOENIXKEY_DEVICE_POP_V1:";
export const DEVICE_OFFER_POLL_PREFIX = "PHOENIXKEY_DEVICE_OFFER_POLL_V2:";
export const DEVICE_OFFER_REJECT_PREFIX = "PHOENIXKEY_DEVICE_OFFER_REJECT_V2:";
export const DEVICE_LOOKUP_PREFIX = "PHOENIXKEY_DEVICE_LOOKUP:";
export const CHILD_DID_CREATE_PREFIX = "PHOENIXKEY_CHILD_DID_CREATE:";
/** Hashed locally on both sides, never signed and never sent to the server. */
export const DEVICE_OFFER_CHECK_PREFIX = "PHOENIXKEY_DEVICE_OFFER_CHECK_V1:";

/** The server accepts `expires_at` in `(now, now + 600]`; half of it leaves room for clock drift both ways. */
export const DEVICE_PROOF_TTL_SECONDS = 300;

export type DeviceKeyType = "ed25519" | "p256";

const OFFER_ID = /^[0-9a-f]{32}$/;
const DEVICE_CLASS = /^[a-z0-9_]{1,40}$/;
const PUBLIC_KEY: Record<DeviceKeyType, RegExp> = {
  ed25519: /^[0-9a-f]{64}$/,
  p256: /^0[23][0-9a-f]{64}$/,
};

/**
 * Holds the device key. `sign` receives the message itself, network name included, and returns lowercase
 * hex: the 64-byte signature for Ed25519, or ASN.1 DER of ECDSA over
 * SHA-256(message) for P-256. The private key stays with the implementation,
 * so a TPM or an HSM fits here.
 */
export type DeviceSigner = {
  keyType: DeviceKeyType;
  /** Ed25519: 64 lowercase hex. P-256: SEC1 compressed, 66 lowercase hex. */
  publicKeyHex: string;
  sign(message: Uint8Array): Promise<string> | string;
};

export type DeviceProofInput = {
  /** `""` while no owner has claimed the offer. */
  ownerDid: string;
  deviceClass: string;
  keyType: DeviceKeyType;
  publicKeyHex: string;
  /** `""` when creating the offer. */
  offerId: string;
  nonce: string;
  /** Unix seconds. */
  expiresAt: number;
};

/**
 * What the device key signs to prove it exists, both when offering and when confirming.
 *
 * @param network Network of the server that checks the signature. Default
 *   `"preprod"`; a mainnet or preview server refuses a signature made with the
 *   default. The result is already bound to the network: sign it as it is.
 */
export function buildDeviceProofMessage(input: DeviceProofInput, network: CardanoNetwork = "preprod"): Uint8Array {
  const message = canonicalMessage(DEVICE_POP_PREFIX, [
    input.ownerDid,
    "device",
    input.deviceClass,
    input.keyType,
    input.publicKeyHex,
    input.offerId,
    input.nonce,
    String(input.expiresAt),
  ]);
  return wrapOffchainMessage(network, message);
}

export type DeviceClaimInput = {
  ownerDid: string;
  /** Name the owner gives the machine, 1–100 characters. */
  label: string;
  nonce: string;
  link: DeviceEnrollmentLink;
};

/**
 * What the OWNER's key signs to claim an offer. The key and the class come from the scanned link.
 *
 * @param network Network of the server that checks the signature. Default
 *   `"preprod"`; a mainnet or preview server refuses a signature made with the
 *   default. The result is already bound to the network: sign it as it is.
 */
export function buildDeviceClaimMessage(input: DeviceClaimInput, network: CardanoNetwork = "preprod"): Uint8Array {
  const message = canonicalMessage(CHILD_DID_CREATE_PREFIX, [
    input.ownerDid,
    "device",
    input.label,
    input.nonce,
    input.link.publicKeyHex,
    input.link.keyType,
    input.link.deviceClass,
    input.link.offerId,
  ]);
  return wrapOffchainMessage(network, message);
}

// ─── QR link + check code ─────────────────────────────────────────────────────

export type DeviceEnrollmentLink = {
  offerId: string;
  publicKeyHex: string;
  keyType: DeviceKeyType;
  deviceClass: string;
  /** Unix seconds; display only, the server enforces its own expiry. */
  expiresAt: number;
};

export const DEVICE_ENROLLMENT_LINK_PREFIX = "phoenixkey:device-enroll?";

function assertLinkFields(link: DeviceEnrollmentLink): void {
  const bad = (what: string): never => {
    throw new Error(`Device enrollment link: invalid ${what}`);
  };
  if (!OFFER_ID.test(link.offerId)) bad("offer id");
  if (link.keyType !== "ed25519" && link.keyType !== "p256") bad("key type");
  if (!PUBLIC_KEY[link.keyType].test(link.publicKeyHex)) bad("public key");
  if (!DEVICE_CLASS.test(link.deviceClass)) bad("device class");
  if (!Number.isSafeInteger(link.expiresAt) || link.expiresAt <= 0) bad("expiry");
}

/** The text inside the QR code. Holds public values only, so it may also be pasted by hand. */
export function buildDeviceEnrollmentLink(link: DeviceEnrollmentLink): string {
  assertLinkFields(link);
  return (
    `${DEVICE_ENROLLMENT_LINK_PREFIX}v=1&o=${link.offerId}&k=${link.publicKeyHex}` +
    `&t=${link.keyType}&c=${link.deviceClass}&e=${link.expiresAt}`
  );
}

/**
 * Reads a scanned link. Throws on anything malformed, repeated or of another
 * version. Unknown parameters are ignored.
 *
 * No field is trusted because it was in the QR: the server checks the owner's
 * signature against the key and class it stored for the offer, and the check
 * code covers all of them.
 */
export function parseDeviceEnrollmentLink(text: string): DeviceEnrollmentLink {
  if (!text.startsWith(DEVICE_ENROLLMENT_LINK_PREFIX)) {
    throw new Error("Not a device enrollment link");
  }
  const params = new Map<string, string>();
  for (const pair of text.slice(DEVICE_ENROLLMENT_LINK_PREFIX.length).split("&")) {
    const eq = pair.indexOf("=");
    const name = eq === -1 ? pair : pair.slice(0, eq);
    if (params.has(name)) throw new Error(`Device enrollment link: "${name}" appears twice`);
    params.set(name, eq === -1 ? "" : pair.slice(eq + 1));
  }
  if (params.get("v") !== "1") throw new Error("Device enrollment link: unsupported version");
  const expiry = params.get("e") ?? "";
  const link: DeviceEnrollmentLink = {
    offerId: params.get("o") ?? "",
    publicKeyHex: params.get("k") ?? "",
    keyType: params.get("t") as DeviceKeyType,
    deviceClass: params.get("c") ?? "",
    expiresAt: /^[1-9][0-9]{0,15}$/.test(expiry) ? Number(expiry) : NaN,
  };
  assertLinkFields(link);
  return link;
}

const CHECK_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/**
 * Eight characters (40 bits), `XXXX-XXXX`, that the machine prints and the app
 * computes from the scanned link. Equal codes mean the owner is claiming this
 * machine and not one whose QR was put in its place.
 *
 * The app must compute it, never read it from the QR. It cannot be searched
 * for offline: the offer id is drawn by the server after the key is fixed, so
 * every attempt costs one request.
 */
export function deviceEnrollmentCheckCode(
  link: Pick<DeviceEnrollmentLink, "offerId" | "publicKeyHex" | "keyType" | "deviceClass">,
): string {
  const digest = sha256(
    canonicalMessage(DEVICE_OFFER_CHECK_PREFIX, [
      link.offerId,
      link.publicKeyHex,
      link.keyType,
      link.deviceClass,
    ]),
  );
  let bits = 0;
  let held = 0;
  let out = "";
  for (const byte of digest.subarray(0, 5)) {
    held = (held << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += CHECK_ALPHABET[(held >>> bits) & 31];
    }
    held &= (1 << bits) - 1;
  }
  return `${out.slice(0, 4)}-${out.slice(4)}`;
}

// ─── Server calls ─────────────────────────────────────────────────────────────

export type DeviceEnrollmentOffer = DeviceEnrollmentLink & {
  /** Text for the QR code. */
  link: string;
  /** Show this next to the QR code. */
  checkCode: string;
};

export type DeviceEnrollmentStatus = {
  offer_id: string;
  status: "pending" | "claimed" | "approved" | "rejected" | "expired";
  short_code?: string;
  expires_at?: string;
  /** Present when `claimed` or `approved`. */
  owner_did?: string;
  label?: string;
  /** Present when `approved`. */
  device_did?: string;
};

export type DeviceVerification =
  | { match: false }
  | {
      match: true;
      status: "active" | "revoked";
      key_type?: DeviceKeyType;
      device_pubkey?: string;
      owner_did: string;
      revoked_at: string | null;
    };

function randomNonce(): string {
  return bytesToHex(randomBytes(16));
}

const nowSeconds = (): number => Math.floor(Date.now() / 1000);

/**
 * The device's side of enrollment. No session: every call is signed by the
 * device key. Reach it as `client.enrollment`, or construct it directly on a
 * machine that has no app id.
 */
export class DeviceEnrollmentModule {
  private fetch: ReturnType<typeof createFetcher>;

  /**
   * @param network Network `baseUrl` serves; every signature is bound to it.
   *   Default `"preprod"`: a mainnet or preview server refuses those signatures.
   * @throws PhoenixKeyError `offchain_network_unknown` for any other name.
   */
  constructor(
    baseUrl: string,
    private readonly network: CardanoNetwork = "preprod",
  ) {
    assertCardanoNetwork(network);
    this.fetch = createFetcher(baseUrl);
  }

  /** Posts a new offer. It lives for ten minutes. */
  async createOffer(signer: DeviceSigner, deviceClass: string): Promise<DeviceEnrollmentOffer> {
    // Checked before sending: found out afterwards, it would leave an offer nobody can show.
    if (!DEVICE_CLASS.test(deviceClass)) throw new Error("Device enrollment: invalid device class");
    const nonce = randomNonce();
    const expiresAt = nowSeconds() + DEVICE_PROOF_TTL_SECONDS;
    const signature = await signer.sign(
      buildDeviceProofMessage({
        ownerDid: "",
        deviceClass,
        keyType: signer.keyType,
        publicKeyHex: signer.publicKeyHex,
        offerId: "",
        nonce,
        expiresAt,
      }, this.network),
    );
    const created = await this.fetch<{ offer_id: string; expires_at: string }>(
      "/device/enrollment-offers",
      this.post({
        device_pubkey: signer.publicKeyHex,
        key_type: signer.keyType,
        device_class: deviceClass,
        nonce,
        expires_at: expiresAt,
        device_signature: signature,
      }),
    );
    const fields: DeviceEnrollmentLink = {
      offerId: created.offer_id,
      publicKeyHex: signer.publicKeyHex,
      keyType: signer.keyType,
      deviceClass,
      expiresAt: Math.floor(Date.parse(created.expires_at) / 1000),
    };
    return {
      ...fields,
      link: buildDeviceEnrollmentLink(fields),
      checkCode: deviceEnrollmentCheckCode(fields),
    };
  }

  /**
   * Current state of an offer, readable only with the key that made it.
   *
   * Each call signs the current time, so a captured signature stops working.
   * The server refuses (`device_offer_invalid`) when this machine's clock is
   * more than 120 seconds away from its own. The time is taken before
   * `signer.sign()`, so a signer that waits longer than that for someone to
   * touch it is refused as well.
   */
  async getOffer(signer: DeviceSigner, offerId: string): Promise<DeviceEnrollmentStatus> {
    const signedAt = String(nowSeconds());
    const signature = await signer.sign(
      wrapOffchainMessage(this.network, canonicalMessage(DEVICE_OFFER_POLL_PREFIX, [offerId, signedAt])),
    );
    return this.fetch<DeviceEnrollmentStatus>(
      `/device/enrollment-offers/${encodeURIComponent(offerId)}`,
      {
        method: "GET",
        headers: { "X-Device-Signature": signature, "X-Device-Signed-At": signedAt },
      } as FetchOptions,
    );
  }

  /**
   * Accepts the owner who claimed the offer; the server then creates the
   * DeviceDID. `ownerDid` is signed: pass the owner you decided to accept, and
   * the call fails if anyone else holds the claim.
   */
  async confirm(
    signer: DeviceSigner,
    offer: { offerId: string; deviceClass: string; ownerDid: string },
  ): Promise<{ device_did: string; owner_did: string }> {
    const nonce = randomNonce();
    const expiresAt = nowSeconds() + DEVICE_PROOF_TTL_SECONDS;
    const signature = await signer.sign(
      buildDeviceProofMessage({
        ownerDid: offer.ownerDid,
        deviceClass: offer.deviceClass,
        keyType: signer.keyType,
        publicKeyHex: signer.publicKeyHex,
        offerId: offer.offerId,
        nonce,
        expiresAt,
      }, this.network),
    );
    return this.fetch(
      `/device/enrollment-offers/${encodeURIComponent(offer.offerId)}/confirm`,
      this.post({ nonce, expires_at: expiresAt, device_signature: signature }),
    );
  }

  /**
   * Refuses the owner who claimed the offer. Final: a new offer is needed
   * afterwards. `ownerDid` is signed: pass the `owner_did` that `getOffer`
   * returned and you decided to refuse.
   */
  async reject(signer: DeviceSigner, offer: { offerId: string; ownerDid: string }): Promise<void> {
    // Plain JavaScript callers of the older `reject(signer, offerId)` get no type error.
    if (!offer?.offerId || !offer.ownerDid) {
      throw new Error("Device enrollment: reject needs { offerId, ownerDid }");
    }
    const signature = await signer.sign(
      wrapOffchainMessage(
        this.network,
        canonicalMessage(DEVICE_OFFER_REJECT_PREFIX, [offer.offerId, offer.ownerDid]),
      ),
    );
    await this.fetch(`/device/enrollment-offers/${encodeURIComponent(offer.offerId)}/reject`, {
      method: "POST",
      headers: { "X-Device-Signature": signature },
    } as FetchOptions);
  }

  /** Whether `deviceDid` belongs to `ownerDid`, and whether the owner has revoked it. Public. */
  async verify(deviceDid: string, ownerDid: string): Promise<DeviceVerification> {
    return this.fetch<DeviceVerification>(
      `/device/${encodeURIComponent(deviceDid)}/verify?owner_did=${encodeURIComponent(ownerDid)}`,
      { method: "GET" } as FetchOptions,
    );
  }

  /** DeviceDID of this key, for a machine that kept its key but lost its records. */
  async lookup(signer: DeviceSigner): Promise<{ device_did: string }> {
    const nonce = randomNonce();
    const expiresAt = nowSeconds() + DEVICE_PROOF_TTL_SECONDS;
    const signature = await signer.sign(
      wrapOffchainMessage(
        this.network,
        new TextEncoder().encode(`${DEVICE_LOOKUP_PREFIX}${signer.publicKeyHex}:${expiresAt}:${nonce}`),
      ),
    );
    return this.fetch(
      "/device/lookup",
      this.post({
        public_key_hex: signer.publicKeyHex,
        expires_at: expiresAt,
        nonce,
        signature_hex: signature,
      }),
    );
  }

  private post(body: unknown): FetchOptions {
    return { method: "POST", body: JSON.stringify(body) } as FetchOptions;
  }
}
