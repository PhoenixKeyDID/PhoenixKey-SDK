/**
 * Public interface for egg addresses.
 *
 * An egg address is a Cardano enterprise address (CIP-19) whose payment
 * credential is a script hash. This module only knows how to ENCODE a
 * credential that is already available, VALIDATE the shape of an address
 * string, and DISPLAY an address that the core library computed elsewhere.
 * It never computes the credential itself.
 *
 * CIP-19: https://cips.cardano.org/cip/CIP-19
 * bech32: https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki
 */

import { Bech32Error, bech32Decode, bech32Encode } from "./internal/bech32";

export type EggNetwork = "mainnet" | "testnet";

/** Address computed by the core library and handed to the host app. */
export interface EggAddress {
  /** bech32 string: `addr...` on mainnet, `addr_test...` on testnet. */
  bech32: string;
  /** Position of this egg among the owner's eggs (non-negative integer). */
  index: number;
  network: EggNetwork;
}

/** What the host app renders. */
export interface EggAddressDisplay {
  address: string;
  /** Shortened form, e.g. `addr1w8phkx...tcyjy7wx`. */
  short: string;
  index: number;
  network: EggNetwork;
}

export type EggAddressErrorCode =
  | "EMPTY"
  | "MIXED_CASE"
  | "BAD_BECH32"
  | "BAD_CHECKSUM"
  | "WRONG_HRP"
  | "WRONG_HEADER"
  | "WRONG_LENGTH"
  | "BAD_CREDENTIAL"
  | "BAD_INDEX"
  | "BAD_NETWORK"
  | "INVALID_INPUT_TYPE";

export class EggAddressFormatError extends Error {
  readonly code: EggAddressErrorCode;
  constructor(code: EggAddressErrorCode, message: string) {
    super(message);
    this.name = "EggAddressFormatError";
    this.code = code;
  }
}

const CREDENTIAL_BYTES = 28;
const ENTERPRISE_SCRIPT_TYPE = 0x7; // CIP-19 type 7: script payment credential, no stake part

function hrpFor(network: EggNetwork): string {
  if (network === "mainnet") return "addr";
  if (network === "testnet") return "addr_test";
  throw new EggAddressFormatError("BAD_NETWORK", `unknown network: ${String(network)}`);
}

function networkNibble(network: EggNetwork): number {
  hrpFor(network);
  return network === "mainnet" ? 1 : 0;
}

function requireString(v: unknown, what: string): string {
  if (typeof v !== "string") {
    throw new EggAddressFormatError("INVALID_INPUT_TYPE", `${what} must be a string`);
  }
  return v;
}

function decodeAddress(s: string): { hrp: string; data: Uint8Array } {
  if (s.length === 0) throw new EggAddressFormatError("EMPTY", "address is empty");
  try {
    return bech32Decode(s);
  } catch (e) {
    if (!(e instanceof Bech32Error)) throw e;
    const code: EggAddressErrorCode =
      e.kind === "MIXED_CASE" ? "MIXED_CASE" : e.kind === "BAD_CHECKSUM" ? "BAD_CHECKSUM" : "BAD_BECH32";
    throw new EggAddressFormatError(code, e.message);
  }
}

function hexToBytes(hexIn: unknown): Uint8Array {
  const hex = requireString(hexIn, "credential");
  if (!/^[0-9a-f]+$/.test(hex) || hex.length !== CREDENTIAL_BYTES * 2) {
    throw new EggAddressFormatError("BAD_CREDENTIAL", `credential must be ${CREDENTIAL_BYTES} bytes of lower-case hex (${CREDENTIAL_BYTES * 2} characters)`);
  }
  const out = new Uint8Array(CREDENTIAL_BYTES);
  for (let i = 0; i < CREDENTIAL_BYTES; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * Encode an enterprise address (script payment credential, no stake part)
 * from a 28-byte credential hash given as lower-case hex (upper-case is
 * rejected so a string round-trip compare never silently differs).
 */
export function encodeEnterpriseScriptAddress(credentialHex: string, network: EggNetwork): string {
  const cred = hexToBytes(credentialHex);
  const hrp = hrpFor(network);
  const raw = new Uint8Array(1 + CREDENTIAL_BYTES);
  raw[0] = (ENTERPRISE_SCRIPT_TYPE << 4) | networkNibble(network);
  raw.set(cred, 1);
  return bech32Encode(hrp, raw);
}

/**
 * Check that `address` has the egg address shape for `network`: right
 * prefix, valid checksum with canonical padding, enterprise-script header for
 * that network, 28-byte credential. Returns the credential as lower-case hex.
 * Throws EggAddressFormatError.
 *
 * This checks the SHAPE of a CIP-19 type-7 address (script hash, no stake
 * part) only. It does not prove the address is an egg of the caller.
 */
export function assertEggAddressShape(address: string, network: EggNetwork): string {
  const expectedHrp = hrpFor(network);
  const { hrp, data } = decodeAddress(requireString(address, "address"));
  if (hrp !== expectedHrp) {
    throw new EggAddressFormatError("WRONG_HRP", `expected prefix ${expectedHrp} for ${network}, got ${hrp}`);
  }
  if (data.length !== 1 + CREDENTIAL_BYTES) {
    throw new EggAddressFormatError("WRONG_LENGTH", `expected ${1 + CREDENTIAL_BYTES} bytes, got ${data.length}`);
  }
  const expectedHeader = (ENTERPRISE_SCRIPT_TYPE << 4) | networkNibble(network);
  if (data[0] !== expectedHeader) {
    throw new EggAddressFormatError(
      "WRONG_HEADER",
      `expected header 0x${expectedHeader.toString(16)}, got 0x${data[0].toString(16)}`,
    );
  }
  return Array.from(data.slice(1), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Boolean form of {@link assertEggAddressShape}. Returns false for any
 * malformed address (EggAddressFormatError); other errors propagate.
 *
 * Only the SHAPE of a type-7 address (script hash, no stake part) is checked.
 * Any such address passes, so this is not an ownership check.
 */
export function isEggAddressShape(address: string, network: EggNetwork): boolean {
  try {
    assertEggAddressShape(address, network);
    return true;
  } catch (e) {
    if (e instanceof EggAddressFormatError) return false;
    throw e;
  }
}

/**
 * Build the display object for an address that the core library already
 * computed. Throws EggAddressFormatError for any malformed input; never
 * returns an empty string.
 *
 * Only the SHAPE of a type-7 address (script hash, no stake part) is checked.
 * It does not prove the address is an egg of the caller, and `index` is a
 * display label that is not bound to the address.
 */
export function displayEggAddress(egg: EggAddress): EggAddressDisplay {
  if (egg === null || typeof egg !== "object") {
    throw new EggAddressFormatError("INVALID_INPUT_TYPE", "egg must be an object");
  }
  if (!Number.isSafeInteger(egg.index) || egg.index < 0) {
    throw new EggAddressFormatError("BAD_INDEX", "index must be a non-negative integer");
  }
  assertEggAddressShape(egg.bech32, egg.network);
  const a = egg.bech32.toLowerCase();
  const short = `${a.slice(0, a.indexOf("1") + 6)}...${a.slice(-6)}`;
  return { address: a, short, index: egg.index, network: egg.network };
}
