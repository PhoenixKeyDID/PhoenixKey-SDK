/**
 * Internal egg address codec. NOT exported from `src/index.ts` and not
 * reachable through the package `exports` map. It can build and parse
 * network-1 (mainnet) bytes so the byte-level test vectors can be checked;
 * the public wrappers in `../eggAddress` refuse mainnet.
 */

import { Bech32Error, bech32Decode, bech32Encode } from "./bech32";

export type EggNetwork = "mainnet" | "testnet";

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
  | "NETWORK_NOT_OPEN"
  | "INVALID_INPUT_TYPE";

export class EggAddressFormatError extends Error {
  readonly code: EggAddressErrorCode;
  constructor(code: EggAddressErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "EggAddressFormatError";
    this.code = code;
  }
}

const CREDENTIAL_BYTES = 28;
// Exact length of a type-7 (script, no stake part) address string, from the
// public CIP-19 vectors: "addr_test1w..." is 63 characters, "addr1w..." is 58.
// Anything longer than the longer one cannot be an egg address on any network,
// so it is rejected before the O(n) bech32 decode.
const MAX_ADDRESS_LENGTH = 63;
const ENTERPRISE_SCRIPT_TYPE = 0x7; // CIP-19 type 7: script payment credential, no stake part

const MAX_LABEL_LENGTH = 32;

/**
 * Render a caller-supplied value for an error message. Never throws (a null
 * prototype object, a throwing `toString` or a Symbol cannot escape as a
 * raw error), never exceeds MAX_LABEL_LENGTH code points plus one ellipsis,
 * and the result is safe to log: a lone surrogate (which makes
 * `encodeURIComponent(message)` throw) and any character that can break or
 * hide a log line are each replaced by U+FFFD: control characters (C0, DEL
 * and C1, so NEL too), format characters (bidi overrides such as U+202E,
 * zero-width characters) and the line and paragraph separators U+2028/U+2029.
 */
const UNSAFE_IN_LOG = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/u;

function safeLabel(v: unknown): string {
  // Objects and functions are never stringified (their toString is caller code).
  // String(v) of a string, number, boolean, bigint, symbol, null or undefined cannot throw.
  const s = typeof v === "string" ? v : typeof v === "object" || typeof v === "function" ? `[${typeof v}]` : String(v);
  // Look at no more than 2·N + 2 UTF-16 units: that holds at least N + 1 code
  // points when the input has more than N, which is all the cut needs. Array.from
  // walks code points, so a surrogate pair is never split; an unpaired
  // surrogate comes out as a one-unit element and is replaced below.
  const points = Array.from(s.slice(0, 2 * MAX_LABEL_LENGTH + 2));
  const cut = points.length > MAX_LABEL_LENGTH;
  const clean = points.slice(0, MAX_LABEL_LENGTH).map((ch) => (UNSAFE_IN_LOG.test(ch) ? "\uFFFD" : ch));
  return `${clean.join("")}${cut ? "…" : ""}`;
}

/**
 * Prefix for a known network; throws BAD_NETWORK for anything else. Shared by
 * the codec and the public wrappers so the set of known networks has one home.
 */
export function hrpFor(network: EggNetwork): string {
  if (network === "mainnet") return "addr";
  if (network === "testnet") return "addr_test";
  throw new EggAddressFormatError("BAD_NETWORK", `unknown network: ${safeLabel(network)}`);
}

function networkNibble(network: EggNetwork): number {
  hrpFor(network);
  return network === "mainnet" ? 1 : 0;
}

export function requireString(v: unknown, what: string): string {
  if (typeof v !== "string") {
    throw new EggAddressFormatError("INVALID_INPUT_TYPE", `${what} must be a string`);
  }
  return v;
}

function decodeAddress(s: string): { hrp: string; data: Uint8Array } {
  if (s.length === 0) throw new EggAddressFormatError("EMPTY", "address is empty");
  try {
    return bech32Decode(s, { maxLength: MAX_ADDRESS_LENGTH });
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

/** Encode for ANY known network, mainnet included. Internal only. */
export function encodeEnterpriseScriptAddressAnyNetwork(credentialHex: string, network: EggNetwork): string {
  // Network first: an unknown network is BAD_NETWORK whatever the credential is.
  const hrp = hrpFor(network);
  const cred = hexToBytes(credentialHex);
  const raw = new Uint8Array(1 + CREDENTIAL_BYTES);
  raw[0] = (ENTERPRISE_SCRIPT_TYPE << 4) | networkNibble(network);
  raw.set(cred, 1);
  return bech32Encode(hrp, raw);
}

/** Shape check for ANY known network, mainnet included. Internal only. */
export function assertEggAddressShapeAnyNetwork(address: string, network: EggNetwork): string {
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
