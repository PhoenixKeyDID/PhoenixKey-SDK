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
  constructor(code: EggAddressErrorCode, message: string) {
    super(message);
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

function hrpFor(network: EggNetwork): string {
  if (network === "mainnet") return "addr";
  if (network === "testnet") return "addr_test";
  throw new EggAddressFormatError("BAD_NETWORK", `unknown network: ${String(network)}`);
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
  const cred = hexToBytes(credentialHex);
  const hrp = hrpFor(network);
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
