/**
 * Public interface for egg addresses.
 *
 * An egg address is a Cardano enterprise address (CIP-19) whose payment
 * credential is a script hash. This module only knows how to ENCODE a
 * credential that is already available, VALIDATE the shape of an address
 * string, and DISPLAY an address that was built elsewhere. It never computes
 * the credential itself.
 *
 * Where the credential comes from: the core library returns only `commit`
 * (32 bytes) and `egg_pkh` (28 bytes, a KEY hash). The credential is the
 * script hash of `egg_addr` applied to `(root_policy, commit)`, i.e.
 * `blake2b_224(0x03 || CBOR-wrapped applied script)` (Plutus V3); that step is done by the
 * caller, not by this module and not by the core library. Do NOT pass
 * `egg_pkh` as the credential: it gives a well-formed script address that no
 * script controls, and every check here still accepts it.
 *
 * Release scope: the test network only (`"testnet"`, network id 0, shared by
 * Preprod and Preview; the address does not tell them apart). Mainnet is closed until the
 * `egg_addr` script hash is frozen, so every function here rejects
 * `"mainnet"` with `EggAddressFormatError` code `NETWORK_NOT_OPEN`
 * (fail-closed), including for `addr1w...` input. A mainnet address must
 * never be handed to a real payer by this SDK.
 *
 * CIP-19: https://cips.cardano.org/cip/CIP-19
 * bech32: https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki
 */

import {
  EggAddressFormatError,
  assertEggAddressShapeAnyNetwork,
  encodeEnterpriseScriptAddressAnyNetwork,
  hrpFor,
} from "./internal/eggAddressCodec";
import type { EggAddressErrorCode, EggNetwork } from "./internal/eggAddressCodec";

export { EggAddressFormatError };
export type { EggAddressErrorCode, EggNetwork };

/** An egg address built by the caller (see the module note on the credential) and handed to the host app. */
export interface EggAddress {
  /** bech32 string, `addr_test1...` on the open network. Mainnet is not open. */
  bech32: string;
  /** Position of this egg among the owner's eggs: integer in 0..0x7FFFFFFF (hardened index range). */
  index: number;
  network: EggNetwork;
}

/** What the host app renders. */
export interface EggAddressDisplay {
  address: string;
  /** Shortened form, e.g. `addr_test1wrphk...l6szpr`. */
  short: string;
  index: number;
  network: EggNetwork;
}

/**
 * Largest egg index. Every egg index is a hardened derivation index, so
 * 2^31 and above would alias another index; same bound as the core
 * library's `EggIndex::MAX`.
 */
const MAX_EGG_INDEX = 0x7fffffff;

/** Fail-closed gate: only the testnet is open for release. */
function requireOpenNetwork(network: EggNetwork): void {
  if (network === "mainnet") {
    throw new EggAddressFormatError(
      "NETWORK_NOT_OPEN",
      "mainnet is not open: egg addresses are released on the test network (network id 0: Preprod and Preview) only",
    );
  }
}

/**
 * Encode an enterprise address (script payment credential, no stake part)
 * from a 28-byte credential hash given as lower-case hex (upper-case is
 * rejected so a string round-trip compare never silently differs).
 * `"mainnet"` throws `NETWORK_NOT_OPEN`.
 */
export function encodeEnterpriseScriptAddress(credentialHex: string, network: EggNetwork): string {
  requireOpenNetwork(network);
  return encodeEnterpriseScriptAddressAnyNetwork(credentialHex, network);
}

/**
 * Check that `address` has the egg address shape for `network`: right
 * prefix (`addr_test`, network id 0: Preprod and Preview alike), valid checksum with canonical padding,
 * enterprise-script header for that network, 28-byte credential. Returns the
 * credential as lower-case hex. Throws EggAddressFormatError; `"mainnet"`
 * throws `NETWORK_NOT_OPEN`.
 *
 * This checks the SHAPE of a CIP-19 type-7 address (script hash, no stake
 * part) only. It does not prove the address is an egg of the caller.
 */
export function assertEggAddressShape(address: string, network: EggNetwork): string {
  requireOpenNetwork(network);
  return assertEggAddressShapeAnyNetwork(address, network);
}

/** Codes that mean "this address string is not an egg address" (vs a caller bug). */
const SHAPE_REJECTION_CODES: ReadonlySet<EggAddressErrorCode> = new Set<EggAddressErrorCode>([
  "EMPTY",
  "MIXED_CASE",
  "BAD_BECH32",
  "BAD_CHECKSUM",
  "WRONG_HRP",
  "WRONG_HEADER",
  "WRONG_LENGTH",
  "INVALID_INPUT_TYPE",
  "NETWORK_NOT_OPEN",
]);

/**
 * Boolean form of {@link assertEggAddressShape}. Returns false for a
 * malformed address (including a non-string `address`) and for `"mainnet"`
 * (not open). Programming errors propagate: an unknown `network` throws
 * `BAD_NETWORK`.
 *
 * Only the SHAPE of a type-7 address (script hash, no stake part) is checked.
 * Any such address passes, so this is not an ownership check.
 */
export function isEggAddressShape(address: string, network: EggNetwork): boolean {
  try {
    assertEggAddressShape(address, network);
    return true;
  } catch (e) {
    if (e instanceof EggAddressFormatError && SHAPE_REJECTION_CODES.has(e.code)) return false;
    throw e;
  }
}

/**
 * Build the display object for an address the caller already built (see the
 * module note on the credential). Throws EggAddressFormatError for any malformed input and for
 * mainnet (`NETWORK_NOT_OPEN`); never returns an empty string.
 *
 * Only the SHAPE of a type-7 address (script hash, no stake part) is checked.
 * It does not prove the address is an egg of the caller, and `index` is a
 * display label that is not bound to the address.
 */
export function displayEggAddress(egg: EggAddress): EggAddressDisplay {
  if (egg === null || typeof egg !== "object") {
    throw new EggAddressFormatError("INVALID_INPUT_TYPE", "egg must be an object");
  }
  // Snapshot each field exactly once: a getter or Proxy must not be able to
  // answer differently for the check and for the value that is returned.
  // The read itself runs caller code (getter, Proxy trap): a throw there is
  // malformed input, not a raw error escaping the function.
  let bech32: string;
  let index: number;
  let network: EggNetwork;
  try {
    ({ bech32, index, network } = egg);
  } catch (cause) {
    // The reading itself threw (getter, Proxy trap): keep the original as `cause`
    // so an integrator can see which field failed. This read runs BEFORE the
    // network gate, so a throwing `index` getter gives INVALID_INPUT_TYPE even
    // when `network` is "mainnet".
    throw new EggAddressFormatError("INVALID_INPUT_TYPE", "egg fields could not be read", { cause });
  }
  // Network first, so the error code never depends on `index`: mainnet is
  // NETWORK_NOT_OPEN, any other value that is not "testnet" is BAD_NETWORK.
  requireOpenNetwork(network);
  hrpFor(network); // BAD_NETWORK for any value that is not a known network
  if (!Number.isSafeInteger(index) || index < 0 || index > MAX_EGG_INDEX) {
    throw new EggAddressFormatError("BAD_INDEX", `index must be an integer in 0..${MAX_EGG_INDEX}`);
  }
  assertEggAddressShape(bech32, network);
  const a = bech32.toLowerCase();
  const short = `${a.slice(0, a.indexOf("1") + 6)}...${a.slice(-6)}`;
  // `-0` passes the checks above (`-0 < 0` is false); return +0 so it is not echoed back.
  return { address: a, short, index: index === 0 ? 0 : index, network };
}
