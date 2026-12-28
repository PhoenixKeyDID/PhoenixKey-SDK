/**
 * Network name inside off-chain signed messages.
 *
 * The three deployments share one key format, so without the network in the
 * signed bytes a signature made for Preprod would also pass on mainnet.
 */

import { PhoenixKeyError } from "../types";

export type CardanoNetwork = "mainnet" | "preprod" | "preview";

export const OFFCHAIN_NETWORK_PREFIX = "PHOENIXKEY_NET:";

const PREFIX_BYTES = new TextEncoder().encode(OFFCHAIN_NETWORK_PREFIX);

function refuse(code: "offchain_network_unknown" | "offchain_already_wrapped"): never {
  throw new PhoenixKeyError({ status: 0, code, message: code });
}

/** Exact names only: `"Mainnet"`, `" mainnet"` and `""` are refused, never corrected. */
export function assertCardanoNetwork(network: string): asserts network is CardanoNetwork {
  if (network !== "mainnet" && network !== "preprod" && network !== "preview") {
    refuse("offchain_network_unknown");
  }
}

/**
 * The bytes to sign, or to check a signature against, for `message` on `network`.
 *
 * - `preprod`: `message` unchanged.
 * - `mainnet`, `preview`: ASCII `PHOENIXKEY_NET:<network>:` followed by `message`.
 *
 * Apply it once, outermost; any hash runs over the result. Take `network` from
 * your own configuration, never from a server response.
 *
 * Not for bytes defined elsewhere: Cardano transaction hashes, CIP-8, JWS, or
 * the `intent_signature` of a login session. The server's API reference holds
 * the closed list.
 *
 * @throws PhoenixKeyError `offchain_network_unknown`, or `offchain_already_wrapped`
 *   when `message` itself starts with `PHOENIXKEY_NET:` (on every network,
 *   Preprod included, where it would otherwise pass for a mainnet message).
 */
export function wrapOffchainMessage(network: CardanoNetwork, message: Uint8Array): Uint8Array {
  assertCardanoNetwork(network);
  if (PREFIX_BYTES.every((byte, i) => message[i] === byte)) refuse("offchain_already_wrapped");
  if (network === "preprod") return message;
  const head = new TextEncoder().encode(`${OFFCHAIN_NETWORK_PREFIX}${network}:`);
  const out = new Uint8Array(head.length + message.length);
  out.set(head);
  out.set(message, head.length);
  return out;
}
