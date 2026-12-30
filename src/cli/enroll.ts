/**
 * The enrollment conversation, without touching the disk or the terminal
 * directly so that tests can drive every branch.
 */

import type { DeviceEnrollmentModule, DeviceEnrollmentOffer, DeviceSigner } from "../enrollment";
import { PhoenixKeyError } from "../types";

export type EnrollIo = {
  showOffer(offer: DeviceEnrollmentOffer): void;
  info(line: string): void;
  /** Asks the person at the terminal. Null when nobody is there to answer. */
  askYesNo: ((question: string) => Promise<boolean>) | null;
  sleep(ms: number): Promise<void>;
  now(): number;
};

export type EnrollResult =
  | { outcome: "enrolled"; deviceDid: string; ownerDid: string }
  | { outcome: "refused"; ownerDid: string }
  | { outcome: "expired" }
  | { outcome: "rejected" };

export const POLL_INTERVAL_MS = 3_000;

/** Also keeps text from the server that is not a DID off the terminal. */
export function isPhoenixDid(value: unknown): value is string {
  return typeof value === "string" && /^did:phoenix:[a-z0-9]+:[0-9a-f]{64}$/.test(value);
}

/** No reply, too many requests, or a server fault: asking again may work. */
function isTransient(err: unknown): boolean {
  return err instanceof PhoenixKeyError && (err.status === 0 || err.status === 429 || err.status >= 500);
}

/**
 * Offers this machine, waits for a claim, and confirms only the expected owner.
 *
 * With `expectedOwner` the decision is automatic. Without it a person must
 * answer; with neither, nothing is offered, because whoever scanned the code
 * first would own the machine.
 */
export async function enrollDevice(
  api: DeviceEnrollmentModule,
  signer: DeviceSigner,
  opts: { deviceClass: string; expectedOwner?: string },
  io: EnrollIo,
): Promise<EnrollResult> {
  if (!opts.expectedOwner && !io.askYesNo) {
    throw new Error("No terminal to ask on: pass --owner <did> to say who may own this machine");
  }

  const offer = await api.createOffer(signer, opts.deviceClass);
  io.showOffer(offer);

  // A decision is made once. Only sending it is retried.
  let accepted: string | undefined;
  let refused: string | undefined;
  let nextPollMs = POLL_INTERVAL_MS;
  // One minute past the offer's end: the server's clock decides, this only stops a loop nobody answers.
  while (io.now() < offer.expiresAt * 1000 + 60_000) {
    await io.sleep(nextPollMs);
    try {
      const state = await api.getOffer(signer, offer.offerId);
      nextPollMs = POLL_INTERVAL_MS;

      if (refused !== undefined && (state.status === "expired" || state.status === "rejected")) {
        return { outcome: "refused", ownerDid: refused };
      }
      if (state.status === "expired") return { outcome: "expired" };
      if (state.status === "rejected") return { outcome: "rejected" };
      if (state.status === "pending") continue;
      if (!isPhoenixDid(state.owner_did)) {
        throw new Error(`Server reported "${printable(String(state.status))}" without a usable owner`);
      }

      if (state.status === "approved") {
        // Reached when our confirm went through but its reply was lost.
        if (state.owner_did !== accepted || !isPhoenixDid(state.device_did)) {
          throw new Error("Server approved this machine for an owner it did not accept");
        }
        return { outcome: "enrolled", deviceDid: state.device_did, ownerDid: accepted };
      }

      if (state.status !== "claimed") throw new Error(`Unknown offer status "${printable(String(state.status))}"`);

      if (accepted === undefined && refused === undefined) {
        const ok = opts.expectedOwner
          ? state.owner_did === opts.expectedOwner
          : await io.askYesNo!(`Claimed by ${state.owner_did} as "${printable(state.label ?? "")}". Accept this owner?`);
        if (ok) accepted = state.owner_did;
        else refused = state.owner_did;
      }
      if (accepted === undefined) {
        const ownerDid = refused ?? state.owner_did;
        await api.reject(signer, { offerId: offer.offerId, ownerDid });
        return { outcome: "refused", ownerDid };
      }

      const confirmed = await api.confirm(signer, {
        offerId: offer.offerId,
        deviceClass: opts.deviceClass,
        ownerDid: accepted,
      });
      if (confirmed.owner_did !== accepted) {
        throw new Error("Server created the device for an owner it did not accept");
      }
      if (!isPhoenixDid(confirmed.device_did)) throw new Error("Server confirmed this machine without a DeviceDID");
      return { outcome: "enrolled", deviceDid: confirmed.device_did, ownerDid: accepted };
    } catch (err) {
      if (!isTransient(err)) {
        if (err instanceof PhoenixKeyError && err.code === "device_offer_invalid") {
          io.info("The server refused this machine's signature. Check that its clock is right to within two minutes.");
        }
        throw err;
      }
      nextPollMs = Math.min(nextPollMs * 2, 30_000);
      io.info(`No usable answer from the server (${printable((err as Error).message)}); trying again.`);
    }
  }
  if (refused !== undefined) return { outcome: "refused", ownerDid: refused };
  if (accepted !== undefined) {
    throw new Error("The server never answered the confirmation. Run the command again to see whether it went through.");
  }
  return { outcome: "expired" };
}

/** For text from outside, such as the label typed by whoever claimed: drop control characters so it cannot redraw the terminal. */
export function printable(text: string): string {
  return text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, "?");
}
