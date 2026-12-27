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

  let accepted: string | undefined;
  let nextPollMs = POLL_INTERVAL_MS;
  // One minute past the offer's end: the server's clock decides, this only stops a loop nobody answers.
  while (io.now() < offer.expiresAt * 1000 + 60_000) {
    await io.sleep(nextPollMs);
    try {
      const state = await api.getOffer(signer, offer.offerId);
      nextPollMs = POLL_INTERVAL_MS;

      if (state.status === "expired") return { outcome: "expired" };
      if (state.status === "rejected") return { outcome: "rejected" };
      if (state.status === "pending") continue;
      if (!state.owner_did) throw new Error(`Server reported "${state.status}" without an owner`);

      if (state.status === "approved") {
        // Reached when our confirm went through but its reply was lost.
        if (state.owner_did !== accepted || !state.device_did) {
          throw new Error("Server approved this machine for an owner it did not accept");
        }
        return { outcome: "enrolled", deviceDid: state.device_did, ownerDid: accepted };
      }

      if (state.status !== "claimed") throw new Error(`Unknown offer status "${String(state.status)}"`);

      if (accepted === undefined) {
        const ok = opts.expectedOwner
          ? state.owner_did === opts.expectedOwner
          : await io.askYesNo!(`Claimed by ${state.owner_did} as "${printable(state.label ?? "")}". Accept this owner?`);
        if (!ok) {
          await api.reject(signer, offer.offerId);
          return { outcome: "refused", ownerDid: state.owner_did };
        }
        accepted = state.owner_did;
      }

      const confirmed = await api.confirm(signer, {
        offerId: offer.offerId,
        deviceClass: opts.deviceClass,
        ownerDid: accepted,
      });
      if (confirmed.owner_did !== accepted) {
        throw new Error("Server created the device for an owner it did not accept");
      }
      return { outcome: "enrolled", deviceDid: confirmed.device_did, ownerDid: accepted };
    } catch (err) {
      if (!isTransient(err)) throw err;
      nextPollMs = Math.min(nextPollMs * 2, 30_000);
      io.info(`No usable answer from the server (${(err as Error).message}); trying again.`);
    }
  }
  return { outcome: "expired" };
}

/** The label is text typed by whoever claimed: drop control characters so it cannot redraw the terminal. */
export function printable(text: string): string {
  return text.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, "?");
}
