/** Command parsing and output of the `phoenixkey` command. */

import { homedir } from "os";
import { join } from "path";
import { createInterface } from "readline";
import { parseArgs } from "util";

import qrcode from "qrcode-generator";

import { DeviceEnrollmentModule, type DeviceEnrollmentOffer } from "../enrollment";
import { assertCardanoNetwork, type CardanoNetwork } from "../internal/offchainNetwork";
import { PhoenixKeyError } from "../types";
import { enrollDevice, isPhoenixDid, printable, type EnrollIo } from "./enroll";
import {
  createDeviceRecord,
  KeyFileError,
  loadDeviceRecord,
  saveDeviceRecord,
  signerFromRecord,
} from "./keyFile";

export const EXIT = { ok: 0, failed: 1, usage: 2, notEnrolled: 3 } as const;

const DEFAULT_API = "https://api.phoenixkey.me/api/v1";

export const USAGE = `phoenixkey device enroll [options]   give this machine a DeviceDID owned by you
phoenixkey device status [options]   show who owns this machine and whether it was revoked

Options
  --owner <did>       the only owner to accept; required when no terminal is attached
  --class <name>      what this machine is: a-z, 0-9, _ (default: server)
  --key-file <path>   device key (default: ~/.phoenixkey/device.json)
  --api <url>         PhoenixKey API (default: ${DEFAULT_API})
  --network <name>    network that API serves: preprod, preview, mainnet (default: preprod)
  --json              print the result as one line of JSON on standard output

Exit codes: 0 enrolled/active · 1 error · 2 wrong usage · 3 not enrolled, refused, expired or revoked
`;

export type Terminal = {
  out(text: string): void;
  err(text: string): void;
  /** Null when no person can answer. */
  askYesNo: EnrollIo["askYesNo"];
  /** Whether `err` is a screen that can show a QR code. */
  showsQr: boolean;
  sleep(ms: number): Promise<void>;
};

/** Dark modules on a light ground whatever the terminal theme, two rows per line. */
export function renderQr(text: string): string {
  const qr = qrcode(0, "L");
  qr.addData(text, "Byte");
  qr.make();
  const size = qr.getModuleCount();
  const quiet = 4;
  const dark = (row: number, col: number): boolean =>
    row >= 0 && col >= 0 && row < size && col < size && qr.isDark(row, col);
  const lines: string[] = [];
  for (let row = -quiet; row < size + quiet; row += 2) {
    let line = "";
    for (let col = -quiet; col < size + quiet; col++) {
      const top = dark(row, col);
      const bottom = dark(row + 1, col);
      line += top && bottom ? "█" : top ? "▀" : bottom ? "▄" : " ";
    }
    lines.push(`\x1b[30;107m${line}\x1b[0m`);
  }
  return lines.join("\n");
}

function offerText(offer: DeviceEnrollmentOffer, showsQr: boolean): string {
  return [
    ...(showsQr ? [renderQr(offer.link), ""] : []),
    "Scan with the Aladin app, or paste this link into it:",
    `  ${offer.link}`,
    "",
    `Check code: ${offer.checkCode}`,
    "The app must show the same code. If it does not, stop: that is another machine.",
    "",
  ].join("\n");
}

export async function run(argv: string[], term: Terminal): Promise<number> {
  let args;
  try {
    args = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        owner: { type: "string" },
        class: { type: "string", default: "server" },
        "key-file": { type: "string", default: join(homedir(), ".phoenixkey", "device.json") },
        api: { type: "string", default: DEFAULT_API },
        network: { type: "string", default: "preprod" },
        json: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
    });
  } catch (err) {
    term.err(`${(err as Error).message}\n\n${USAGE}`);
    return EXIT.usage;
  }
  const { values, positionals } = args;
  if (values.help) {
    term.out(USAGE);
    return EXIT.ok;
  }
  const usageError = (message: string): number => {
    term.err(`${message}\n\n${USAGE}`);
    return EXIT.usage;
  };

  const command = positionals.join(" ");
  if (command !== "device enroll" && command !== "device status") {
    return usageError(command ? `Unknown command: ${command}` : "No command given");
  }
  const deviceClass = values.class as string;
  const keyFile = values["key-file"] as string;
  const owner = values.owner;
  if (!/^[a-z0-9_]{1,40}$/.test(deviceClass)) return usageError("--class takes 1-40 of a-z, 0-9, _");
  if (owner !== undefined && !isPhoenixDid(owner)) {
    return usageError("--owner takes a full did:phoenix:... identifier");
  }
  if (!isSafeApi(values.api as string)) return usageError("--api takes an https address (http only for localhost)");

  const network = values.network as string;
  if (!isCardanoNetwork(network)) return usageError("--network takes preprod, preview or mainnet");

  const api = new DeviceEnrollmentModule(values.api as string, network);
  const report = (fields: Record<string, unknown>, text: string): void =>
    term.out(values.json ? `${JSON.stringify(fields)}\n` : `${text}\n`);

  try {
    let record = loadDeviceRecord(keyFile);

    // A key that already belongs to a device is reported, never offered again.
    if (record && !record.device_did) {
      const found = await findDevice(api, record);
      if (found) term.err(`This key already belongs to ${found}.\n`);
      if (found && !owner) {
        report({ status: "owner_unknown", device_did: found }, `Pass --owner <did> to check who owns ${found}`);
        return EXIT.notEnrolled;
      }
      if (found && owner) {
        const seen = await api.verify(found, owner);
        if (!seen.match) {
          report({ status: "other_owner", device_did: found }, `${found} is not owned by ${owner}`);
          return EXIT.notEnrolled;
        }
        record = { ...record, device_did: found, owner_did: owner };
        saveDeviceRecord(keyFile, record);
      }
    }

    if (record?.device_did && record.owner_did) {
      if (owner && owner !== record.owner_did) {
        report(
          { status: "other_owner", device_did: record.device_did, owner_did: record.owner_did },
          `${record.device_did} is owned by ${record.owner_did}, not by ${owner}`,
        );
        return EXIT.notEnrolled;
      }
      const seen = await api.verify(record.device_did, record.owner_did);
      // The DID in the file is only a note. This machine is that device only if it holds that device's key.
      if (seen.match && seen.device_pubkey !== record.public_key_hex) {
        throw new KeyFileError(`${record.device_did} has another key than the one in ${keyFile}: this machine is not that device`);
      }
      const status = seen.match ? seen.status : "unknown";
      report(
        { status, device_did: record.device_did, owner_did: record.owner_did },
        `${record.device_did}\n  owner:  ${record.owner_did}\n  status: ${status}`,
      );
      if (status === "revoked" && command === "device enroll") {
        term.err("A revoked key cannot be used again. Enroll with a new one: --key-file <new path>\n");
      }
      return status === "active" ? EXIT.ok : EXIT.notEnrolled;
    }

    if (command === "device status") {
      report({ status: "not_enrolled" }, "This machine is not enrolled. Run: phoenixkey device enroll");
      return EXIT.notEnrolled;
    }

    if (!owner && !term.askYesNo) return usageError("No terminal to ask on: pass --owner <did>");
    if (!record) {
      record = createDeviceRecord(keyFile);
      term.err(`Made a new device key in ${keyFile}\n`);
    }

    const result = await enrollDevice(
      api,
      signerFromRecord(record),
      { deviceClass, expectedOwner: owner },
      {
        showOffer: (offer) => term.err(offerText(offer, term.showsQr)),
        info: (line) => term.err(`${line}\n`),
        askYesNo: term.askYesNo,
        sleep: term.sleep,
        now: () => Date.now(),
      },
    );

    if (result.outcome === "enrolled") {
      saveDeviceRecord(keyFile, { ...record, device_did: result.deviceDid, owner_did: result.ownerDid });
      report(
        { status: "active", device_did: result.deviceDid, owner_did: result.ownerDid },
        `Enrolled as ${result.deviceDid}\n  owner: ${result.ownerDid}`,
      );
      return EXIT.ok;
    }
    const why = {
      refused: "Refused the owner who claimed this machine.",
      expired: "Nobody claimed this machine in time. Run the command again for a new code.",
      rejected: "This offer was already refused. Run the command again for a new code.",
    }[result.outcome];
    report(
      { status: result.outcome, ...("ownerDid" in result ? { claimed_by: result.ownerDid } : {}) },
      "ownerDid" in result ? `${why}\n  claimed by: ${result.ownerDid}` : why,
    );
    return EXIT.notEnrolled;
  } catch (err) {
    term.err(`${explain(err)}\n`);
    return EXIT.failed;
  }
}

/** DeviceDID already created for this key, or null. Any answer other than "no such device" is an error. */
async function findDevice(
  api: DeviceEnrollmentModule,
  record: NonNullable<ReturnType<typeof loadDeviceRecord>>,
): Promise<string | null> {
  try {
    const found: unknown = (await api.lookup(signerFromRecord(record)))?.device_did;
    if (!isPhoenixDid(found)) throw new Error("Server found this key but did not say which DeviceDID it is");
    return found;
  } catch (err) {
    if (err instanceof PhoenixKeyError && err.status === 404) return null;
    throw err;
  }
}

function isCardanoNetwork(name: string): name is CardanoNetwork {
  try {
    assertCardanoNetwork(name);
    return true;
  } catch {
    return false;
  }
}

function isSafeApi(address: string): boolean {
  try {
    const url = new URL(address);
    return (
      url.protocol === "https:" ||
      (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))
    );
  } catch {
    return false;
  }
}

function explain(err: unknown): string {
  if (err instanceof PhoenixKeyError) {
    // Asking about an offer is refused past 2 minutes of clock error, looking a device up past 5.
    const limit =
      err.code === "device_offer_invalid" ? "two" : err.code === "device_lookup_proof_invalid" ? "five" : null;
    const clock = limit ? `\nIf this machine's clock is wrong by more than ${limit} minutes, set it and try again.` : "";
    return `Server refused: ${printable(err.message)} (${err.rawCode ?? err.code})${clock}`;
  }
  if (err instanceof KeyFileError) return err.message;
  return err instanceof Error ? err.message : String(err);
}

/** The real terminal. Prompts and the QR go to standard error, so `--json` output stays clean. */
export function processTerminal(): Terminal {
  const interactive = Boolean(process.stdin.isTTY && process.stderr.isTTY);
  return {
    out: (text) => void process.stdout.write(text),
    err: (text) => void process.stderr.write(text),
    showsQr: Boolean(process.stderr.isTTY),
    askYesNo: interactive
      ? (question) =>
          new Promise((resolve) => {
            const rl = createInterface({ input: process.stdin, output: process.stderr });
            let answered = false;
            rl.on("close", () => {
              if (!answered) resolve(false);
            });
            rl.question(`${question} [y/N] `, (answer) => {
              answered = true;
              rl.close();
              resolve(/^y(es)?$/i.test(answer.trim()));
            });
          })
      : null,
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  };
}
