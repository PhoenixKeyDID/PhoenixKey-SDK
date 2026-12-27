/**
 * The device key on disk. Made on the machine, readable by its user only, and
 * never printed. One file per device.
 */

import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "fs";
import { dirname } from "path";

import { ed25519 } from "@noble/curves/ed25519";
import { bytesToHex, hexToBytes, randomBytes } from "@noble/hashes/utils";

import type { DeviceSigner } from "../enrollment";

export type DeviceRecord = {
  version: 1;
  key_type: "ed25519";
  public_key_hex: string;
  private_key_hex: string;
  /** Set once an owner has accepted the machine. */
  device_did?: string;
  owner_did?: string;
};

export class KeyFileError extends Error {}

/** Loads the key file, or returns null when there is none. Refuses a file other users can read. */
export function loadDeviceRecord(path: string): DeviceRecord | null {
  if (!existsSync(path)) return null;
  if (process.platform !== "win32" && (statSync(path).mode & 0o077) !== 0) {
    throw new KeyFileError(`${path} can be read by other users. Run: chmod 600 ${path}`);
  }
  let record: DeviceRecord;
  try {
    record = JSON.parse(readFileSync(path, "utf8")) as DeviceRecord;
  } catch {
    throw new KeyFileError(`${path} is not a device key file`);
  }
  if (
    record?.version !== 1 ||
    record.key_type !== "ed25519" ||
    typeof record.private_key_hex !== "string" ||
    !/^[0-9a-f]{64}$/.test(record.private_key_hex) ||
    bytesToHex(ed25519.getPublicKey(hexToBytes(record.private_key_hex))) !== record.public_key_hex
  ) {
    throw new KeyFileError(`${path} is not a device key file, or it is damaged`);
  }
  return record;
}

/** Makes a key and writes it. Never replaces an existing file. */
export function createDeviceRecord(path: string): DeviceRecord {
  const secret = ed25519.utils.randomPrivateKey();
  const record: DeviceRecord = {
    version: 1,
    key_type: "ed25519",
    public_key_hex: bytesToHex(ed25519.getPublicKey(secret)),
    private_key_hex: bytesToHex(secret),
  };
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileSync(path, serialize(record), { mode: 0o600, flag: "wx" });
  return record;
}

/** Rewrites the file in one step, so an interrupted write cannot lose the key. */
export function saveDeviceRecord(path: string, record: DeviceRecord): void {
  // Not the process id: a container starts with the same one every time, so a leftover would block every later run.
  const next = `${path}.${bytesToHex(randomBytes(8))}.tmp`;
  try {
    writeFileSync(next, serialize(record), { mode: 0o600, flag: "wx" });
    renameSync(next, path);
  } catch (err) {
    rmSync(next, { force: true });
    throw err;
  }
}

export function signerFromRecord(record: DeviceRecord): DeviceSigner {
  const secret = hexToBytes(record.private_key_hex);
  return {
    keyType: record.key_type,
    publicKeyHex: record.public_key_hex,
    sign: (message) => bytesToHex(ed25519.sign(message, secret)),
  };
}

const serialize = (record: DeviceRecord): string => `${JSON.stringify(record, null, 2)}\n`;
