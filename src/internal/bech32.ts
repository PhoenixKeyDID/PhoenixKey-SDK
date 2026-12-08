/**
 * Internal bech32 (BIP-173) codec shared by wallet.ts and eggAddress.ts.
 * Not exported from src/index.ts.
 *
 * Differences from the BIP-173 reference are deliberate and the same as the
 * behaviour wallet.ts always had: no 90-character limit by default (Cardano
 * addresses can be longer; pass `maxLength` to enforce one), and plain bech32
 * only (checksum constant 1, not bech32m).
 */

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

export type Bech32ErrorKind =
  | "MIXED_CASE"
  | "NO_SEPARATOR"
  | "BAD_CHAR"
  | "TOO_SHORT"
  | "BAD_CHECKSUM"
  | "TOO_LONG"
  | "BAD_PADDING"
  | "BAD_HRP";

export class Bech32Error extends Error {
  readonly kind: Bech32ErrorKind;
  constructor(kind: Bech32ErrorKind, message: string) {
    super(message);
    this.name = "Bech32Error";
    this.kind = kind;
  }
}

export interface Bech32Options {
  /** Reject strings longer than this. Default: no limit. */
  maxLength?: number;
}

function polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= GENERATOR[i];
    }
  }
  return chk >>> 0;
}

function hrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 0x1f);
  return out;
}

/**
 * Decode a bech32 string to its prefix and raw bytes (checksum dropped).
 * Verifies the checksum and rejects mixed-case input.
 */
export function bech32Decode(addr: string, opts: Bech32Options = {}): { hrp: string; data: Uint8Array } {
  // Length first: nothing below may walk an over-long string.
  if (opts.maxLength !== undefined && addr.length > opts.maxLength) {
    throw new Bech32Error("TOO_LONG", "Invalid bech32 address (too long)");
  }
  // BIP-173: every character is US-ASCII 33..126. Without this check a
  // non-ASCII look-alike that case-folds into the charset (U+212A KELVIN SIGN
  // lower-cases to "k") would decode, giving one address a second spelling.
  for (let i = 0; i < addr.length; i++) {
    const c = addr.charCodeAt(i);
    if (c < 33 || c > 126) {
      throw new Bech32Error("BAD_CHAR", "Invalid bech32 address (character out of range)");
    }
  }
  const lower = addr.toLowerCase();
  const upper = addr.toUpperCase();
  if (addr !== lower && addr !== upper) {
    throw new Bech32Error("MIXED_CASE", "Invalid bech32 address (mixed case)");
  }
  const s = lower;
  const sep = s.lastIndexOf("1");
  if (sep < 1) throw new Bech32Error("NO_SEPARATOR", "Invalid bech32 address (no separator)");
  const hrp = s.slice(0, sep);
  const values: number[] = [];
  for (const ch of s.slice(sep + 1)) {
    const v = CHARSET.indexOf(ch);
    if (v === -1) throw new Bech32Error("BAD_CHAR", `Invalid bech32 char: ${ch}`);
    values.push(v);
  }
  if (values.length < 6) throw new Bech32Error("TOO_SHORT", "bech32 data too short");

  // Verify checksum before trusting any data symbols.
  if (polymod([...hrpExpand(hrp), ...values]) !== 1) {
    throw new Bech32Error("BAD_CHECKSUM", "Invalid bech32 address (bad checksum)");
  }

  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  for (const v of values.slice(0, values.length - 6)) {
    acc = ((acc << 5) | v) & 0xfff;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  // BIP-173: leftover bits after regrouping must be fewer than 5 and all zero.
  // Otherwise one address would have several accepted spellings.
  if (bits >= 5) {
    throw new Bech32Error("BAD_PADDING", "Invalid bech32 address (excess padding)");
  }
  if (((acc << (8 - bits)) & 0xff) !== 0) {
    throw new Bech32Error("BAD_PADDING", "Invalid bech32 address (non-zero padding)");
  }
  return { hrp, data: Uint8Array.from(out) };
}

/** Encode raw bytes with a prefix into a lowercase bech32 string. */
export function bech32Encode(hrp: string, data: Uint8Array, opts: Bech32Options = {}): string {
  if (hrp.length === 0) throw new Bech32Error("BAD_HRP", "Invalid bech32 prefix (empty)");
  for (let i = 0; i < hrp.length; i++) {
    const c = hrp.charCodeAt(i);
    if (c < 33 || c > 126 || (c >= 65 && c <= 90)) {
      throw new Bech32Error("BAD_HRP", "Invalid bech32 prefix (upper-case or out-of-range character)");
    }
  }
  const five: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const b of data) {
    acc = ((acc << 8) | b) & 0xfff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      five.push((acc >> bits) & 31);
    }
  }
  if (bits > 0) five.push((acc << (5 - bits)) & 31);
  const mod = polymod([...hrpExpand(hrp), ...five, 0, 0, 0, 0, 0, 0]) ^ 1;
  for (let i = 0; i < 6; i++) five.push((mod >>> (5 * (5 - i))) & 31);
  const out = hrp + "1" + five.map((v) => CHARSET[v]).join("");
  if (opts.maxLength !== undefined && out.length > opts.maxLength) {
    throw new Bech32Error("TOO_LONG", "bech32 output too long");
  }
  return out;
}
