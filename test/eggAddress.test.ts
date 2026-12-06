import { Bech32Error, bech32Decode, bech32Encode } from "../src/internal/bech32";
import { paymentKeyHashFromAddress } from "../src/wallet";
import {
  type EggAddress,
  EggAddressFormatError,
  assertEggAddressShape,
  displayEggAddress,
  encodeEnterpriseScriptAddress,
  isEggAddressShape,
} from "../src/eggAddress";

// Arbitrary fixed 28-byte credential chosen for this test only.
const CRED = "00112233445566778899aabbccddeeff00112233445566778899aabb";

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(EggAddressFormatError);
    return (e as EggAddressFormatError).code;
  }
  throw new Error("expected throw");
}

describe("egg address public interface", () => {
  const main = encodeEnterpriseScriptAddress(CRED, "mainnet");
  const test = encodeEnterpriseScriptAddress(CRED, "testnet");

  it("encodes with the right prefix per network", () => {
    expect(main.startsWith("addr1")).toBe(true);
    expect(test.startsWith("addr_test1")).toBe(true);
  });

  it("round-trips the credential", () => {
    expect(assertEggAddressShape(main, "mainnet")).toBe(CRED);
    expect(assertEggAddressShape(test, "testnet")).toBe(CRED);
  });

  it("displays valid addresses", () => {
    const d = displayEggAddress({ bech32: main, index: 3, network: "mainnet" });
    expect(d.address).toBe(main);
    expect(d.index).toBe(3);
    expect(d.short.length).toBeGreaterThan(0);
    expect(d.short).toContain("...");
    expect(displayEggAddress({ bech32: test, index: 0, network: "testnet" }).address).toBe(test);
    expect(isEggAddressShape(main, "mainnet")).toBe(true);
  });

  it("rejects empty", () => {
    expect(codeOf(() => displayEggAddress({ bech32: "", index: 0, network: "mainnet" }))).toBe("EMPTY");
  });

  it("rejects wrong prefix for the network", () => {
    expect(codeOf(() => displayEggAddress({ bech32: main, index: 0, network: "testnet" }))).toBe("WRONG_HRP");
    expect(codeOf(() => displayEggAddress({ bech32: test, index: 0, network: "mainnet" }))).toBe("WRONG_HRP");
  });

  it("rejects a bad checksum", () => {
    const last = main[main.length - 1];
    const bad = main.slice(0, -1) + (last === "q" ? "p" : "q");
    expect(codeOf(() => displayEggAddress({ bech32: bad, index: 0, network: "mainnet" }))).toBe("BAD_CHECKSUM");
    expect(isEggAddressShape(bad, "mainnet")).toBe(false);
  });

  it("rejects mixed case", () => {
    const mixed = main.slice(0, 6) + main.slice(6).toUpperCase();
    expect(codeOf(() => assertEggAddressShape(mixed, "mainnet"))).toBe("MIXED_CASE");
  });

  it("rejects a wrong header type with a valid checksum", () => {
    // Re-encode raw bytes with a key-credential enterprise header (0x61), not script (0x71).
    const raw = decodeForTest(main);
    raw[0] = 0x61;
    const wrong = encodeRawForTest("addr", raw);
    expect(codeOf(() => assertEggAddressShape(wrong, "mainnet"))).toBe("WRONG_HEADER");
  });

  it("rejects a wrong length with a valid checksum", () => {
    const raw = decodeForTest(main).slice(0, 20);
    const short = encodeRawForTest("addr", raw);
    expect(codeOf(() => assertEggAddressShape(short, "mainnet"))).toBe("WRONG_LENGTH");
  });

  it("rejects bad index and bad credential", () => {
    expect(codeOf(() => displayEggAddress({ bech32: main, index: -1, network: "mainnet" }))).toBe("BAD_INDEX");
    expect(codeOf(() => displayEggAddress({ bech32: main, index: 1.5, network: "mainnet" }))).toBe("BAD_INDEX");
    expect(codeOf(() => encodeEnterpriseScriptAddress("abcd", "mainnet"))).toBe("BAD_CREDENTIAL");
  });
});

// Independent minimal bech32 helpers so the wrong-header/length cases carry a valid checksum.
const CS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function pm(v: number[]): number {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let c = 1;
  for (const x of v) {
    const t = c >>> 25;
    c = ((c & 0x1ffffff) << 5) ^ x;
    for (let i = 0; i < 5; i++) if ((t >>> i) & 1) c ^= G[i];
  }
  return c >>> 0;
}
function expand(h: string): number[] {
  return [...[...h].map((c) => c.charCodeAt(0) >>> 5), 0, ...[...h].map((c) => c.charCodeAt(0) & 31)];
}
function decodeForTest(s: string): Uint8Array {
  const i = s.lastIndexOf("1");
  const vals = [...s.slice(i + 1)].map((c) => CS.indexOf(c)).slice(0, -6);
  const bits = vals.map((v) => v.toString(2).padStart(5, "0")).join("");
  const out: number[] = [];
  for (let k = 0; k + 8 <= bits.length; k += 8) out.push(parseInt(bits.slice(k, k + 8), 2));
  return Uint8Array.from(out);
}
function encodeRawForTest(hrp: string, raw: Uint8Array): string {
  let bits = [...raw].map((b) => b.toString(2).padStart(8, "0")).join("");
  while (bits.length % 5) bits += "0";
  const five: number[] = [];
  for (let k = 0; k < bits.length; k += 5) five.push(parseInt(bits.slice(k, k + 5), 2));
  const m = pm([...expand(hrp), ...five, 0, 0, 0, 0, 0, 0]) ^ 1;
  for (let i = 0; i < 6; i++) five.push((m >>> (5 * (5 - i))) & 31);
  return hrp + "1" + five.map((v) => CS[v]).join("");
}

describe("egg address hardening", () => {
  // CIP-19 type-7 vector and its non-canonical spelling (non-zero padding bits).
  const CANON = "addr1w8phkx6acpnf78fuvxn0mkew3l0fd058hzquvz7w36x4gtcyjy7wx";
  const NONCANON = "addr1w8phkx6acpnf78fuvxn0mkew3l0fd058hzquvz7w36x4gtl9tnw0r";

  it("accepts the canonical CIP-19 vector", () => {
    expect(assertEggAddressShape(CANON, "mainnet")).toHaveLength(56);
  });

  it("rejects non-zero padding bits in both entry points", () => {
    expect(codeOf(() => assertEggAddressShape(NONCANON, "mainnet"))).toBe("BAD_BECH32");
    expect(isEggAddressShape(NONCANON, "mainnet")).toBe(false);
    expect(() => paymentKeyHashFromAddress(NONCANON)).toThrow(/padding/);
    expect(() => bech32Decode(NONCANON)).toThrow(Bech32Error);
  });

  it("rejects non-string input with INVALID_INPUT_TYPE", () => {
    expect(codeOf(() => assertEggAddressShape(undefined as unknown as string, "mainnet"))).toBe("INVALID_INPUT_TYPE");
    expect(codeOf(() => displayEggAddress(null as unknown as EggAddress))).toBe("INVALID_INPUT_TYPE");
    expect(
      codeOf(() => displayEggAddress({ bech32: 5 as unknown as string, index: 0, network: "mainnet" })),
    ).toBe("INVALID_INPUT_TYPE");
    expect(codeOf(() => encodeEnterpriseScriptAddress(undefined as unknown as string, "mainnet"))).toBe(
      "INVALID_INPUT_TYPE",
    );
  });

  it("isEggAddressShape swallows only EggAddressFormatError", () => {
    expect(isEggAddressShape("not an address", "mainnet")).toBe(false);
    expect(isEggAddressShape(undefined as unknown as string, "mainnet")).toBe(false);
    // An unknown network is a caller bug but still an EggAddressFormatError.
    expect(isEggAddressShape(CANON, "nope" as unknown as "mainnet")).toBe(false);
    // A foreign error must propagate.
    const spy = jest.spyOn(String.prototype, "toLowerCase").mockImplementation(() => {
      throw new RangeError("boom");
    });
    try {
      expect(() => isEggAddressShape(CANON, "mainnet")).toThrow(RangeError);
    } finally {
      spy.mockRestore();
    }
  });

  it("rejects upper-case credential hex", () => {
    expect(codeOf(() => encodeEnterpriseScriptAddress(CRED.toUpperCase(), "mainnet"))).toBe("BAD_CREDENTIAL");
  });

  it("bech32Encode rejects upper-case or out-of-range prefix characters", () => {
    const d = new Uint8Array(4);
    expect(() => bech32Encode("ADDR", d)).toThrow(Bech32Error);
    expect(() => bech32Encode("ad dr", d)).toThrow(Bech32Error);
    expect(() => bech32Encode("", d)).toThrow(Bech32Error);
    expect(() => bech32Decode(bech32Encode("addr", d))).not.toThrow();
  });
});
