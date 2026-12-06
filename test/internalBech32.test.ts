import { Bech32Error, bech32Decode, bech32Encode } from "../src/internal/bech32";

describe("internal bech32", () => {
  const data = Uint8Array.from({ length: 57 }, (_, i) => (i * 7) & 0xff);

  it("round-trips, including strings longer than 90 characters", () => {
    const s = bech32Encode("addr", data);
    expect(s.length).toBeGreaterThan(90);
    const d = bech32Decode(s);
    expect(d.hrp).toBe("addr");
    expect(Array.from(d.data)).toEqual(Array.from(data));
  });

  it("enforces maxLength when asked", () => {
    const s = bech32Encode("addr", data);
    expect(() => bech32Decode(s, { maxLength: 90 })).toThrow(Bech32Error);
    expect(() => bech32Encode("addr", data, { maxLength: 90 })).toThrow(Bech32Error);
  });

  it("rejects 5 or more leftover bits (3 bytes written as six 5-bit groups)", () => {
    // 3 bytes need 5 groups (25 bits, 1 padding bit). Six all-zero groups are
    // 30 bits: 3 bytes + 6 zero leftover bits. Padding is all zero, so only
    // the "fewer than 5 leftover bits" rule can reject it.
    const six = [0, 0, 0, 0, 0, 0];
    const mod = polymodForTest("a", six) ^ 1;
    const checksum = [0, 1, 2, 3, 4, 5].map((i) => (mod >>> (5 * (5 - i))) & 31);
    const CS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const str = "a1" + [...six, ...checksum].map((v) => CS[v]).join("");
    expect(() => bech32Decode(str)).toThrow(/excess padding/);
    // Sanity: the canonical 5-group spelling of the same 3 zero bytes decodes.
    const ok = bech32Encode("a", new Uint8Array(3));
    expect(Array.from(bech32Decode(ok).data)).toEqual([0, 0, 0]);
  });
});

// Independent copy of the BIP-173 checksum, so the test does not depend on the code under test.
function polymodForTest(hrp: string, data: number[]): number {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  const values = [
    ...Array.from(hrp, (c) => c.charCodeAt(0) >> 5),
    0,
    ...Array.from(hrp, (c) => c.charCodeAt(0) & 31),
    ...data,
    0, 0, 0, 0, 0, 0,
  ];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= G[i];
  }
  return chk >>> 0;
}
