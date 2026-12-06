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
});
