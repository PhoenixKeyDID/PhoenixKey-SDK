import { Bech32Error, bech32Decode, bech32Encode } from "../src/internal/bech32";
import { paymentKeyHashFromAddress } from "../src/wallet";
import {
  assertEggAddressShapeAnyNetwork,
  encodeEnterpriseScriptAddressAnyNetwork,
} from "../src/internal/eggAddressCodec";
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
  // Mainnet is closed: the byte-level mainnet address comes from the internal codec only.
  const main = encodeEnterpriseScriptAddressAnyNetwork(CRED, "mainnet");
  const test = encodeEnterpriseScriptAddress(CRED, "testnet");

  it("encodes the open network with the right prefix", () => {
    expect(test.startsWith("addr_test1")).toBe(true);
    expect(main.startsWith("addr1")).toBe(true);
  });

  it("round-trips the credential on testnet", () => {
    expect(assertEggAddressShape(test, "testnet")).toBe(CRED);
  });

  it("rejects mainnet in every public function with NETWORK_NOT_OPEN", () => {
    expect(codeOf(() => encodeEnterpriseScriptAddress(CRED, "mainnet"))).toBe("NETWORK_NOT_OPEN");
    expect(codeOf(() => assertEggAddressShape(main, "mainnet"))).toBe("NETWORK_NOT_OPEN");
    expect(codeOf(() => assertEggAddressShape(test, "mainnet"))).toBe("NETWORK_NOT_OPEN");
    expect(codeOf(() => displayEggAddress({ bech32: main, index: 0, network: "mainnet" }))).toBe("NETWORK_NOT_OPEN");
    expect(isEggAddressShape(main, "mainnet")).toBe(false);
    expect(isEggAddressShape(test, "mainnet")).toBe(false);
    // A mainnet bech32 under the open network is still refused.
    expect(isEggAddressShape(main, "testnet")).toBe(false);
    expect(codeOf(() => assertEggAddressShape(main, "testnet"))).toBe("WRONG_HRP");
  });

  it("displays valid addresses", () => {
    const d = displayEggAddress({ bech32: test, index: 3, network: "testnet" });
    expect(d.address).toBe(test);
    expect(d.index).toBe(3);
    expect(d.short.length).toBeGreaterThan(0);
    expect(d.short).toContain("...");
    expect(displayEggAddress({ bech32: test, index: 0, network: "testnet" }).address).toBe(test);
    expect(isEggAddressShape(test, "testnet")).toBe(true);
  });

  it("rejects empty", () => {
    expect(codeOf(() => displayEggAddress({ bech32: "", index: 0, network: "testnet" }))).toBe("EMPTY");
  });

  it("rejects wrong prefix for the network", () => {
    expect(codeOf(() => displayEggAddress({ bech32: main, index: 0, network: "testnet" }))).toBe("WRONG_HRP");
  });

  it("rejects a bad checksum", () => {
    const last = test[test.length - 1];
    const bad = test.slice(0, -1) + (last === "q" ? "p" : "q");
    expect(codeOf(() => displayEggAddress({ bech32: bad, index: 0, network: "testnet" }))).toBe("BAD_CHECKSUM");
    expect(isEggAddressShape(bad, "testnet")).toBe(false);
  });

  it("rejects mixed case", () => {
    const mixed = test.slice(0, 11) + test.slice(11).toUpperCase();
    expect(codeOf(() => assertEggAddressShape(mixed, "testnet"))).toBe("MIXED_CASE");
  });

  it("rejects a wrong header type with a valid checksum", () => {
    // Re-encode raw bytes with a key-credential enterprise header (0x60), not script (0x70).
    const raw = decodeForTest(test);
    raw[0] = 0x60;
    const wrong = encodeRawForTest("addr_test", raw);
    expect(codeOf(() => assertEggAddressShape(wrong, "testnet"))).toBe("WRONG_HEADER");
  });

  it("rejects a wrong length with a valid checksum", () => {
    const raw = decodeForTest(test).slice(0, 20);
    const short = encodeRawForTest("addr_test", raw);
    expect(codeOf(() => assertEggAddressShape(short, "testnet"))).toBe("WRONG_LENGTH");
  });

  it("rejects bad index and bad credential", () => {
    expect(codeOf(() => displayEggAddress({ bech32: test, index: -1, network: "testnet" }))).toBe("BAD_INDEX");
    expect(codeOf(() => displayEggAddress({ bech32: test, index: 1.5, network: "testnet" }))).toBe("BAD_INDEX");
    expect(codeOf(() => encodeEnterpriseScriptAddress("abcd", "testnet"))).toBe("BAD_CREDENTIAL");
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
function encodeRawForTest(hrp: string, raw: Uint8Array, padBits = 0): string {
  let bits = [...raw].map((b) => b.toString(2).padStart(8, "0")).join("");
  while (bits.length % 5) bits += "0";
  const five: number[] = [];
  for (let k = 0; k < bits.length; k += 5) five.push(parseInt(bits.slice(k, k + 5), 2));
  five[five.length - 1] |= padBits;
  const m = pm([...expand(hrp), ...five, 0, 0, 0, 0, 0, 0]) ^ 1;
  for (let i = 0; i < 6; i++) five.push((m >>> (5 * (5 - i))) & 31);
  return hrp + "1" + five.map((v) => CS[v]).join("");
}

describe("egg address hardening", () => {
  // Same bytes, canonical vs non-zero padding bits (29 bytes = 232 bits -> 3 padding bits).
  const RAW = Uint8Array.from([0x70, ...Array.from({ length: 28 }, (_, i) => i + 1)]);
  const CANON = encodeRawForTest("addr_test", RAW);
  const NONCANON = encodeRawForTest("addr_test", RAW, 1);

  it("accepts the canonical spelling", () => {
    expect(assertEggAddressShape(CANON, "testnet")).toHaveLength(56);
  });

  it("rejects non-zero padding bits in both entry points", () => {
    expect(CANON).not.toBe(NONCANON);
    expect(codeOf(() => assertEggAddressShape(NONCANON, "testnet"))).toBe("BAD_BECH32");
    expect(isEggAddressShape(NONCANON, "testnet")).toBe(false);
    expect(() => bech32Decode(NONCANON)).toThrow(Bech32Error);
    // The wallet decoder keeps its own padding check on a mainnet CIP-19 vector.
    const mainNonCanon = "addr1w8phkx6acpnf78fuvxn0mkew3l0fd058hzquvz7w36x4gtl9tnw0r";
    expect(() => paymentKeyHashFromAddress(mainNonCanon)).toThrow(/padding/);
  });

  it("rejects non-string input with INVALID_INPUT_TYPE", () => {
    expect(codeOf(() => assertEggAddressShape(undefined as unknown as string, "testnet"))).toBe("INVALID_INPUT_TYPE");
    expect(codeOf(() => displayEggAddress(null as unknown as EggAddress))).toBe("INVALID_INPUT_TYPE");
    expect(
      codeOf(() => displayEggAddress({ bech32: 5 as unknown as string, index: 0, network: "testnet" })),
    ).toBe("INVALID_INPUT_TYPE");
    expect(codeOf(() => encodeEnterpriseScriptAddress(undefined as unknown as string, "testnet"))).toBe(
      "INVALID_INPUT_TYPE",
    );
  });

  it("isEggAddressShape swallows only EggAddressFormatError", () => {
    expect(isEggAddressShape("not an address", "testnet")).toBe(false);
    expect(isEggAddressShape(undefined as unknown as string, "testnet")).toBe(false);
    // An unknown network is a caller bug: it must throw, not read as "bad address".
    expect(codeOf(() => isEggAddressShape(CANON, "preprod" as unknown as "testnet"))).toBe("BAD_NETWORK");
    // A foreign error must propagate.
    const spy = jest.spyOn(String.prototype, "toLowerCase").mockImplementation(() => {
      throw new RangeError("boom");
    });
    try {
      expect(() => isEggAddressShape(CANON, "testnet")).toThrow(RangeError);
    } finally {
      spy.mockRestore();
    }
  });

  it("displayEggAddress reads each field once: a shifting getter never yields mainnet", () => {
    const MAIN = "addr1w8phkx6acpnf78fuvxn0mkew3l0fd058hzquvz7w36x4gtcyjy7wx";
    let reads = 0;
    const shifty = {
      get bech32() {
        return reads++ === 0 ? CANON : MAIN;
      },
      index: 0,
      network: "testnet",
    } as EggAddress;
    const out = displayEggAddress(shifty);
    expect(out.address).toBe(CANON);
    expect(out.address.startsWith("addr1")).toBe(false);
    expect(reads).toBe(1);
  });

  it("rejects an over-long string by its length, before decoding", () => {
    // Prefix + separator + charset symbols: without the length cap this would be
    // decoded in full and fail on the checksum (BAD_CHECKSUM), not as "too long".
    const huge = "addr_test1" + "q".repeat(5_000_000);
    let err: unknown;
    try {
      assertEggAddressShape(huge, "testnet");
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(EggAddressFormatError);
    expect((err as EggAddressFormatError).code).toBe("BAD_BECH32");
    expect((err as EggAddressFormatError).message).toMatch(/too long/);
    expect(isEggAddressShape(huge, "testnet")).toBe(false);
    // One character over the cap is refused the same way; the longest legal egg address (63 chars) still decodes.
    expect(CANON).toHaveLength(63);
    expect(() => assertEggAddressShape(CANON + "q", "testnet")).toThrow(/too long/);
  });

  it("rejects non-ASCII look-alikes (U+212A KELVIN SIGN lower-cases to k)", () => {
    const PREPROD = "addr_test1wrphkx6acpnf78fuvxn0mkew3l0fd058hzquvz7w36x4gtcl6szpr";
    const spoof = PREPROD.toUpperCase().replace(/K/g, "\u212A");
    expect(spoof).not.toBe(PREPROD.toUpperCase());
    expect(spoof.toLowerCase()).toBe(PREPROD);
    expect(codeOf(() => assertEggAddressShape(spoof, "testnet"))).toBe("BAD_BECH32");
    expect(isEggAddressShape(spoof, "testnet")).toBe(false);
    expect(codeOf(() => displayEggAddress({ bech32: spoof, index: 0, network: "testnet" }))).toBe("BAD_BECH32");
    expect(() => bech32Decode(spoof)).toThrow(/out of range/);
    // The plain upper-case spelling is still accepted.
    expect(isEggAddressShape(PREPROD.toUpperCase(), "testnet")).toBe(true);
  });

  it("rejects ASCII outside 33..126 (space, DEL)", () => {
    expect(() => bech32Decode(CANON.slice(0, 20) + " " + CANON.slice(21))).toThrow(/out of range/);
    expect(() => bech32Decode(CANON.slice(0, 20) + "\u007f" + CANON.slice(21))).toThrow(/out of range/);
  });

  it("isEggAddressShape returns false (never throws) for every shape-rejection code", () => {
    const cred20 = Uint8Array.from([0x70, ...Array.from({ length: 20 }, (_, i) => i + 1)]);
    const keyHeader = Uint8Array.from([0x60, ...RAW.slice(1)]);
    const lastFlipped = CANON.slice(0, -1) + (CANON.endsWith("q") ? "p" : "q");
    const cases: Array<[string, unknown, "testnet" | "mainnet"]> = [
      ["EMPTY", "", "testnet"],
      ["MIXED_CASE", CANON.slice(0, 12) + CANON.slice(12).toUpperCase(), "testnet"],
      ["BAD_BECH32", "addrtestwithoutseparator", "testnet"],
      ["BAD_CHECKSUM", lastFlipped, "testnet"],
      ["WRONG_HRP", encodeRawForTest("addr", RAW), "testnet"],
      ["WRONG_HEADER", encodeRawForTest("addr_test", keyHeader), "testnet"],
      ["WRONG_LENGTH", encodeRawForTest("addr_test", cred20), "testnet"],
      ["INVALID_INPUT_TYPE", 12345, "testnet"],
      ["NETWORK_NOT_OPEN", CANON, "mainnet"],
    ];
    for (const [code, input, net] of cases) {
      expect([code, codeOf(() => assertEggAddressShape(input as string, net))]).toEqual([code, code]);
      expect([code, isEggAddressShape(input as string, net)]).toEqual([code, false]);
    }
  });

  it("displayEggAddress index stays in the hardened range 0..0x7FFFFFFF", () => {
    expect(displayEggAddress({ bech32: CANON, index: 0x7fffffff, network: "testnet" }).index).toBe(0x7fffffff);
    for (const index of [2 ** 31, 2 ** 32, Number.MAX_SAFE_INTEGER]) {
      expect(codeOf(() => displayEggAddress({ bech32: CANON, index, network: "testnet" }))).toBe("BAD_INDEX");
    }
  });

  it("displayEggAddress: the mainnet gate runs before the index check (#53 point 1)", () => {
    // With a valid index the shape check would also refuse mainnet, so only a bad index tells the two gates apart.
    for (const index of [-1, 1.5, 2 ** 31]) {
      expect(codeOf(() => displayEggAddress({ bech32: CANON, index, network: "mainnet" }))).toBe("NETWORK_NOT_OPEN");
    }
  });

  it("displayEggAddress: an unknown network is BAD_NETWORK whatever the index is (#53 point 2)", () => {
    const network = "preprod" as unknown as "testnet";
    for (const index of [0, -1, 1.5, 2 ** 31]) {
      expect(codeOf(() => displayEggAddress({ bech32: CANON, index, network }))).toBe("BAD_NETWORK");
    }
  });

  it("displayEggAddress: index -0 is normalised to +0 (#53 point 5)", () => {
    const out = displayEggAddress({ bech32: CANON, index: -0, network: "testnet" });
    expect(Object.is(out.index, 0)).toBe(true);
    expect(Object.is(out.index, -0)).toBe(false);
  });

  it("rejects upper-case credential hex", () => {
    expect(codeOf(() => encodeEnterpriseScriptAddress(CRED.toUpperCase(), "testnet"))).toBe("BAD_CREDENTIAL");
  });

  describe("unknown network is BAD_NETWORK whatever else is wrong", () => {
    const badCredentials: unknown[] = ["zz", "", CRED.toUpperCase(), 5, null, undefined, {}];
    const unknownNetworks: unknown[] = ["preprod", "", "TESTNET", 0, null, undefined];

    for (const net of unknownNetworks) {
      for (const cred of badCredentials) {
        it(`encode(${JSON.stringify(cred)}, ${String(net)}) is BAD_NETWORK`, () => {
          expect(codeOf(() => encodeEnterpriseScriptAddressAnyNetwork(cred as string, net as never))).toBe("BAD_NETWORK");
          expect(codeOf(() => encodeEnterpriseScriptAddress(cred as string, net as never))).toBe("BAD_NETWORK");
        });
      }
    }

    it("mainnet stays NETWORK_NOT_OPEN with a bad credential", () => {
      expect(codeOf(() => encodeEnterpriseScriptAddress("zz", "mainnet"))).toBe("NETWORK_NOT_OPEN");
      expect(codeOf(() => encodeEnterpriseScriptAddress(5 as never, "mainnet"))).toBe("NETWORK_NOT_OPEN");
    });
  });

  describe("error messages built from caller values cannot throw and are bounded", () => {
    const hostile: Array<[string, unknown]> = [
      ["null-prototype object", Object.create(null)],
      [
        "throwing toString",
        {
          toString() {
            throw new Error("boom");
          },
        },
      ],
      ["symbol", Symbol("s")],
      ["100000-character string", "x".repeat(100_000)],
    ];
    const egg = (network: unknown): EggAddress =>
      ({ bech32: encodeEnterpriseScriptAddress(CRED, "testnet"), index: 0, network }) as EggAddress;

    for (const [name, net] of hostile) {
      it(`${name} as network: every entry point yields EggAddressFormatError with a short message`, () => {
        const calls: Array<() => unknown> = [
          () => displayEggAddress(egg(net)),
          () => encodeEnterpriseScriptAddress(CRED, net as never),
          () => encodeEnterpriseScriptAddressAnyNetwork(CRED, net as never),
          () => assertEggAddressShape("addr_test1x", net as never),
          () => assertEggAddressShapeAnyNetwork("addr_test1x", net as never),
          () => isEggAddressShape("addr_test1x", net as never),
        ];
        for (const call of calls) {
          try {
            call();
            throw new Error("expected throw");
          } catch (e) {
            expect(e).toBeInstanceOf(EggAddressFormatError);
            expect((e as EggAddressFormatError).code).toBe("BAD_NETWORK");
            expect((e as Error).message.length).toBeLessThanOrEqual(100);
          }
        }
      });
    }
  });

  describe("a throwing getter or Proxy on the egg object is INVALID_INPUT_TYPE, never a raw error", () => {
    const valid = (): EggAddress => ({ bech32: encodeEnterpriseScriptAddress(CRED, "testnet"), index: 0, network: "testnet" });
    const cases: Array<[string, () => unknown]> = [
      [
        "Proxy whose get trap throws",
        () =>
          new Proxy(
            {},
            {
              get() {
                throw new TypeError("trap");
              },
            },
          ),
      ],
      [
        "getter on network throws",
        () =>
          Object.defineProperty({ ...valid() }, "network", {
            get() {
              throw new RangeError("getter");
            },
          }),
      ],
      [
        "getter on bech32 throws",
        () =>
          Object.defineProperty({ ...valid() }, "bech32", {
            get() {
              throw new Error("getter");
            },
          }),
      ],
    ];
    for (const [name, make] of cases) {
      it(name, () => {
        expect(codeOf(() => displayEggAddress(make() as EggAddress))).toBe("INVALID_INPUT_TYPE");
      });
    }
  });

  it("a long network label is cut on a code point boundary, so the message stays well-formed UTF-16", () => {
    const net = `${"a".repeat(31)}\u{1F600}tail`;
    let message = "";
    try {
      encodeEnterpriseScriptAddress(CRED, net as never);
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message).toContain("…");
    expect(() => encodeURIComponent(message)).not.toThrow();
    expect(message).toContain(`${"a".repeat(31)}\u{1F600}…`);
  });

  describe("a short network label is made safe to log too", () => {
    const messageFor = (net: string): string => {
      try {
        encodeEnterpriseScriptAddress(CRED, net as never);
      } catch (e) {
        return (e as Error).message;
      }
      throw new Error("expected a throw");
    };

    it("a lone surrogate inside a short label is replaced, so encodeURIComponent does not throw", () => {
      const message = messageFor("pre\uD800prod");
      expect(() => encodeURIComponent(message)).not.toThrow();
      expect(message).toBe("unknown network: pre\uFFFDprod");
      const low = messageFor("pre\uDC00prod");
      expect(() => encodeURIComponent(low)).not.toThrow();
    });

    it("a valid surrogate pair in a short label is kept whole", () => {
      expect(messageFor("a\u{1F600}b")).toBe("unknown network: a\u{1F600}b");
    });

    it("a line break or other control character cannot forge a log line", () => {
      const message = messageFor("x\nERROR forged\r\u0000\u007f");
      expect(message).not.toMatch(/[\u0000-\u001f\u007f]/);
      expect(message).toBe("unknown network: x\uFFFDERROR forged\uFFFD\uFFFD\uFFFD");
    });

    it("NEL, the line and paragraph separators and a bidi override are replaced too", () => {
      expect(messageFor("x\u0085ERROR forged")).toBe("unknown network: x\uFFFDERROR forged");
      expect(messageFor("x\u2028y\u2029z")).toBe("unknown network: x\uFFFDy\uFFFDz");
      expect(messageFor("a\u202Eb\u200Bc")).toBe("unknown network: a\uFFFDb\uFFFDc");
    });

    it("no ellipsis when nothing was cut, one when something was", () => {
      expect(messageFor("a".repeat(32))).toBe(`unknown network: ${"a".repeat(32)}`);
      expect(messageFor("a".repeat(33))).toBe(`unknown network: ${"a".repeat(32)}…`);
      // 20 astral code points = 40 UTF-16 units: longer than 32 units, still under 32 code points.
      const astral = "\u{1F600}".repeat(20);
      expect(messageFor(astral)).toBe(`unknown network: ${astral}`);
      // 33 astral code points: the 2·N + 2 unit window must still see the 33rd, so the cut shows.
      expect(messageFor("\u{1F600}".repeat(33))).toBe(`unknown network: ${"\u{1F600}".repeat(32)}…`);
    });
  });

  describe("the unreadable-field error keeps the original as cause", () => {
    it("a throwing getter on a mainnet egg gives INVALID_INPUT_TYPE (field reads run before the network gate) and keeps the cause", () => {
      const boom = new Error("index getter");
      const egg = {
        bech32: "x",
        network: "mainnet",
        get index(): number {
          throw boom;
        },
      };
      let caught: unknown;
      try {
        displayEggAddress(egg as unknown as EggAddress);
      } catch (e) {
        caught = e;
      }
      expect(caught).toBeInstanceOf(EggAddressFormatError);
      expect((caught as EggAddressFormatError).code).toBe("INVALID_INPUT_TYPE");
      expect((caught as Error).cause).toBe(boom);
    });

    it("a Proxy trap error is kept as cause", () => {
      const trap = new TypeError("trap");
      const egg = new Proxy({}, { get() { throw trap; } });
      let caught: unknown;
      try {
        displayEggAddress(egg as EggAddress);
      } catch (e) {
        caught = e;
      }
      expect((caught as Error).cause).toBe(trap);
    });
  });

  it("bech32Encode rejects upper-case or out-of-range prefix characters", () => {
    const d = new Uint8Array(4);
    expect(() => bech32Encode("ADDR", d)).toThrow(Bech32Error);
    expect(() => bech32Encode("ad dr", d)).toThrow(Bech32Error);
    expect(() => bech32Encode("", d)).toThrow(Bech32Error);
    expect(() => bech32Decode(bech32Encode("addr", d))).not.toThrow();
  });
});

describe("CIP-19 type-7 public vectors", () => {
  // Public CIP-19 test vectors (https://cips.cardano.org/cip/CIP-19): same script hash on both networks.
  const SCRIPT_HASH = "c37b1b5dc0669f1d3c61a6fddb2e8fde96be87b881c60bce8e8d542f";
  const PREPROD = "addr_test1wrphkx6acpnf78fuvxn0mkew3l0fd058hzquvz7w36x4gtcl6szpr";
  const MAINNET = "addr1w8phkx6acpnf78fuvxn0mkew3l0fd058hzquvz7w36x4gtcyjy7wx";

  it("preprod: public encode and shape match the vector", () => {
    expect(encodeEnterpriseScriptAddress(SCRIPT_HASH, "testnet")).toBe(PREPROD);
    expect(assertEggAddressShape(PREPROD, "testnet")).toBe(SCRIPT_HASH);
    expect(isEggAddressShape(PREPROD, "testnet")).toBe(true);
  });

  it("mainnet: bytes match internally, public functions refuse", () => {
    expect(encodeEnterpriseScriptAddressAnyNetwork(SCRIPT_HASH, "mainnet")).toBe(MAINNET);
    expect(assertEggAddressShapeAnyNetwork(MAINNET, "mainnet")).toBe(SCRIPT_HASH);
    expect(codeOf(() => encodeEnterpriseScriptAddress(SCRIPT_HASH, "mainnet"))).toBe("NETWORK_NOT_OPEN");
    expect(codeOf(() => assertEggAddressShape(MAINNET, "mainnet"))).toBe("NETWORK_NOT_OPEN");
    expect(codeOf(() => displayEggAddress({ bech32: MAINNET, index: 0, network: "mainnet" }))).toBe(
      "NETWORK_NOT_OPEN",
    );
    expect(isEggAddressShape(MAINNET, "mainnet")).toBe(false);
  });
});
