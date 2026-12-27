/**
 * Message bytes, link and check code of headless device enrollment.
 * `vectors/device_pop_v1.json` is a copy of the file the server's own test reads
 * (PhoenixKey-Database, src/test/resources/vectors/device_pop_v1.json).
 */

import { readFileSync } from "fs";
import { join } from "path";

import { ed25519 } from "@noble/curves/ed25519";
import { bytesToHex } from "@noble/hashes/utils";

import {
  buildDeviceClaimMessage,
  buildDeviceEnrollmentLink,
  buildDeviceProofMessage,
  deviceEnrollmentCheckCode,
  parseDeviceEnrollmentLink,
  type DeviceEnrollmentLink,
  type DeviceKeyType,
} from "../src/enrollment";
import { PhoenixKeyClient } from "../src/client";

type Vector = {
  name: string;
  key_type: DeviceKeyType;
  device_pubkey_hex: string;
  owner_did: string;
  device_class: string;
  offer_id: string;
  nonce: string;
  expires_at: number;
  message_hex: string;
  signature_hex: string;
  expected_valid: boolean;
};

const vectors: Vector[] = JSON.parse(
  readFileSync(join(__dirname, "vectors", "device_pop_v1.json"), "utf8"),
).vectors;

const proof = (v: Vector): Uint8Array =>
  buildDeviceProofMessage({
    ownerDid: v.owner_did,
    deviceClass: v.device_class,
    keyType: v.key_type,
    publicKeyHex: v.device_pubkey_hex,
    offerId: v.offer_id,
    nonce: v.nonce,
    expiresAt: v.expires_at,
  });

const LINK: DeviceEnrollmentLink = {
  offerId: "0123456789abcdef0123456789abcdef",
  publicKeyHex: "ab".repeat(32),
  keyType: "ed25519",
  deviceClass: "ci_runner",
  expiresAt: 1798340000,
};

describe("device proof message", () => {
  const valid = vectors.filter((v) => v.expected_valid);

  it("has server vectors for both steps and both key types", () => {
    expect(valid.map((v) => `${v.key_type}:${v.offer_id !== ""}`).sort()).toEqual(
      expect.arrayContaining(["ed25519:false", "ed25519:true", "p256:false", "p256:true"]),
    );
  });

  it.each(valid)("$name: same bytes as the server", (v) => {
    expect(bytesToHex(proof(v))).toBe(v.message_hex);
  });

  it.each(vectors.filter((v) => v.key_type === "ed25519"))(
    "$name: signature over the built message is $expected_valid",
    (v) => {
      expect(ed25519.verify(v.signature_hex, proof(v), v.device_pubkey_hex)).toBe(v.expected_valid);
    },
  );
});

describe("owner claim message", () => {
  it("frames the eight fields in the server's order", () => {
    const text = new TextDecoder("latin1").decode(
      buildDeviceClaimMessage({ ownerDid: "did:o", label: "build box", nonce: "n1", link: LINK }),
    );
    const framed = (s: string): string => `\0\0\0${String.fromCharCode(s.length)}${s}`;
    expect(text).toBe(
      "PHOENIXKEY_CHILD_DID_CREATE:" +
        ["did:o", "device", "build box", "n1", LINK.publicKeyHex, "ed25519", "ci_runner", LINK.offerId]
          .map(framed)
          .join(""),
    );
  });
});

describe("enrollment link", () => {
  const text = buildDeviceEnrollmentLink(LINK);

  it("is the documented text and reads back the same", () => {
    expect(text).toBe(
      `phoenixkey:device-enroll?v=1&o=${LINK.offerId}&k=${LINK.publicKeyHex}&t=ed25519&c=ci_runner&e=1798340000`,
    );
    expect(parseDeviceEnrollmentLink(text)).toEqual(LINK);
  });

  it("ignores parameters it does not know", () => {
    expect(parseDeviceEnrollmentLink(`${text}&x=1`)).toEqual(LINK);
  });

  it.each([
    ["another scheme", text.replace("phoenixkey:", "https:")],
    ["another version", text.replace("v=1", "v=2")],
    ["no version", text.replace("v=1&", "")],
    ["a repeated field", `${text}&k=${"cd".repeat(32)}`],
    ["a short offer id", text.replace("o=01", "o=")],
    ["an uppercase key", text.replace(LINK.publicKeyHex, "AB".repeat(32))],
    ["a P-256 key type on an Ed25519 key", text.replace("t=ed25519", "t=p256")],
    ["an unknown key type", text.replace("t=ed25519", "t=rsa")],
    ["a class with a space escape", text.replace("ci_runner", "ci%20runner")],
    ["a non-numeric expiry", text.replace("e=1798340000", "e=soon")],
    ["no expiry", text.replace("&e=1798340000", "")],
  ])("refuses %s", (_what, bad) => {
    expect(bad).not.toBe(text);
    expect(() => parseDeviceEnrollmentLink(bad)).toThrow();
  });

  it("does not build a link from malformed fields", () => {
    expect(() => buildDeviceEnrollmentLink({ ...LINK, expiresAt: NaN })).toThrow(/expiry/);
    expect(() => buildDeviceEnrollmentLink({ ...LINK, deviceClass: "a&k=1" })).toThrow(/class/);
  });
});

describe("check code", () => {
  // Value computed outside this SDK, with Python's hashlib and struct; the app must reach the same one.
  it("matches the reference value printed in INTEGRATION.md", () => {
    const code = deviceEnrollmentCheckCode(LINK);
    expect(code).toBe("ASFL-MKSP");
    expect(readFileSync(join(__dirname, "..", "INTEGRATION.md"), "utf8")).toContain(code);
  });

  it.each([
    ["offer id", { offerId: "1123456789abcdef0123456789abcdef" }],
    ["public key", { publicKeyHex: "ac" + "ab".repeat(31) }],
    ["key type", { keyType: "p256" as const }],
    ["device class", { deviceClass: "ci_runnes" }],
  ])("changes with the %s", (_what, change) => {
    expect(deviceEnrollmentCheckCode({ ...LINK, ...change })).not.toBe(deviceEnrollmentCheckCode(LINK));
  });
});

it("client.enrollment works without a session", async () => {
  const seen: Array<[string, RequestInit]> = [];
  const spy = jest.spyOn(globalThis, "fetch").mockImplementation((async (url: string, init: RequestInit) => {
    seen.push([String(url), init]);
    return new Response(JSON.stringify({ code: 1000, message: "ok", result: { match: false } }), { status: 200 });
  }) as typeof fetch);
  const client = new PhoenixKeyClient({ appId: "app", appName: "App", domain: "app.example", apiBaseUrl: "https://api.example.test" });
  await expect(client.enrollment.verify("did:phoenix:d", "did:phoenix:o")).resolves.toEqual({ match: false });
  expect(seen[0][0]).toBe(
    "https://api.example.test/device/did%3Aphoenix%3Ad/verify?owner_did=did%3Aphoenix%3Ao",
  );
  expect((seen[0][1].headers as Record<string, string>).Authorization).toBeUndefined();
  spy.mockRestore();
});
