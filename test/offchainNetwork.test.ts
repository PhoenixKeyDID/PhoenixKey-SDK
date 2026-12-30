/**
 * Network name in off-chain signed messages, at every place the SDK builds or checks one.
 * `vectors/offchain-signing-network.json` is a copy of the file the app core's own test reads
 * (PhoenixKey-Core, rust_core/tests/vectors/offchain-signing-network.json).
 */

import { readFileSync } from "fs";
import { join } from "path";

import { ed25519 } from "@noble/curves/ed25519";
import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";

import { AssetModule, buildAssetMintChallenge } from "../src/asset";
import { PhoenixKeyClient } from "../src/client";
import {
  buildDeviceClaimMessage,
  buildDeviceProofMessage,
  DeviceEnrollmentModule,
  type DeviceSigner,
} from "../src/enrollment";
import { encodeLegacyConcat, encodeRpAuthV1 } from "../src/envelope";
import * as sdk from "../src/index";
import { canonicalMessage } from "../src/internal/canonicalMessage";
import { wrapOffchainMessage, type CardanoNetwork } from "../src/internal/offchainNetwork";
import type { SignIntent } from "../src/types";
import { PhoenixKeyVerifier } from "../src/verifier";
import * as verifierEntry from "../src/verifier";

type Case = {
  id: string;
  network: CardanoNetwork;
  message_hex: string;
  wrapped_hex: string;
  sha256: string;
  ed25519_signature_hex: string;
};
const shared: {
  test_key: { public_key_hex: string };
  cases: Case[];
  server_cases: { public_key_hex: string; cases: Case[] };
  rejected_networks: string[];
  rejected_messages: Array<{ id: string; message_hex: string }>;
} = JSON.parse(readFileSync(join(__dirname, "vectors", "offchain-signing-network.json"), "utf8"));

const NETWORKS: CardanoNetwork[] = ["preprod", "preview", "mainnet"];
const API = "https://api.example.test";
const DID = "did:phoenix:aaaaaaaaaaaaa:" + "0".repeat(64);

/** Expected bytes, written out here instead of taken from the function under test. */
const bound = (network: CardanoNetwork, message: Uint8Array): string =>
  (network === "preprod" ? "" : Buffer.from(`PHOENIXKEY_NET:${network}:`, "ascii").toString("hex")) +
  bytesToHex(message);

afterEach(() => {
  jest.restoreAllMocks();
});

describe("shared vectors", () => {
  const all = [
    ...shared.cases.map((c) => ({ ...c, from: "app", key: shared.test_key.public_key_hex })),
    ...shared.server_cases.cases.map((c) => ({ ...c, from: "server", key: shared.server_cases.public_key_hex })),
  ];

  it("cover three networks from both sides", () => {
    expect(all).toHaveLength(18);
    expect(new Set(all.map((c) => `${c.from}:${c.network}`)).size).toBe(6);
  });

  it.each(all)("$from $id: same bytes, hash and signature", (c) => {
    const wrapped = wrapOffchainMessage(c.network, hexToBytes(c.message_hex));
    expect(bytesToHex(wrapped)).toBe(c.wrapped_hex);
    expect(bytesToHex(sha256(wrapped))).toBe(c.sha256);
    expect(ed25519.verify(c.ed25519_signature_hex, wrapped, c.key)).toBe(true);
    for (const other of NETWORKS.filter((n) => n !== c.network)) {
      const elsewhere = wrapOffchainMessage(other, hexToBytes(c.message_hex));
      expect(ed25519.verify(c.ed25519_signature_hex, elsewhere, c.key)).toBe(false);
    }
  });

  it.each(shared.rejected_networks)("refuse the network name %j", (name) => {
    expect(() => wrapOffchainMessage(name as CardanoNetwork, new Uint8Array([1]))).toThrow(
      expect.objectContaining({ code: "offchain_network_unknown" }),
    );
  });

  it.each(shared.rejected_messages)("refuse $id on every network", ({ message_hex }) => {
    for (const network of NETWORKS) {
      expect(() => wrapOffchainMessage(network, hexToBytes(message_hex))).toThrow(
        expect.objectContaining({ code: "offchain_already_wrapped" }),
      );
    }
  });

  it("accept a message that only shares part of the prefix", () => {
    const short = new TextEncoder().encode("PHOENIXKEY_NET");
    expect(bytesToHex(wrapOffchainMessage("mainnet", short))).toBe(bound("mainnet", short));
  });

  it.each([
    ["a string", "PHOENIXKEY_NET:mainnet:x"],
    ["null", null],
    ["undefined", undefined],
    ["a number array", [1, 2]],
    ["an ArrayBuffer", new ArrayBuffer(2)],
    ["a Uint16Array", new Uint16Array([1, 2])],
  ])("refuse %s as the message on every network", (_name, message) => {
    for (const network of NETWORKS) {
      expect(() => wrapOffchainMessage(network, message as unknown as Uint8Array)).toThrow(
        expect.objectContaining({ code: "offchain_message_not_bytes" }),
      );
    }
  });

  it.each(NETWORKS)("return a copy on %s: changing it leaves the input alone", (network) => {
    for (const message of [new Uint8Array([1, 2, 3]), Buffer.from([1, 2, 3])]) {
      const wrapped = wrapOffchainMessage(network, message);
      expect(bytesToHex(wrapped)).toBe(bound(network, message));
      wrapped.fill(0);
      expect([...message]).toEqual([1, 2, 3]);
    }
  });
});

it("both entry points export the same function", () => {
  expect(sdk.wrapOffchainMessage).toBe(wrapOffchainMessage);
  expect(verifierEntry.wrapOffchainMessage).toBe(wrapOffchainMessage);
});

describe("PhoenixKeyVerifier", () => {
  const priv = p256.utils.randomPrivateKey();
  const timestamp = Math.floor(Date.now() / 1000);
  const proof = { user_did: DID, challenge: "c1", domain: "example.test", timestamp };
  const intent = {
    type: "transfer",
    body: { b: 1, a: "x" },
    domain: "example.test",
    nonce: "n1",
    timestamp,
    display_text: "Pay",
  } as unknown as SignIntent;
  const sign = (hex: string): string => bytesToHex(p256.sign(sha256(hexToBytes(hex)), priv).toCompactRawBytes());

  beforeEach(() => {
    jest.spyOn(Date, "now").mockReturnValue(timestamp * 1000);
    const record = { public_key_hex: bytesToHex(p256.getPublicKey(priv)), key_role: "owner", status: "active" };
    jest
      .spyOn(globalThis, "fetch")
      .mockImplementation((async () => new Response(JSON.stringify({ code: 1000, result: record }))) as typeof fetch);
  });

  const flows: Array<[string, Uint8Array, (v: PhoenixKeyVerifier, signature: string) => Promise<{ valid: boolean }>]> = [
    ["verifyAuthProof v1", encodeRpAuthV1(proof), (v, signature) => v.verifyAuthProof({ ...proof, signature })],
    ["verifyAuthProof legacy", encodeLegacyConcat(proof), (v, signature) => v.verifyAuthProof({ ...proof, signature })],
    [
      "verifyIntent",
      new TextEncoder().encode(
        '{"body":{"a":"x","b":1},"display_text":"Pay","domain":"example.test","nonce":"n1",' +
          `"timestamp":${timestamp},"type":"transfer"}`,
      ),
      (v, signature) => v.verifyIntent({ user_did: DID, intent, signature }),
    ],
  ];

  describe.each(flows)("%s", (name, message, verify) => {
    const legacy = name === "verifyAuthProof legacy";

    it.each(NETWORKS)("signed for %s: accepted there and nowhere else", async (signedFor) => {
      const signature = sign(bound(signedFor, message));
      for (const network of NETWORKS) {
        const acceptLegacyEnvelope = network === "preprod";
        const v = new PhoenixKeyVerifier({ phoenixkeyApiUrl: API, acceptLegacyEnvelope, network });
        const accepted = network === signedFor && (!legacy || acceptLegacyEnvelope);
        expect((await verify(v, signature)).valid).toBe(accepted);
      }
    });

    it("without a configured network accepts Preprod only", async () => {
      const v = new PhoenixKeyVerifier({ acceptLegacyEnvelope: true });
      expect((await verify(v, sign(bound("preprod", message)))).valid).toBe(true);
      expect((await verify(v, sign(bound("mainnet", message)))).valid).toBe(false);
    });
  });

  it("refuses a legacy proof whose challenge imitates a mainnet message", async () => {
    const forged = { ...proof, challenge: "PHOENIXKEY_NET:mainnet:c1" };
    const signature = sign(bytesToHex(encodeLegacyConcat(forged)));
    const v = new PhoenixKeyVerifier({ acceptLegacyEnvelope: true });
    await expect(v.verifyAuthProof({ ...forged, signature })).resolves.toMatchObject({ valid: false });
  });

  it("refuses an unknown network when constructed", () => {
    expect(() => new PhoenixKeyVerifier({ network: "Mainnet" as CardanoNetwork })).toThrow("offchain_network_unknown");
  });

  it.each(["mainnet", "preview"] as const)("refuses the legacy envelope on %s when constructed", (network) => {
    expect(() => new PhoenixKeyVerifier({ network, acceptLegacyEnvelope: true })).toThrow(
      expect.objectContaining({ code: "legacy_envelope_preprod_only" }),
    );
    expect(() => new PhoenixKeyVerifier({ network, acceptLegacyEnvelope: false })).not.toThrow();
  });

  it("asks for the network when the API address is not the default one", () => {
    for (const network of [undefined, null as unknown as undefined]) {
      expect(() => new PhoenixKeyVerifier({ phoenixkeyApiUrl: API, network })).toThrow(
        expect.objectContaining({ code: "verifier_network_required" }),
      );
    }
    for (const network of NETWORKS) {
      expect(() => new PhoenixKeyVerifier({ phoenixkeyApiUrl: API, network })).not.toThrow();
    }
  });

  it("takes the default address, trailing slash or not, without a network", () => {
    for (const phoenixkeyApiUrl of [verifierEntry.DEFAULT_PHOENIXKEY_API_URL, `${verifierEntry.DEFAULT_PHOENIXKEY_API_URL}/`]) {
      expect(() => new PhoenixKeyVerifier({ phoenixkeyApiUrl })).not.toThrow();
    }
  });
});

describe("message builders", () => {
  const proof = {
    ownerDid: "",
    deviceClass: "server",
    keyType: "ed25519" as const,
    publicKeyHex: "ab".repeat(32),
    offerId: "",
    nonce: "n1",
    expiresAt: 1798340000,
  };
  const claim = {
    ownerDid: DID,
    label: "box",
    nonce: "n1",
    link: { offerId: "01".repeat(16), publicKeyHex: "ab".repeat(32), keyType: "ed25519" as const, deviceClass: "server", expiresAt: 1 },
  };
  const proofFields = ["", "device", "server", "ed25519", "ab".repeat(32), "", "n1", "1798340000"];
  const claimFields = [DID, "device", "box", "n1", "ab".repeat(32), "ed25519", "server", "01".repeat(16)];

  it.each(NETWORKS)("device proof and owner claim on %s", (network) => {
    expect(bytesToHex(buildDeviceProofMessage(proof, network))).toBe(
      bound(network, canonicalMessage("PHOENIXKEY_DEVICE_POP_V1:", proofFields)),
    );
    expect(bytesToHex(buildDeviceClaimMessage(claim, network))).toBe(
      bound(network, canonicalMessage("PHOENIXKEY_CHILD_DID_CREATE:", claimFields)),
    );
  });

  it("default to Preprod", () => {
    expect(buildDeviceProofMessage(proof)).toEqual(buildDeviceProofMessage(proof, "preprod"));
    expect(buildDeviceClaimMessage(claim)).toEqual(buildDeviceClaimMessage(claim, "preprod"));
  });

  const asset = { ownerDid: DID, physicalIdHash: "3a".repeat(32), assetClass: "tree", nonce: "n1" };
  const assetFields = [DID, "3a".repeat(32), "tree", "0", "", "n1"];

  it("asset mint on Preprod keeps the six fields", () => {
    const expected = bytesToHex(canonicalMessage("PHOENIXKEY_ASSET_MINT:", assetFields));
    expect(bytesToHex(buildAssetMintChallenge(asset))).toBe(expected);
    expect(bytesToHex(buildAssetMintChallenge({ ...asset, network: "preprod" }))).toBe(expected);
  });

  it.each(["mainnet", "preview"] as const)("asset mint on %s signs the network and is wrapped", (network) => {
    expect(bytesToHex(buildAssetMintChallenge({ ...asset, network }))).toBe(
      bound(network, canonicalMessage("PHOENIXKEY_ASSET_MINT:", [...assetFields, network])),
    );
  });

  const stubFetch = () =>
    jest
      .spyOn(globalThis, "fetch")
      .mockImplementation((async () => new Response(JSON.stringify({ code: 1000, result: {} }))) as typeof fetch);

  it.each([
    [undefined, undefined, undefined],
    ["preprod", undefined, undefined],
    ["preprod", "preprod", undefined],
    ["preview", undefined, "preview"],
    ["preview", "preview", "preview"],
    ["mainnet", undefined, "mainnet"],
    ["mainnet", "mainnet", "mainnet"],
  ] as const)("createAsset on a %s client with request %s sends network %s", async (configured, network, sent) => {
    const spy = stubFetch();
    await new AssetModule(API, () => "session", configured).createAsset({ ...asset, network, ownerSignature: "00" });
    expect(JSON.parse(String(spy.mock.calls[0][1]!.body)).network).toBe(sent);
  });

  it.each(
    [undefined, ...NETWORKS].flatMap((configured) =>
      NETWORKS.filter((n) => n !== (configured ?? "preprod")).map((n) => [configured, n] as const),
    ),
  )("createAsset on a %s client refuses request %s before sending", async (configured, network) => {
    const spy = stubFetch();
    await expect(
      new AssetModule(API, () => "session", configured).createAsset({ ...asset, network, ownerSignature: "00" }),
    ).rejects.toMatchObject({ code: "asset_network_mismatch" });
    expect(spy).not.toHaveBeenCalled();
  });

  it("PhoenixKeyClient passes its environment to the asset module", async () => {
    const spy = stubFetch();
    const client = new PhoenixKeyClient({
      appId: "test",
      appName: "Test",
      domain: "example.com",
      apiBaseUrl: API,
      environment: "mainnet",
    });
    jest.spyOn(client.asset as unknown as { _getSessionToken: () => string }, "_getSessionToken").mockReturnValue("session");
    await client.asset.createAsset({ ...asset, ownerSignature: "00" });
    expect(JSON.parse(String(spy.mock.calls[0][1]!.body)).network).toBe("mainnet");
  });
});

describe("DeviceEnrollmentModule", () => {
  const OFFER = "01".repeat(16);
  const publicKeyHex = "ab".repeat(32);
  let signed: string[];
  let sent: Record<string, never>;
  const signer: DeviceSigner = {
    keyType: "ed25519",
    publicKeyHex,
    sign: (m) => (signed.push(bytesToHex(m)), "00".repeat(64)),
  };

  let headers: Record<string, string>;
  beforeEach(() => {
    signed = [];
    jest.spyOn(globalThis, "fetch").mockImplementation((async (_url: string, init: RequestInit) => {
      headers = init.headers as Record<string, string>;
      sent = init.body ? JSON.parse(String(init.body)) : {};
      return new Response(
        JSON.stringify({ code: 1000, result: { offer_id: OFFER, expires_at: "2027-01-01T00:00:00Z" } }),
      );
    }) as typeof fetch);
  });

  const pop = (owner: string, offer: string): Uint8Array =>
    canonicalMessage("PHOENIXKEY_DEVICE_POP_V1:", [
      owner, "device", "server", "ed25519", publicKeyHex, offer, sent.nonce, String(sent.expires_at),
    ]);
  const poll = (): Uint8Array =>
    canonicalMessage("PHOENIXKEY_DEVICE_OFFER_POLL_V2:", [OFFER, headers["X-Device-Signed-At"]!]);
  const calls: Array<[string, (m: DeviceEnrollmentModule) => Promise<unknown>, () => Uint8Array]> = [
    ["createOffer", (m) => m.createOffer(signer, "server"), () => pop("", "")],
    ["getOffer", (m) => m.getOffer(signer, OFFER), poll],
    [
      "confirm",
      (m) => m.confirm(signer, { offerId: OFFER, deviceClass: "server", ownerDid: DID }),
      () => pop(DID, OFFER),
    ],
    [
      "reject",
      (m) => m.reject(signer, { offerId: OFFER, ownerDid: DID }),
      () => canonicalMessage("PHOENIXKEY_DEVICE_OFFER_REJECT_V2:", [OFFER, DID]),
    ],
    [
      "lookup",
      (m) => m.lookup(signer),
      () => new TextEncoder().encode(`PHOENIXKEY_DEVICE_LOOKUP:${publicKeyHex}:${sent.expires_at}:${sent.nonce}`),
    ],
  ];

  it.each(calls)("%s signs for the configured network", async (_name, call, message) => {
    for (const network of [undefined, ...NETWORKS]) {
      signed = [];
      await call(new DeviceEnrollmentModule(API, network));
      expect(signed).toEqual([bound(network ?? "preprod", message())]);
    }
  });

  it.each(["Mainnet", "", "testnet"])("refuses the network name %j when constructed", (name) => {
    expect(() => new DeviceEnrollmentModule(API, name as CardanoNetwork)).toThrow(
      expect.objectContaining({ code: "offchain_network_unknown" }),
    );
  });

  it.each([undefined, ...NETWORKS])("client with environment %s passes it on", async (environment) => {
    const client = new PhoenixKeyClient({ appId: "a", appName: "A", domain: "a.example", apiBaseUrl: API, environment });
    await client.enrollment.getOffer(signer, OFFER);
    expect(signed).toEqual([bound(environment ?? "preprod", poll())]);
  });

  it("getOffer signs the time of each call, in whole seconds", async () => {
    const now = jest.spyOn(Date, "now");
    const enrollment = new DeviceEnrollmentModule(API);
    for (const [ms, signedAt] of [[1_800_000_000_999, "1800000000"], [1_800_000_003_000, "1800000003"]] as const) {
      now.mockReturnValue(ms);
      await enrollment.getOffer(signer, OFFER);
      expect(headers["X-Device-Signed-At"]).toBe(signedAt);
    }
    now.mockRestore();
    expect(signed[0]).not.toEqual(signed[1]);
  });

  it.each([OFFER, { offerId: OFFER }, { offerId: OFFER, ownerDid: "" }, { ownerDid: DID }, undefined])(
    "reject signs nothing without an offer and an owner: %j",
    async (offer) => {
      await expect(new DeviceEnrollmentModule(API).reject(signer, offer as never)).rejects.toThrow("offerId, ownerDid");
      expect(signed).toEqual([]);
      expect(fetch).not.toHaveBeenCalled();
    },
  );
});
