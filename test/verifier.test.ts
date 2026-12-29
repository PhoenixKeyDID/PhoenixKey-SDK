import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";
import { PhoenixKeyVerifier } from "../src/verifier";
import { PhoenixKeyError } from "../src/types";
import { encodeLegacyConcat, encodeRpAuthV1 } from "../src/envelope";

const BASE = "https://api.example.test";
const DID = "did:phoenix:aaaaaaaaaaaaa:" + "0".repeat(64);

afterEach(() => {
  jest.restoreAllMocks();
});

function bytesToHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

/** Ký thật bằng P-256 để ca "hợp lệ" không đi qua nhánh chữ ký sai. */
function signedProof() {
  const priv = p256.utils.randomPrivateKey();
  const pubHex = bytesToHex(p256.getPublicKey(priv));
  const challenge = "chal-1";
  const domain = "example.test";
  const timestamp = Math.floor(Date.now() / 1000);
  const fields = { user_did: DID, challenge, domain, timestamp };
  const sign = (msg: Uint8Array) => bytesToHex(p256.sign(sha256(msg), priv).toCompactRawBytes());
  return {
    pubHex,
    req: { ...fields, signature: sign(encodeRpAuthV1(fields)) },
    /** Cùng trường, ký theo khuôn CŨ `challenge:domain:timestamp`. */
    legacyReq: { ...fields, signature: sign(encodeLegacyConcat(fields)) },
  };
}

/** Máy chủ trả 200 kèm status cho CẢ khoá đã thu hồi — đó là hành vi cố ý. */
function mockPubkeyResponse(result: Record<string, unknown>) {
  return jest.spyOn(globalThis, "fetch").mockImplementation((async () =>
    new Response(JSON.stringify({ code: 1000, message: "ok", result }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    })) as typeof fetch);
}

describe("PhoenixKeyVerifier — khuôn phong bì cũ (acceptLegacyEnvelope)", () => {
  const ACTIVE = (pubHex: string) => ({ public_key_hex: pubHex, key_role: "owner", status: "active", revoked_at: null });

  it("MẶC ĐỊNH bác chữ ký ký theo khuôn cũ", async () => {
    const { pubHex, legacyReq } = signedProof();
    mockPubkeyResponse(ACTIVE(pubHex));

    const v = new PhoenixKeyVerifier({ phoenixkeyApiUrl: BASE, network: "preprod" });
    const r = await v.verifyAuthProof(legacyReq);
    expect(r.valid).toBe(false);
    expect(r.envelope).toBeUndefined();
  });

  it("acceptLegacyEnvelope: false tường minh cũng bác", async () => {
    const { pubHex, legacyReq } = signedProof();
    mockPubkeyResponse(ACTIVE(pubHex));

    const v = new PhoenixKeyVerifier({ phoenixkeyApiUrl: BASE, network: "preprod", acceptLegacyEnvelope: false });
    await expect(v.verifyAuthProof(legacyReq)).resolves.toMatchObject({ valid: false });
  });

  it("bật acceptLegacyEnvelope: true tường minh thì nhận, và báo envelope = legacy", async () => {
    const { pubHex, legacyReq } = signedProof();
    mockPubkeyResponse(ACTIVE(pubHex));

    const v = new PhoenixKeyVerifier({ phoenixkeyApiUrl: BASE, network: "preprod", acceptLegacyEnvelope: true });
    await expect(v.verifyAuthProof(legacyReq)).resolves.toMatchObject({ valid: true, envelope: "legacy" });
  });

  it("khuôn v1 được nhận ở mặc định và báo envelope = v1", async () => {
    const { pubHex, req } = signedProof();
    mockPubkeyResponse(ACTIVE(pubHex));

    const v = new PhoenixKeyVerifier({ phoenixkeyApiUrl: BASE, network: "preprod" });
    await expect(v.verifyAuthProof(req)).resolves.toMatchObject({ valid: true, envelope: "v1" });
  });
});

describe("PhoenixKeyVerifier — trạng thái khoá", () => {
  it("chấp nhận chữ ký khi khoá còn active", async () => {
    const { pubHex, req } = signedProof();
    mockPubkeyResponse({ public_key_hex: pubHex, key_role: "owner", status: "active", revoked_at: null });

    const v = new PhoenixKeyVerifier({ phoenixkeyApiUrl: BASE, network: "preprod" });
    await expect(v.verifyAuthProof(req)).resolves.toMatchObject({ valid: true, user_did: DID });
  });

  it("TỪ CHỐI chữ ký đúng về mặt toán học nếu khoá đã bị thu hồi", async () => {
    const { pubHex, req } = signedProof();
    mockPubkeyResponse({
      public_key_hex: pubHex,
      key_role: "owner",
      status: "revoked",
      revoked_at: "2026-08-01T00:00:00Z",
    });

    const v = new PhoenixKeyVerifier({ phoenixkeyApiUrl: BASE, network: "preprod" });
    const out = await v.verifyAuthProof(req);
    expect(out.valid).toBe(false);
    expect(out.reason).toBe("key_revoked: 2026-08-01T00:00:00Z");
  });

  it("thiếu trường status thì coi như KHÔNG dùng được, không coi như active", async () => {
    const { pubHex, req } = signedProof();
    mockPubkeyResponse({ public_key_hex: pubHex, key_role: "owner" });

    const v = new PhoenixKeyVerifier({ phoenixkeyApiUrl: BASE, network: "preprod" });
    const out = await v.verifyAuthProof(req);
    expect(out.valid).toBe(false);
    expect(out.reason).toBe("key_revoked");
  });
});

describe("PhoenixKeyVerifier — resolvePubkey / resolveKey", () => {
  it("resolvePubkey ném lỗi key_revoked thay vì trả hex của khoá đã thu hồi", async () => {
    const { pubHex } = signedProof();
    mockPubkeyResponse({
      public_key_hex: pubHex,
      key_role: "owner",
      status: "revoked",
      revoked_at: "2026-08-01T00:00:00Z",
    });

    const v = new PhoenixKeyVerifier({ phoenixkeyApiUrl: BASE, network: "preprod" });
    await expect(v.resolvePubkey(DID)).rejects.toBeInstanceOf(PhoenixKeyError);
    await expect(v.resolvePubkey(DID)).rejects.toMatchObject({ code: "key_revoked" });
  });

  it("resolveKey trả nguyên bản ghi, kể cả khoá đã thu hồi — bên gọi tự quyết", async () => {
    const { pubHex } = signedProof();
    mockPubkeyResponse({
      public_key_hex: pubHex,
      key_role: "owner",
      status: "revoked",
      revoked_at: "2026-08-01T00:00:00Z",
    });

    const v = new PhoenixKeyVerifier({ phoenixkeyApiUrl: BASE, network: "preprod" });
    await expect(v.resolveKey(DID)).resolves.toMatchObject({
      public_key_hex: pubHex,
      status: "revoked",
      revoked_at: "2026-08-01T00:00:00Z",
    });
  });

  it("cacheTtlMs=0 thì mỗi lần verify là một lượt gọi mạng — thu hồi lan ngay", async () => {
    const { pubHex, req } = signedProof();
    const spy = mockPubkeyResponse({ public_key_hex: pubHex, key_role: "owner", status: "active" });

    const v = new PhoenixKeyVerifier({ phoenixkeyApiUrl: BASE, network: "preprod", cacheTtlMs: 0 });
    await v.verifyAuthProof(req);
    await v.verifyAuthProof(req);
    expect(spy).toHaveBeenCalledTimes(2);
  });
});

describe("PhoenixKeyVerifier — cửa sổ đệm sau khi xoay khoá (Issue #11)", () => {
  /**
   * Cổng thu hồi chỉ chặn được thứ MÁY CHỦ nói là đã thu hồi. Một mục đệm thì
   * được nạp lúc khoá còn sống, nên nó mang `status: "active"` và đi lọt cổng.
   * Vì thế mọi TTL > 0 đều là một cửa sổ mà khoá người dùng ĐÃ XOAY vẫn verify
   * được — và cửa sổ đó nằm đúng vào lúc nguy hiểm nhất, vì người ta xoay khoá
   * SAU khi bị lộ.
   */
  function twoKeyServer(firstPubHex: string, secondPubHex: string) {
    let call = 0;
    return jest.spyOn(globalThis, "fetch").mockImplementation((async () => {
      call += 1;
      const result =
        call === 1
          ? { public_key_hex: firstPubHex, key_role: "owner", status: "active", revoked_at: null }
          : { public_key_hex: secondPubHex, key_role: "owner", status: "active", revoked_at: null };
      return new Response(JSON.stringify({ code: 1000, message: "ok", result }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as typeof fetch);
  }

  it("mặc định KHÔNG đệm, nên khoá cũ hết verify được ngay sau khi xoay", async () => {
    const stolen = signedProof();
    const replacement = signedProof();
    twoKeyServer(stolen.pubHex, replacement.pubHex);

    const v = new PhoenixKeyVerifier({ phoenixkeyApiUrl: BASE, network: "preprod" });

    // Trước khi xoay: chữ ký của khoá cũ hợp lệ.
    await expect(v.verifyAuthProof(stolen.req)).resolves.toMatchObject({ valid: true });

    // Người dùng xoay khoá. Lượt tra kế tiếp thấy khoá mới, nên chữ ký cũ trượt.
    await expect(v.verifyAuthProof(stolen.req)).resolves.toMatchObject({ valid: false });
  });

  it("đặt cacheTtlMs > 0 là cố ý mở lại cửa sổ đó — ghi lại để không ai đặt nhầm", async () => {
    const stolen = signedProof();
    const replacement = signedProof();
    twoKeyServer(stolen.pubHex, replacement.pubHex);

    const v = new PhoenixKeyVerifier({ phoenixkeyApiUrl: BASE, network: "preprod", cacheTtlMs: 60_000 });

    await expect(v.verifyAuthProof(stolen.req)).resolves.toMatchObject({ valid: true });
    // Vẫn hợp lệ: mục đệm được nạp lúc khoá còn active và chưa hết hạn.
    await expect(v.verifyAuthProof(stolen.req)).resolves.toMatchObject({ valid: true });
  });
});
