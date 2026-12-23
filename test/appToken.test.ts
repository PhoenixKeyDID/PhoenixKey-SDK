import { ed25519 } from "@noble/curves/ed25519";
import { AppTokenVerifier, ed25519JwkThumbprint } from "../src/verifier";
import { PhoenixKeyError } from "../src/types";

const KID = "phoenixkey-ed25519-1";

function base64Url(bytes: Uint8Array | string): string {
  const buf = typeof bytes === "string" ? Buffer.from(bytes, "utf8") : Buffer.from(bytes);
  return buf.toString("base64").replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/** Builds a real Ed25519-signed JWT-shaped app_token using a fresh keypair. */
function makeSignedToken(
  privateKey: Uint8Array,
  opts: {
    header?: Record<string, unknown>;
    payload?: Record<string, unknown>;
    now?: number;
  } = {},
): string {
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const header = { alg: "EdDSA", kid: KID, typ: "JWT", ...opts.header };
  const payload = {
    iss: "https://api.phoenixkey.me",
    sub: "did:phoenix:0:abc123",
    aud: "did:phoenix:svc:orilife",
    iat: now,
    exp: now + 900,
    key_id: "11111111-1111-1111-1111-111111111111",
    key_role: "manager",
    ...opts.payload,
  };
  const headerB64 = base64Url(JSON.stringify(header));
  const payloadB64 = base64Url(JSON.stringify(payload));
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const signature = ed25519.sign(signingInput, privateKey);
  return `${headerB64}.${payloadB64}.${base64Url(signature)}`;
}

function jwksResponse(publicKey: Uint8Array, kid = KID) {
  return {
    keys: [
      {
        kty: "OKP",
        crv: "Ed25519",
        x: base64Url(publicKey),
        use: "sig",
        alg: "EdDSA",
        kid,
      },
    ],
  };
}

function mockFetchOnce(body: unknown, status = 200) {
  return jest.spyOn(globalThis, "fetch").mockImplementation(
    async () =>
      new Response(JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json" },
      }),
  );
}

const AUD = "did:phoenix:svc:orilife";

describe("AppTokenVerifier — verify() only trusts claims after signature check", () => {
  const privateKey = ed25519.utils.randomSecretKey();
  const publicKey = ed25519.getPublicKey(privateKey);

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it("accepts a validly-signed token and returns fail-safe-normalized claims", async () => {
    mockFetchOnce(jwksResponse(publicKey));
    const token = makeSignedToken(privateKey);
    const verifier = new AppTokenVerifier();

    const claims = await verifier.verify(token, AUD);

    expect(claims.sub).toBe("did:phoenix:0:abc123");
    expect(claims.aud).toBe("did:phoenix:svc:orilife");
    expect(claims.key_id).toBe("11111111-1111-1111-1111-111111111111");
    expect(claims.key_role).toBe("manager");
  });

  it("normalizes a missing key_role claim (pre-rollout token) to 'viewer', not 'owner'", async () => {
    mockFetchOnce(jwksResponse(publicKey));
    const token = makeSignedToken(privateKey, {
      payload: { key_role: undefined },
    });
    const verifier = new AppTokenVerifier();

    const claims = await verifier.verify(token, AUD);
    expect(claims.key_role).toBe("viewer");
  });

  it("REJECTS a token whose payload was tampered with after signing — never returns the forged claims", async () => {
    mockFetchOnce(jwksResponse(publicKey));
    const token = makeSignedToken(privateKey, { payload: { key_role: "viewer" } });
    const [headerB64, , sigB64] = token.split(".");

    // Attacker tries to escalate key_role by swapping the payload segment,
    // keeping the original (now-mismatched) signature.
    const forgedPayload = base64Url(
      JSON.stringify({
        iss: "https://api.phoenixkey.me",
        sub: "did:phoenix:0:abc123",
        aud: "did:phoenix:svc:orilife",
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 900,
        key_role: "owner",
      }),
    );
    const forgedToken = `${headerB64}.${forgedPayload}.${sigB64}`;

    const verifier = new AppTokenVerifier();
    await expect(verifier.verify(forgedToken, AUD)).rejects.toMatchObject({
      code: "signature_invalid",
    });
    await expect(verifier.verify(forgedToken, AUD)).rejects.toBeInstanceOf(PhoenixKeyError);
  });

  it("REJECTS a token signed by a different keypair than the one published in JWKS", async () => {
    const otherPrivateKey = ed25519.utils.randomSecretKey();
    mockFetchOnce(jwksResponse(publicKey)); // JWKS publishes the ORIGINAL pubkey
    const tokenFromWrongKey = makeSignedToken(otherPrivateKey);

    const verifier = new AppTokenVerifier();
    await expect(verifier.verify(tokenFromWrongKey, AUD)).rejects.toMatchObject({
      code: "signature_invalid",
    });
  });

  it("REJECTS an expired token even though its signature is valid", async () => {
    mockFetchOnce(jwksResponse(publicKey));
    const longAgo = Math.floor(Date.now() / 1000) - 10_000;
    const token = makeSignedToken(privateKey, {
      now: longAgo,
      payload: { iat: longAgo, exp: longAgo + 900 },
    });

    const verifier = new AppTokenVerifier();
    await expect(verifier.verify(token, AUD)).rejects.toMatchObject({ code: "token_expired" });
  });

  it("REJECTS a token minted for a different aud when expectedAud is given", async () => {
    mockFetchOnce(jwksResponse(publicKey));
    const token = makeSignedToken(privateKey, { payload: { aud: "did:phoenix:svc:other" } });

    const verifier = new AppTokenVerifier();
    await expect(verifier.verify(token, "did:phoenix:svc:orilife")).rejects.toMatchObject({
      code: "aud_mismatch",
    });
  });

  it("REJECTS a malformed token (wrong segment count) before ever hitting the network", async () => {
    const fetchSpy = mockFetchOnce(jwksResponse(publicKey));
    const verifier = new AppTokenVerifier();
    await expect(verifier.verify("not-a-jwt", AUD)).rejects.toMatchObject({
      code: "malformed_token",
    });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("REJECTS an unrecognized kid (no matching JWKS entry)", async () => {
    mockFetchOnce(jwksResponse(publicKey, "some-other-kid"));
    const token = makeSignedToken(privateKey);
    const verifier = new AppTokenVerifier();
    await expect(verifier.verify(token, AUD)).rejects.toMatchObject({
      code: "jwks_key_not_found",
    });
  });

  it("returns the audience that matched when aud is an array", async () => {
    mockFetchOnce(jwksResponse(publicKey));
    const token = makeSignedToken(privateKey, {
      payload: { aud: ["did:phoenix:svc:other", "did:phoenix:svc:orilife"] },
    });
    const verifier = new AppTokenVerifier();
    const claims = await verifier.verify(token, "did:phoenix:svc:orilife");
    expect(claims.aud).toBe("did:phoenix:svc:orilife");
  });

  it("reports an undecodable signature segment as malformed_token, not a raw DOMException", async () => {
    const fetchSpy = mockFetchOnce(jwksResponse(publicKey));
    const [h, p] = makeSignedToken(privateKey).split(".");
    const verifier = new AppTokenVerifier();
    const err = await verifier.verify(`${h}.${p}.!!!`, "did:phoenix:svc:orilife").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PhoenixKeyError);
    expect(err).toMatchObject({ code: "malformed_token", status: 0 });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it.each([
    ["whitespace", (s: string) => `${s.slice(0, 10)} ${s.slice(10)}`],
    ["padding", (s: string) => `${s}==`],
  ])("REJECTS a valid signature respelled with %s", async (_name, respell) => {
    mockFetchOnce(jwksResponse(publicKey));
    const [h, p, sig] = makeSignedToken(privateKey).split(".");
    const verifier = new AppTokenVerifier();
    await expect(verifier.verify(`${h}.${p}.${respell(sig)}`, AUD)).rejects.toMatchObject({
      code: "malformed_token",
    });
  });

  it("REJECTS a JWK whose x is not 32 bytes as a bad key, not a bad signature", async () => {
    mockFetchOnce(jwksResponse(publicKey.slice(0, 31)));
    await expect(new AppTokenVerifier().verify(makeSignedToken(privateKey), AUD)).rejects.toMatchObject({
      code: "jwks_key_not_found",
    });
  });

  it.each([
    ["without pins", () => new AppTokenVerifier()],
    ["with pins configured", () => new AppTokenVerifier({ pinnedJwkThumbprints: [ed25519JwkThumbprint(jwksResponse(publicKey).keys[0])] })],
  ])("reports a runtime without base64 as such, not as a bad token (%s)", async (_name, make) => {
    mockFetchOnce(jwksResponse(publicKey));
    const token = makeSignedToken(privateKey);
    const verifier = make();
    const g = globalThis as Record<string, unknown>;
    const saved = { atob: g.atob, btoa: g.btoa, Buffer: g.Buffer };
    let error: unknown;
    try {
      Object.assign(g, { atob: undefined, btoa: undefined, Buffer: undefined });
      error = await verifier.verify(token, AUD).catch((e: unknown) => e);
    } finally {
      Object.assign(g, saved);
    }
    expect(error).toBeInstanceOf(PhoenixKeyError);
    expect(error).toMatchObject({ code: "base64_unavailable" });
  });

  it.each([
    ["without pins", false],
    ["with pins configured", true],
  ])("reports base64 disappearing after the header was decoded (%s)", async (_name, pinnedMode) => {
    const token = makeSignedToken(privateKey);
    const jwks = jwksResponse(publicKey);
    const verifier = new AppTokenVerifier(
      pinnedMode ? { pinnedJwkThumbprints: [ed25519JwkThumbprint(jwks.keys[0])] } : {},
    );
    const g = globalThis as Record<string, unknown>;
    const saved = { atob: g.atob, btoa: g.btoa, Buffer: g.Buffer };
    jest.spyOn(globalThis, "fetch").mockImplementation(async () => {
      Object.assign(g, { atob: undefined, btoa: undefined, Buffer: undefined });
      return { ok: true, status: 200, json: async () => jwks } as unknown as Response;
    });
    let error: unknown;
    try {
      error = await verifier.verify(token, AUD).catch((e: unknown) => e);
    } finally {
      Object.assign(g, saved);
    }
    expect(error).toMatchObject({ code: "base64_unavailable" });
  });

  it("reports a null header as malformed_token, before any fetch", async () => {
    const fetchSpy = mockFetchOnce(jwksResponse(publicKey));
    const [, p, s] = makeSignedToken(privateKey).split(".");
    const err = await new AppTokenVerifier().verify(`${base64Url("null")}.${p}.${s}`, AUD).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PhoenixKeyError);
    expect(err).toMatchObject({ code: "malformed_token", status: 0 });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("reports missing btoa from ed25519JwkThumbprint even when atob exists", () => {
    const jwk = jwksResponse(publicKey).keys[0];
    const g = globalThis as Record<string, unknown>;
    const saved = { btoa: g.btoa, Buffer: g.Buffer };
    let error: unknown;
    try {
      Object.assign(g, { btoa: undefined, Buffer: undefined });
      ed25519JwkThumbprint(jwk);
    } catch (e) {
      error = e;
    } finally {
      Object.assign(g, saved);
    }
    expect(error).toMatchObject({ code: "base64_unavailable", message: expect.stringContaining("btoa") });
  });

  // ── Gate 3: the audience check cannot be skipped by forgetting an argument.
  // Every test above had to be edited to pass AUD when this gate landed — the
  // old signature let twelve of this repo's own tests run with the gate off
  // without a single warning, which is exactly how an integrator gets there. ──
  it("REJECTS a call that omits expectedAud — before any network or parsing work", async () => {
    const fetchSpy = mockFetchOnce(jwksResponse(publicKey));
    const verifier = new AppTokenVerifier();
    // @ts-expect-error — the point of this test is the JavaScript caller who
    // has no compiler telling them the argument is required.
    await expect(verifier.verify(makeSignedToken(privateKey))).rejects.toMatchObject({
      code: "expected_aud_required",
    });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("REJECTS an empty-string expectedAud — an empty config value is not a pass", async () => {
    const verifier = new AppTokenVerifier();
    await expect(verifier.verify(makeSignedToken(privateKey), "")).rejects.toMatchObject({
      code: "expected_aud_required",
    });
  });

  it("verifyWithoutAudience() accepts a token minted for ANY aud — the deliberate opt-out works", async () => {
    mockFetchOnce(jwksResponse(publicKey));
    const token = makeSignedToken(privateKey, {
      payload: { aud: "did:phoenix:svc:somebody-else" },
    });
    const claims = await new AppTokenVerifier().verifyWithoutAudience(token);
    expect(claims.aud).toBe("did:phoenix:svc:somebody-else");
  });

  it("REJECTS a token whose header carries no kid — no falling back to keys[0]", async () => {
    mockFetchOnce(jwksResponse(publicKey));
    const token = makeSignedToken(privateKey, { header: { kid: undefined } });
    await expect(new AppTokenVerifier().verify(token, AUD)).rejects.toMatchObject({
      code: "jwks_key_not_found",
    });
  });

  it("caches JWKS across calls (does not re-fetch within TTL)", async () => {
    const fetchSpy = mockFetchOnce(jwksResponse(publicKey));
    const verifier = new AppTokenVerifier();
    await verifier.verify(makeSignedToken(privateKey), AUD);
    await verifier.verify(makeSignedToken(privateKey), AUD);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });
});
