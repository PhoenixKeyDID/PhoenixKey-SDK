import { readFileSync } from "fs";
import { join } from "path";
import { ed25519 } from "@noble/curves/ed25519";
import { AppTokenVerifier } from "../src/verifier";
import { PhoenixKeyError } from "../src/types";

// Replays the shared app_token vectors against `src/`, so `npm test` alone notices
// a changed outcome; CI also regenerates the file and compares it byte for byte.

interface AppTokenCase {
  name: string;
  now: number;
  token: string;
  mode: string;
  expected_aud: string | null;
  // `unknown`: the vectors also carry invalid lists (a bare string, `[123]`).
  pinned_thumbprints: unknown;
  warnings_emitted: number;
  jwks_response: { status: number; body: string };
  exchanges: { url: string }[];
  expected:
    | { ok: true; claims: Record<string, unknown> }
    | { ok: false; error: { name: string; code: string; status: number } };
}

const vectors = JSON.parse(
  readFileSync(join(__dirname, "../python/tests/vectors/vectors.json"), "utf8"),
) as { meta: { api_url: string }; app_token: AppTokenCase[] };

describe("AppTokenVerifier — shared vectors", () => {
  afterEach(() => jest.restoreAllMocks());

  it("has cases to replay", () => {
    // A floor, not the exact count: `it.each` over a file that lost cases would
    // still be green. 100 was the exact count when this replay was written; adding
    // cases does not touch it, and lowering it means cases were removed on purpose.
    expect(vectors.app_token.length).toBeGreaterThanOrEqual(100);
  });

  it.each(vectors.app_token.map((c) => [c.name, c] as const))("%s", async (_name, c) => {
    jest.spyOn(Date, "now").mockReturnValue(c.now * 1000);
    const urls: string[] = [];
    jest.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      urls.push(String(input));
      // Same header as the scripted `fetch` in generate.cjs.
      return new Response(c.jwks_response.body, {
        status: c.jwks_response.status,
        headers: { "Content-Type": "application/json" },
      });
    });
    const warnings: string[] = [];

    let outcome: unknown;
    try {
      const verifier = new AppTokenVerifier({
        phoenixkeyApiUrl: vectors.meta.api_url,
        onWarning: (m) => warnings.push(m),
        ...(c.pinned_thumbprints === null ? {} : { pinnedJwkThumbprints: c.pinned_thumbprints as string[] }),
      });
      const claims =
        c.mode === "verify"
          ? await verifier.verify(c.token, c.expected_aud as string)
          : await verifier.verifyWithoutAudience(c.token);
      outcome = { ok: true, claims: JSON.parse(JSON.stringify(claims)) };
    } catch (e) {
      const err = e as PhoenixKeyError;
      outcome = { ok: false, error: { name: err.name, code: err.code ?? null, status: err.status ?? null } };
    }

    expect(outcome).toEqual(c.expected);
    expect(urls).toEqual(c.exchanges.map((x) => x.url));
    expect(warnings).toHaveLength(c.warnings_emitted);
  });

  // A cross-app token must never read as a sign-in: a `gid` that is not a
  // non-empty string fails the token, it is not dropped to `undefined`. Same for
  // `jti`, which relying parties use to refuse a replay. Pins the vectors, not only `src/`.
  it.each([
    "gid_number_is_rejected",
    "gid_object_is_rejected",
    "gid_array_is_rejected",
    "gid_null_is_rejected",
    "gid_empty_string_is_rejected",
    "jti_number_is_rejected",
    "jti_object_is_rejected",
    "jti_array_is_rejected",
    "jti_null_is_rejected",
    "jti_empty_string_is_rejected",
  ])(
    "%s is a malformed_token vector",
    (name) => {
      const c = vectors.app_token.find((x) => x.name === name);
      expect(c?.expected).toEqual({ ok: false, error: { name: "PhoenixKeyError", code: "malformed_token", status: 0 } });
    },
  );

  // Strict Ed25519. Each of these passes `ed25519.verify` with the library default,
  // so a verifier that drops the strict options would accept it.
  const libraryDefaultAccepts = (c: AppTokenCase): boolean => {
    const [h, p, s] = c.token.split(".");
    const { x } = (JSON.parse(c.jwks_response.body) as { keys: { x: string }[] }).keys[0];
    const bytes = (b64url: string) => new Uint8Array(Buffer.from(b64url, "base64url"));
    return ed25519.verify(bytes(s), new Uint8Array(Buffer.from(`${h}.${p}`)), bytes(x));
  };

  it.each([
    ...Array.from({ length: 8 }, (_, i) => `ed25519_small_order_key_${i}`),
    "ed25519_non_canonical_key_y_plus_p",
    "ed25519_non_canonical_key_sign_of_zero",
    "ed25519_non_canonical_r",
    "ed25519_r_with_torsion_needs_cofactor",
  ])("%s is refused, though the library default accepts it", (name) => {
    const c = vectors.app_token.find((x) => x.name === name)!;
    expect(libraryDefaultAccepts(c)).toBe(true);
    expect(c.expected).toEqual({ ok: false, error: { name: "PhoenixKeyError", code: "signature_invalid", status: 0 } });
  });

  it("ed25519_plain_r_ok is accepted: the same construction with nothing wrong in it", () => {
    expect(vectors.app_token.find((x) => x.name === "ed25519_plain_r_ok")?.expected.ok).toBe(true);
  });
});
