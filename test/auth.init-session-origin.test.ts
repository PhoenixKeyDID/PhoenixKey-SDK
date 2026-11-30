import { AuthModule } from "../src/auth";

/**
 * Server (PhoenixKey-Database #835): a session created WITHOUT an `Origin`
 * header can only be approved for the self-issued app label; any other domain
 * answers 1316 SESSION_DOMAIN_MISMATCH. A Node integration therefore has to be
 * able to send `Origin` on `POST /auth/session/init`.
 */

const BASE = "https://api.example.test/api/v1";
const INIT = {
  session_id: "s1",
  challenge: "ab".repeat(16),
  temp_token: "t",
  expires_at: 1,
};

type Recorded = { url: string; method: string; headers: Headers };
const recorded: Recorded[] = [];

function mockOk() {
  recorded.length = 0;
  return jest.spyOn(globalThis, "fetch").mockImplementation((async (
    url: string,
    init?: RequestInit,
  ) => {
    recorded.push({
      url: String(url),
      method: init?.method ?? "GET",
      headers: new Headers(init?.headers),
    });
    return new Response(JSON.stringify({ code: 1000, message: "ok", result: INIT }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }) as unknown as typeof fetch);
}

function makeAuth() {
  return new AuthModule(BASE, BASE, "orilife.com", () => null);
}

afterEach(() => {
  jest.restoreAllMocks();
  delete (globalThis as { window?: unknown }).window;
});

describe("AuthModule.initSession — Origin header", () => {
  it("(a) sends Origin when opts.origin is given", async () => {
    const spy = mockOk();
    await makeAuth().initSession({ origin: "https://orilife.com" });
    expect(spy).toHaveBeenCalledTimes(1);
    expect(recorded[0].url).toBe(`${BASE}/auth/session/init`);
    expect(recorded[0].method).toBe("POST");
    expect(recorded[0].headers.get("Origin")).toBe("https://orilife.com");
  });

  it("(a2) accepts an explicit port", async () => {
    mockOk();
    await makeAuth().initSession({ origin: "https://orilife.com:8443" });
    expect(recorded[0].headers.get("Origin")).toBe("https://orilife.com:8443");
  });

  it("(b) sends no Origin header when opts.origin is absent", async () => {
    mockOk();
    await makeAuth().initSession();
    expect(recorded[0].headers.has("Origin")).toBe(false);
    mockOk();
    await makeAuth().initSession({});
    expect(recorded[0].headers.has("Origin")).toBe(false);
  });

  it.each([
    "orilife.com",
    "https://orilife.com/",
    "https://orilife.com/login",
    "https://orilife.com?x=1",
    "https://orilife.com#x",
    "https://user@orilife.com",
    "ftp://orilife.com",
    "",
    "https://",
  ])("(c) throws on malformed origin %p and never calls the network", async (bad) => {
    const spy = mockOk();
    await expect(makeAuth().initSession({ origin: bad })).rejects.toThrow(/origin must be/);
    expect(spy).not.toHaveBeenCalled();
  });

  it("(d) in a browser (window defined) validates but does not set Origin", async () => {
    (globalThis as { window?: unknown }).window = {};
    mockOk();
    await makeAuth().initSession({ origin: "https://orilife.com" });
    expect(recorded[0].headers.has("Origin")).toBe(false);
    await expect(makeAuth().initSession({ origin: "nope" })).rejects.toThrow(/origin must be/);
  });
});
