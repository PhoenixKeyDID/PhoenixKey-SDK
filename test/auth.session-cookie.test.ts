import { AuthModule } from "../src/auth";
import { ResilientSSE } from "../src/sse";

/**
 * The server binds a browser-made session to a cookie set by `init`. The API is on
 * another origin, so the browser stores and returns that cookie only when the
 * request asks for credentials; otherwise `status` and `stream` answer 403 / 1416.
 */

const BASE = "https://api.example.test/api/v1";
const calls: { url: string; credentials?: RequestCredentials }[] = [];

beforeEach(() => {
  calls.length = 0;
  jest.spyOn(console, "warn").mockImplementation(() => {});
  jest.spyOn(globalThis, "fetch").mockImplementation((async (url: string, init?: RequestInit) => {
    calls.push({ url: String(url), credentials: init?.credentials });
    return String(url).endsWith("/stream")
      ? new Response("{}", { status: 403 })
      : new Response(JSON.stringify({ code: 1000, message: "ok", result: {} }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
  }) as unknown as typeof fetch);
});

afterEach(() => {
  jest.restoreAllMocks();
  delete (globalThis as { window?: unknown }).window;
  delete (globalThis as { document?: unknown }).document;
});

function stubBrowser() {
  Object.assign(globalThis, {
    window: globalThis,
    document: { hidden: false, addEventListener() {}, removeEventListener() {} },
  });
}

it("sends the binding cookie on init, status and stream", async () => {
  stubBrowser();
  const auth = new AuthModule(BASE, BASE, "example.test", () => null);
  await auth.initSession();
  await auth.getStatus("s", "t");
  await auth.openStream("s", "t", { onMessage() {} }).connect();
  expect(calls).toEqual([
    { url: `${BASE}/auth/session/init`, credentials: "include" },
    { url: `${BASE}/auth/session/s/status`, credentials: "include" },
    { url: `${BASE}/auth/session/s/stream`, credentials: "include" },
  ]);
});

it("keeps the cookie on the login stream when the caller overrides stream options", async () => {
  stubBrowser();
  const auth = new AuthModule(BASE, BASE, "example.test", () => null);
  await auth.openStream("s", "t", { onMessage() {} }, { credentials: "omit" }).connect();
  expect(calls).toEqual([{ url: `${BASE}/auth/session/s/stream`, credentials: "include" }]);
});

it("does not ask for credentials unless told to", async () => {
  stubBrowser();
  await new ResilientSSE({ url: "/other/stream", sseBaseUrl: BASE }, { onMessage() {} }).connect();
  expect(calls).toEqual([{ url: `${BASE}/other/stream`, credentials: undefined }]);
});

it.each([
  [1416, "session_browser_binding_missing"],
  [1417, "session_browser_binding_mismatch"],
])("names error %i so callers can tell it from other 403s", async (rawCode, code) => {
  jest.spyOn(globalThis, "fetch").mockImplementation((async () =>
    new Response(JSON.stringify({ code: rawCode, message: "binding" }), {
      status: 403,
      headers: { "Content-Type": "application/json" },
    })) as unknown as typeof fetch);
  const auth = new AuthModule(BASE, BASE, "example.test", () => null);
  await expect(auth.getStatus("s", "t")).rejects.toMatchObject({ code, rawCode, status: 403 });
});
