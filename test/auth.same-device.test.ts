import { AuthModule } from "../src/auth";
import { takeSameDeviceCompletion } from "../src/sameDevice";

/**
 * Same-device sign-in: the server hands tokens out only at `complete`, against the
 * browser's cookie, the `temp_token` kept by the page, and the 6-digit code.
 */

const BASE = "https://api.example.test/api/v1";
const SID = "0198-session";
const KEY = `phoenix_same_device:shop:${SID}`;
const INIT = {
  session_id: SID,
  challenge: "aa",
  expires_at: 1,
  temp_token: "temp-1",
  domain: "served.example",
  delivery: "same_device",
};
const APPROVED = { session_id: SID, status: "approved", app_token: "app-1", user_did: "did:phoenix:u" };

type Call = { url: string; init: RequestInit };
let calls: Call[];
let replies: { status?: number; code?: number; result?: unknown }[];
let items: Map<string, string>;

beforeEach(() => {
  calls = [];
  replies = [];
  items = new Map();
  const g = globalThis as Record<string, unknown>;
  g.localStorage = {
    get length() {
      return items.size;
    },
    key: (i: number) => [...items.keys()][i] ?? null,
    getItem: (k: string) => items.get(k) ?? null,
    setItem: (k: string, v: string) => void items.set(k, v),
    removeItem: (k: string) => void items.delete(k),
  };
  g.window = globalThis;
  jest.spyOn(globalThis, "fetch").mockImplementation((async (url: string, init: RequestInit) => {
    calls.push({ url: String(url), init });
    const r = replies.shift();
    if (!r) throw new Error(`unexpected request ${url}`);
    return new Response(JSON.stringify({ code: r.code ?? 1000, message: "m", result: r.result }), {
      status: r.status ?? 200,
      headers: { "Content-Type": "application/json" },
    });
  }) as unknown as typeof fetch);
});

afterEach(() => {
  jest.restoreAllMocks();
  const g = globalThis as Record<string, unknown>;
  for (const k of ["window", "localStorage", "location", "history"]) delete g[k];
});

const auth = (appId = "shop") => new AuthModule(BASE, BASE, "config.example", () => null, appId);
const start = async () => {
  replies.push({ result: INIT });
  return auth().startSameDevice({ scheme: "phoenixkey", context: "/orders?a=1" });
};
const finish = (code = "042137") => auth().completeSameDevice({ sid: SID, code });

describe("startSameDevice", () => {
  it("asks for same_device and links to the app with the domain the server vouched for", async () => {
    const { appLink } = await start();
    expect(JSON.parse(String(calls[0].init.body))).toEqual({ delivery: "same_device" });
    expect(calls[0].init.credentials).toBe("include");
    const [head, qr] = appLink.split("?qr=");
    expect(head).toBe("phoenixkey://web-login");
    const payload = JSON.parse(Buffer.from(decodeURIComponent(qr), "base64url").toString());
    expect(payload).toEqual({ v: 1, sid: SID, ch: "aa", dom: "served.example", exp: 1 });
  });

  it("refuses a session the server did not mark same_device, and keeps nothing", async () => {
    replies.push({ result: { ...INIT, delivery: undefined } });
    await expect(auth().startSameDevice({ scheme: "phoenixkey" })).rejects.toMatchObject({
      code: "same_device_unsupported",
    });
    expect(items.size).toBe(0);
  });

  it("names an older server that rejects the field", async () => {
    replies.push({ status: 400, code: 1418 });
    await expect(auth().startSameDevice({ scheme: "phoenixkey" })).rejects.toMatchObject({
      code: "same_device_unsupported",
      rawCode: 1418,
    });
  });

  it.each([
    "phoenixkey://", "java script", "",
    "javascript", "JavaScript", "data", "http", "HTTPS", "file", "blob", "vbscript", "About",
  ])("rejects scheme %j before opening a session", async (scheme) => {
    await expect(auth().startSameDevice({ scheme })).rejects.toThrow("invalid scheme");
    expect(calls).toHaveLength(0);
    expect(items.size).toBe(0);
  });

  it.each([
    // `window` riêng, không gắn hàm đọc lên `globalThis`: trên Node 26, trong môi trường kiểm của jest, hàm đọc
    // ném lỗi gắn cho `localStorage` ở đó không ném, nên ca này ra nhầm `same_device_browser_only`.
    ["cannot be read", () => {
      (globalThis as Record<string, unknown>).window = {
        get localStorage() { throw new Error("SecurityError"); },
      };
    }, "same_device_storage_unavailable"],
    ["cannot be written", () => {
      localStorage.setItem = () => { throw new Error("QuotaExceededError"); };
    }, "same_device_storage_unavailable"],
    ["is missing", () => { delete (globalThis as Record<string, unknown>).localStorage; }, "same_device_browser_only"],
  ])("opens no session when localStorage %s", async (_name, breakStorage, code) => {
    breakStorage();
    await expect(auth().startSameDevice({ scheme: "phoenixkey" })).rejects.toMatchObject({ code });
    expect(calls).toHaveLength(0);
    expect(auth().getPendingSameDeviceSid()).toBeNull();
  });

  it.each([undefined, null, ""])("refuses a session whose domain is %j, and keeps nothing", async (domain) => {
    replies.push({ result: { ...INIT, domain } });
    await expect(auth().startSameDevice({ scheme: "phoenixkey" })).rejects.toMatchObject({
      code: "same_device_domain_missing",
    });
    expect(items.size).toBe(0);
  });

  it("does not blame sign_intent when an older server rejects delivery \"qr\"", async () => {
    replies.push({ status: 400, code: 1418 });
    await expect(auth().initSession({ delivery: "qr" })).rejects.toMatchObject({
      code: "session_delivery_unsupported",
      rawCode: 1418,
    });
  });

  it("keeps the server's refusal of a delivery it does know", async () => {
    replies.push({ status: 400, code: 1450 });
    await expect(auth().initSession({ delivery: "same_device" })).rejects.toMatchObject({
      code: "session_delivery_invalid",
    });
  });

  it("needs no domain for a session that is not same_device", async () => {
    replies.push({ result: { ...INIT, delivery: "qr", domain: null } });
    await expect(auth().initSession({ delivery: "qr" })).resolves.toMatchObject({ session_id: SID });
  });

  it("leaves the plain init request without a body", async () => {
    replies.push({ result: { ...INIT, delivery: undefined } });
    await auth().initSession();
    expect(calls[0].init.body).toBeUndefined();
  });

  it("clears abandoned entries of the same app only", async () => {
    const old = JSON.stringify({ tempToken: "t", context: "", storedAt: Date.now() - 25 * 3600_000 });
    items.set("phoenix_same_device:shop:old", old);
    items.set("phoenix_same_device:shop:broken", "{");
    items.set("phoenix_same_device:other:old", old);
    await start();
    expect([...items.keys()].sort()).toEqual(["phoenix_same_device:other:old", KEY]);
  });
});

describe("completeSameDevice", () => {
  it("trades the code for tokens once and forgets the temp token", async () => {
    await start();
    replies.push({ result: APPROVED });
    await expect(finish()).resolves.toEqual({ ...APPROVED, context: "/orders?a=1" });
    const { url, init } = calls[1];
    expect(url).toBe(`${BASE}/auth/session/${SID}/complete`);
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("include");
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer temp-1");
    expect(JSON.parse(String(init.body))).toEqual({ completion_code: "042137" });
    expect(items.size).toBe(0);
  });

  it("reports a session whose tokens were already handed out", async () => {
    await start();
    replies.push({ result: { session_id: SID, status: "consumed" } });
    await expect(finish()).resolves.toMatchObject({ status: "consumed" });
  });

  it.each(["12345", "1234567", "12a456", " 42137", "042137\n", "٠٤٢١٣٧"])(
    "does not spend an attempt on %j",
    async (code) => {
      await start();
      await expect(finish(code)).rejects.toMatchObject({ code: "completion_code_malformed" });
      expect(calls).toHaveLength(1);
      expect(items.has(KEY)).toBe(true);
    },
  );

  it.each([
    [1452, 403, "completion_code_invalid", true],
    [1453, 403, "completion_attempts_exceeded", false],
    [1454, 410, "completion_code_expired", false],
    [1451, 409, "completion_not_available", true],
    [1318, 403, "service_did_missing", false],
  ])("error %i: named, and the temp token is kept only while a retry can work", async (rawCode, status, code, kept) => {
    await start();
    replies.push({ status, code: rawCode });
    await expect(finish()).rejects.toMatchObject({ code, rawCode });
    expect(items.has(KEY)).toBe(kept);
  });

  it("resends the code once when 1301 came from an approval still being written", async () => {
    await start();
    replies.push(
      { status: 404, code: 1301 },
      { result: { session_id: SID, status: "awaiting_completion" } },
      { result: APPROVED },
    );
    await expect(finish()).resolves.toMatchObject({ status: "approved" });
    expect(calls.map((c) => c.url.split("/").pop())).toEqual(["init", "complete", "status", "complete"]);
  });

  it("does not resend when the session is really gone", async () => {
    await start();
    replies.push({ status: 404, code: 1301 }, { result: { session_id: SID, status: "expired" } });
    await expect(finish()).rejects.toMatchObject({ code: "session_not_found" });
    expect(calls).toHaveLength(3);
    expect(items.has(KEY)).toBe(false);
  });

  it("keeps the temp token when the follow-up question after 1301 fails for another reason", async () => {
    await start();
    replies.push({ status: 404, code: 1301 }, { status: 500, code: 9999 });
    await expect(finish()).rejects.toMatchObject({ code: "internal_error" });
    expect(items.has(KEY)).toBe(true);
  });

  it.each([
    { ...APPROVED, session_id: "another" },
    { ...APPROVED, app_token: undefined },
    { ...APPROVED, user_did: undefined },
    { ...APPROVED, session_token: "both" },
    { session_id: SID, status: "pending" },
    undefined,
  ])("refuses a response that is not this sign-in: %j", async (result) => {
    await start();
    replies.push({ result });
    await expect(finish()).rejects.toMatchObject({ code: "invalid_completion_response" });
  });

  it("makes no request from a browser or app that did not start the sign-in", async () => {
    await start();
    const wanted = { code: "same_device_not_started_here" };
    await expect(auth("other").completeSameDevice({ sid: SID, code: "042137" })).rejects.toMatchObject(wanted);
    items.clear();
    await expect(finish()).rejects.toMatchObject(wanted);
    expect(calls).toHaveLength(1);
  });

  it.each([
    [-24 * 3600_000 - 1000, false],
    [-23 * 3600_000, true],
    [4 * 60_000, true],
    [6 * 60_000, false],
  ])("entry stored %i ms from now: usable %s", async (offset, usable) => {
    items.set(KEY, JSON.stringify({ tempToken: "t", context: "", storedAt: Date.now() + offset }));
    replies.push({ result: APPROVED });
    await finish().catch(() => {});
    expect(calls).toHaveLength(usable ? 1 : 0);
  });
});

describe("getPendingSameDeviceSid", () => {
  const jwt = (claims: object) => `h.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.s`;
  // Server clock far from this machine's: only the lifetime may count.
  const token = jwt({ iat: 1000, exp: 1420 });
  const begin = async (sid = SID, temp = token) => {
    replies.push({ result: { ...INIT, session_id: sid, temp_token: temp } });
    await auth().startSameDevice({ scheme: "phoenixkey" });
  };
  const later = (ms: number) => {
    const now = Date.now();
    jest.spyOn(Date, "now").mockReturnValue(now + ms);
  };

  it("gives a reloaded page the session it can still finish, and nothing else", async () => {
    expect(auth().getPendingSameDeviceSid()).toBeNull();
    await begin();
    const sid = auth().getPendingSameDeviceSid();
    expect(sid).toBe(SID);
    expect(auth("other").getPendingSameDeviceSid()).toBeNull();
    replies.push({ result: APPROVED });
    await auth().completeSameDevice({ sid: sid!, code: "042137" });
    expect(auth().getPendingSameDeviceSid()).toBeNull();
  });

  it.each([
    [419_000, SID],
    [420_000, null],
  ])("%i ms after a start whose token lives 420 s: %j", async (ms, expected) => {
    await begin();
    later(ms);
    expect(auth().getPendingSameDeviceSid()).toBe(expected);
  });

  it("falls back to the clean-up age when the token's lifetime cannot be read", async () => {
    await begin(SID, "opaque");
    later(3600_000);
    expect(auth().getPendingSameDeviceSid()).toBe(SID);
    later(24 * 3600_000);
    expect(auth().getPendingSameDeviceSid()).toBeNull();
  });

  it("returns the most recent of several", async () => {
    await begin("first");
    later(1000);
    await begin("second");
    expect(auth().getPendingSameDeviceSid()).toBe("second");
  });
});

describe("takeSameDeviceCompletion", () => {
  const visit = (hash: string) => {
    const replaceState = jest.fn();
    Object.assign(globalThis, {
      location: { hash, pathname: "/login/complete", search: "?x=1" },
      history: { replaceState },
    });
    return { result: takeSameDeviceCompletion(), replaceState };
  };

  it("reads the code and removes it from the address bar", () => {
    const { result, replaceState } = visit("#sid=s1&code=042137");
    expect(result).toEqual({ sid: "s1", code: "042137" });
    expect(replaceState).toHaveBeenCalledWith(null, "", "/login/complete?x=1");
  });

  it.each(["#sid=s1&code=12345", "#code=042137", "#sid=s1"])("removes %s but does not use it", (hash) => {
    const { result, replaceState } = visit(hash);
    expect(result).toBeNull();
    expect(replaceState).toHaveBeenCalledTimes(1);
  });

  it.each(["", "#/orders/5", "#section-2", "#/orders?code=042137", "#tab=code"])("leaves the page's own fragment %j alone", (hash) => {
    const { result, replaceState } = visit(hash);
    expect(result).toBeNull();
    expect(replaceState).not.toHaveBeenCalled();
  });
});
