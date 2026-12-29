/**
 * PhoenixKey SDK — Auth Module
 *
 * QR-pairing login flow (INTEGRATION.md + API.md §2):
 *
 * 1. `initSession()`      — POST /auth/session/init → {session_id, challenge, temp_token, expires_at}
 * 2. `buildQrPayload()`   — encode QR JSON theo spec §6.3 (base64url)
 * 3. `openStream()`       — SSE stream với temp_token (primary)
 * 4. `getStatus()`        — GET /auth/session/{id}/status (fallback)
 * 5. `pushLinkedDevice()` — POST /auth/session/push (skip QR khi đã linked device)
 *
 * Trang và ứng dụng ở cùng một điện thoại: `startSameDevice()` rồi `completeSameDevice()`.
 *
 * Và một bước RIÊNG, sau khi đã đăng nhập:
 *
 * 6. `exchange()`         — POST /auth/token/exchange: đổi thẻ phiên rộng lấy
 *                           thẻ app hẹp cho một app đích.
 *
 * Spec §15.1 (SSE), §15.2 (replay protection)
 */

import { createFetcher, FetchOptions } from "./fetcher";
import { ResilientSSE, SseOptions } from "./sse";
import {
  assertAppScheme,
  assertStorageWritable,
  buildAppLoginLink,
  COMPLETION_CODE_PATTERN,
  forgetPending,
  latestPendingId,
  readPending,
  rememberPending,
  SameDeviceCompletion,
} from "./sameDevice";
import {
  LoginSessionInit,
  LoginSessionStatus,
  PhoenixKeyError,
  QrPayload,
  SessionCompletion,
  SessionDelivery,
  SseHandlers,
  LinkedDevice,
  TokenExchangeParams,
  TokenExchangeResponse,
  TokenExchangeResult,
} from "./types";

/** base64url encode (browser + Node fallback). */
function base64UrlEncode(input: string): string {
  let b64: string;
  if (typeof btoa === "function") {
    b64 = btoa(input);
  } else {
    // Node fallback — globalThis.Buffer (avoid hard @types/node dep)
    const NodeBuffer = (globalThis as { Buffer?: { from(s: string, enc: string): { toString(enc: string): string } } }).Buffer;
    if (!NodeBuffer) {
      throw new Error("base64UrlEncode: no btoa or Buffer available");
    }
    b64 = NodeBuffer.from(input, "utf8").toString("base64");
  }
  return b64.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/**
 * `Origin` hợp lệ: `http(s)://host[:port]`, không userinfo/path/query/fragment.
 * `new URL(x).origin` phải bằng đúng chuỗi vào (không chuẩn hoá âm thầm,
 * không dấu `/` cuối).
 */
function assertOrigin(origin: string): void {
  let ok = false;
  if (typeof origin === "string" && /^https?:\/\/[^/?#@\s]+$/.test(origin)) {
    try {
      ok = new URL(origin).origin === origin;
    } catch {
      ok = false;
    }
  }
  if (!ok) {
    throw new Error(
      `initSession: origin must be https://host[:port] with no path, got ${JSON.stringify(origin)}`,
    );
  }
}

export class AuthModule {
  private readonly fetch: ReturnType<typeof createFetcher>;
  private readonly sseBaseUrl: string;
  private readonly domain: string;

  constructor(
    baseUrl: string,
    sseBaseUrl: string,
    domain: string,
    private readonly _getLinkedDevice: () => LinkedDevice | null,
    private readonly appId?: string,
  ) {
    this.fetch = createFetcher(baseUrl);
    this.sseBaseUrl = sseBaseUrl;
    this.domain = domain;
  }

  /**
   * Step 1 — Bootstrap a login session.
   *
   * Backend tạo session_id (UUIDv7) + challenge 32B hex + temp_token JWT (5min)
   * và lưu vào Redis với status=pending.
   *
   * **Origin và miền trong QR.** Máy chủ ràng buộc phiên với header `Origin`
   * của lần gọi init:
   * - Có `Origin` là miền đã đăng ký ⟹ máy chủ chứng thực miền đó, và lúc
   *   approve `domain` (trường `dom` trong QR) PHẢI khớp nó.
   * - KHÔNG có `Origin` ⟹ chỉ app tự cấp (`app.phoenixkey.self`) duyệt được;
   *   mọi `domain` khác bị từ chối với mã 1316 `SESSION_DOMAIN_MISMATCH`.
   *
   * Vì vậy tích hợp phía máy chủ Node (không có trình duyệt tự gắn Origin)
   * phải truyền `opts.origin` = miền khớp `config.domain` dùng làm `dom` trong
   * {@link buildQrPayload}.
   *
   * `opts.origin` dành cho Node/server. Trình duyệt tự gửi `Origin` và cấm
   * script đặt header này, nên khi chạy trong trình duyệt (`window` tồn tại)
   * tuỳ chọn vẫn được kiểm dạng nhưng KHÔNG được gửi đi.
   *
   * Giới hạn trên Node: phiên có `Origin` bị ràng với cookie `pk_session_binding`
   * trả ở `init`, mà `fetch` của Node không giữ cookie, nên {@link getStatus} và
   * {@link openStream} sau đó nhận 403 mã 1416. Máy chủ Node cần tự gọi ba đường
   * này và chuyển cookie từ lời đáp `init` sang `status`/`stream`, hoặc để trang
   * trong trình duyệt gọi `AuthModule`.
   *
   * @param opts.origin  `https://host[:port]`, không path/query/fragment
   *                     (`http://` chỉ nên dùng cho localhost khi phát triển).
   * @param opts.delivery `"same_device"` khi trang và ứng dụng ở cùng một máy. Thường dùng
   *                     {@link startSameDevice} thay vì tự truyền. Chỉ gọi được từ trình duyệt.
   * @throws Error khi `origin` sai dạng (không đi mạng).
   * @throws PhoenixKeyError khi máy chủ chưa biết trường `delivery`: `same_device_unsupported` cho
   *   `"same_device"`, `session_delivery_unsupported` cho giá trị khác. `same_device_domain_missing` khi phiên
   *   `same_device` không kèm miền máy chủ chứng thực.
   *
   * @example
   * ```ts
   * // Trình duyệt: trình duyệt tự gắn Origin
   * const init = await client.auth.initSession();
   *
   * // Node/server: tự khai Origin, khớp domain của cấu hình
   * const init = await client.auth.initSession({ origin: "https://orilife.com" });
   * const qrPayload = client.auth.buildQrPayload(init);
   * renderQR(qrPayload);  // dùng `qrcode` library hoặc tương đương
   * ```
   */
  async initSession(opts?: {
    origin?: string;
    delivery?: SessionDelivery;
  }): Promise<LoginSessionInit> {
    const origin = opts?.origin;
    if (origin !== undefined) assertOrigin(origin);
    const sendOrigin = origin !== undefined && typeof window === "undefined";
    const delivery = opts?.delivery;
    const init = await this.fetch<LoginSessionInit>("/auth/session/init", {
      method: "POST",
      ...(delivery !== undefined ? { body: JSON.stringify({ delivery }) } : {}),
      // `init` đặt cookie ràng phiên với trình duyệt; `status` và `stream` phải gửi lại nó (thiếu ⟹ 1416).
      credentials: "include",
      ...(sendOrigin ? { headers: { Origin: origin } } : {}),
    }).catch((e: unknown) => {
      // Máy chủ chưa biết trường `delivery` trả 1418 cho thân có trường lạ. Thân ở đây chỉ có `delivery`, nên
      // 1418 không bao giờ nói về `sign_intent` như tên của nó. Máy chủ đã biết trường này trả 1450.
      if (delivery === undefined || !(e instanceof PhoenixKeyError) || e.rawCode !== 1418) throw e;
      throw delivery === "same_device" ? sameDeviceUnsupported(e) : deliveryUnsupported(e);
    });
    // Không nhắc lại `delivery` nghĩa là phiên này sẽ giao thẻ mà không hỏi mã.
    if (delivery === "same_device" && init?.delivery !== "same_device") {
      throw sameDeviceUnsupported();
    }
    // Ứng dụng hiện và ký miền này; lấy miền trong cấu hình thay vào là đoán hộ máy chủ.
    if (delivery === "same_device" && !init.domain) {
      throw new PhoenixKeyError({
        status: 200,
        code: "same_device_domain_missing",
        message: "The server opened a same-device session without naming the site's domain",
      });
    }
    return init;
  }

  /**
   * Đăng nhập khi trang và ứng dụng PhoenixKey ở cùng một điện thoại: mở phiên, cất `temp_token` cho trang
   * hoàn tất, trả link mở ứng dụng.
   *
   * Sau khi duyệt, ứng dụng mở `https://<miền>/login/complete#sid=…&code=…`; trang đó gọi
   * {@link completeSameDevice}.
   *
   * @param opts.scheme  scheme của ứng dụng, không có `://`.
   * @param opts.context chuỗi trang muốn nhận lại lúc hoàn tất, vd đường dẫn quay về. SDK trả nguyên vẹn,
   *                     không kiểm nội dung.
   * @throws Error khi `scheme` sai khuôn hoặc là scheme của trình duyệt (`https`, `javascript`…);
   *   PhoenixKeyError `same_device_browser_only`, `same_device_storage_unavailable` khi không có hoặc không ghi
   *   được `localStorage`. Cả ba ném trước khi mở phiên.
   *
   * @example
   * ```ts
   * const { appLink } = await client.auth.startSameDevice({ scheme: "vn.aladinapp", context: "/orders" });
   * openAppButton.href = appLink;   // người dùng bấm; iOS chặn mở ứng dụng không do người dùng bấm
   * ```
   */
  async startSameDevice(opts: {
    scheme: string;
    context?: string;
  }): Promise<{ init: LoginSessionInit; appLink: string }> {
    assertAppScheme(opts.scheme);
    assertStorageWritable();
    const init = await this.initSession({ delivery: "same_device" });
    const appLink = buildAppLoginLink(this.buildQrPayload(init, init.domain!), opts.scheme);
    const { iat, exp } = readJwtTimes(init.temp_token);
    rememberPending(
      init.session_id,
      {
        tempToken: init.temp_token,
        context: opts.context ?? "",
        ...(iat !== undefined && exp !== undefined ? { lifetimeMs: (exp - iat) * 1000 } : {}),
      },
      this.appId,
    );
    return { init, appLink };
  }

  /**
   * `sid` của lượt {@link startSameDevice} còn chờ mã ở trình duyệt này, để trang bị tải lại vẫn hiện được ô
   * nhập mã rồi gọi {@link completeSameDevice}. Nhiều lượt cùng chờ thì trả lượt mới nhất.
   *
   * Trả `null` khi không có lượt nào, khi lượt đó đã hết hạn, hoặc khi không đọc được `localStorage`. Chỉ trả
   * `sid`; thẻ tạm không ra khỏi SDK.
   *
   * @example
   * ```ts
   * const sid = client.auth.getPendingSameDeviceSid();
   * if (sid) showCodeInput((code) => client.auth.completeSameDevice({ sid, code }));
   * ```
   */
  getPendingSameDeviceSid(): string | null {
    try {
      return latestPendingId(this.appId);
    } catch (e) {
      // Không có kho thì không thể có lượt nào đang chờ; `startSameDevice` mới là chỗ báo thiếu kho.
      if (e instanceof PhoenixKeyError) return null;
      throw e;
    }
  }

  /**
   * Trang hoàn tất: đổi mã 6 chữ số lấy thẻ, bằng `temp_token` mà {@link startSameDevice} đã cất ở chính
   * trình duyệt này.
   *
   * Lỗi cần phân biệt (`PhoenixKeyError.code`):
   * - `completion_code_malformed` — chưa đủ 6 chữ số; chưa gửi đi, chưa mất lượt nào.
   * - `completion_code_invalid` — mã sai, còn lượt: cho nhập lại.
   * - `completion_attempts_exceeded`, `completion_code_expired`, `session_not_found` — bắt đầu lại.
   * - `same_device_not_started_here` — trình duyệt này không mở phiên đó. Thường gặp khi ứng dụng mở trang
   *   ở trình duyệt mặc định còn người dùng bắt đầu ở trình duyệt khác: mời họ quay lại trình duyệt kia và
   *   nhập mã bằng tay.
   * - `service_did_missing` — trang ngoài chưa có ServiceDID; máy chủ đã đóng phiên.
   *
   * @example
   * ```ts
   * const back = takeSameDeviceCompletion();   // đọc rồi gỡ mã khỏi thanh địa chỉ
   * if (back) {
   *   const done = await client.auth.completeSameDevice(back);
   *   if (done.status === "approved") signIn(done);
   * }
   * ```
   */
  async completeSameDevice(
    params: SameDeviceCompletion,
  ): Promise<SessionCompletion & { context: string }> {
    const { sid, code } = params;
    const pending = readPending(sid, this.appId);
    if (!pending) {
      throw new PhoenixKeyError({
        status: 0,
        code: "same_device_not_started_here",
        message: "This browser did not start that sign-in",
      });
    }
    const complete = () => this.completeSession(sid, pending.tempToken, code);
    try {
      const result = await complete().catch(async (e: unknown) => {
        // 1301 cũng ra trong khoảnh khắc máy chủ đang ghi lượt duyệt: hỏi lại một lần rồi mới kết luận.
        if (!(e instanceof PhoenixKeyError) || e.rawCode !== 1301) throw e;
        const now = await this.getStatus(sid, pending.tempToken);
        if (now.status !== "awaiting_completion") throw e;
        return complete();
      });
      forgetPending(sid, this.appId);
      return { ...result, context: pending.context };
    } catch (e) {
      // Các mã này nghĩa là phiên không còn; các lỗi khác còn thử lại được nên giữ thẻ tạm.
      if (e instanceof PhoenixKeyError && SESSION_OVER_CODES.has(e.rawCode)) {
        forgetPending(sid, this.appId);
      }
      throw e;
    }
  }

  /**
   * POST /auth/session/{id}/complete — cửa duy nhất giao thẻ của phiên `same_device`.
   *
   * Dùng trực tiếp khi trang tự giữ `temp_token`; còn lại dùng {@link completeSameDevice}. Mã sai khuôn bị
   * chặn trước khi gửi, vì máy chủ tính nó là một trong năm lượt nhập.
   */
  async completeSession(
    sessionId: string,
    tempToken: string,
    code: string,
  ): Promise<SessionCompletion> {
    if (!COMPLETION_CODE_PATTERN.test(code)) {
      throw new PhoenixKeyError({
        status: 0,
        code: "completion_code_malformed",
        message: "The completion code must be 6 digits",
      });
    }
    const res = await this.fetch<SessionCompletion>(
      `/auth/session/${encodeURIComponent(sessionId)}/complete`,
      {
        method: "POST",
        credentials: "include",
        bearerToken: tempToken,
        body: JSON.stringify({ completion_code: code }),
      } as FetchOptions,
    );
    const usable =
      res?.session_id === sessionId &&
      (res.status === "consumed" ||
        // Đúng MỘT loại thẻ: trang của PhoenixKey nhận `session_token`, trang ngoài nhận `app_token`.
        (res.status === "approved" && !!res.user_did && !res.session_token !== !res.app_token));
    if (!usable) {
      throw new PhoenixKeyError({
        status: 200,
        code: "invalid_completion_response",
        message: "The server's completion response does not match the sign-in",
      });
    }
    return res;
  }

  /**
   * Build QR payload theo INTEGRATION.md (mục đăng nhập bằng QR).
   *
   * Schema: `{ v: 1, sid, ch, dom, exp }` → base64url encode JSON.
   *
   * Mobile (Aladin app) scan QR → base64url decode → JSON.parse → đọc fields.
   * Domain trong QR là binding cho signature — mobile sẽ hiển thị domain này
   * cho user thấy trong màn approve, anti phishing.
   *
   * @param init  từ {@link initSession}
   * @param domain  override default `config.domain` (hiếm khi cần)
   *
   * @example
   * ```ts
   * import QRCode from 'qrcode';
   *
   * const init = await client.auth.initSession();
   * const qrPayload = client.auth.buildQrPayload(init);
   * await QRCode.toCanvas(canvasEl, qrPayload, { width: 256 });
   * ```
   */
  buildQrPayload(init: LoginSessionInit, domain?: string): string {
    const payload: QrPayload = {
      v: 1,
      sid: init.session_id,
      ch: init.challenge,
      dom: domain ?? this.domain,
      exp: init.expires_at,
    };
    return base64UrlEncode(JSON.stringify(payload));
  }

  /**
   * Step 2 (primary) — Open SSE stream để nhận event "approved".
   *
   * Khi `onMessage` fire với `data.status === "approved"`:
   * - `data.session_token` → 24h JWT, gọi `client.session.setSession(token, did)` để persist
   * - `data.linked_device_token` → 30d JWT, optional, persist qua `setLinkedDevice()`
   * - `data.user_did` → DID của user
   *
   * Mỗi reconnect, `onReconnect` fire — caller nên gọi `getStatus()` ở đó để
   * catch missed events trong lúc disconnect.
   *
   * @param sessionId  từ initSession().session_id
   * @param tempToken  từ initSession().temp_token (Bearer cho SSE)
   *
   * @example
   * ```ts
   * const stream = client.auth.openStream(init.session_id, init.temp_token, {
   *   onMessage: ({ type, data }) => {
   *     if (type === "approved" && data.status === "approved") {
   *       client.session.setSession(data.session_token!, data.user_did);
   *       if (data.linked_device_token) {
   *         client.session.setLinkedDevice(data.linked_device_token);
   *       }
   *       stream.close();
   *       router.push("/dashboard");
   *     }
   *   },
   *   onReconnect: async () => {
   *     const status = await client.auth.getStatus(init.session_id, init.temp_token);
   *     if (status.status === "approved") {
   *       // resync state
   *     }
   *   },
   *   onClose: (error) => {
   *     if (error) showLoginError(error.code, error.message); // server refused the stream
   *   },
   * });
   * await stream.connect();
   * ```
   */
  openStream(
    sessionId: string,
    tempToken: string,
    handlers: SseHandlers<LoginSessionStatus>,
    sseOpts?: Partial<SseOptions>,
  ): ResilientSSE<LoginSessionStatus> {
    return new ResilientSSE<LoginSessionStatus>(
      {
        url: `/auth/session/${sessionId}/stream`,
        token: tempToken,
        sseBaseUrl: this.sseBaseUrl,
        ...sseOpts,
        // Sau `sseOpts`: thiếu cookie ràng phiên thì máy chủ trả 403 / 1416.
        credentials: "include",
      },
      handlers,
    );
  }

  /**
   * Step 2 (fallback) — Poll session status once.
   *
   * Use cases:
   * - Trong `onReconnect` để catch missed SSE events
   * - Environment không hỗ trợ SSE (vd: một số proxies cũ)
   *
   * @example
   * ```ts
   * // Polling loop (prefer SSE)
   * const poll = setInterval(async () => {
   *   const status = await client.auth.getStatus(init.session_id, init.temp_token);
   *   if (status.status === "approved") {
   *     clearInterval(poll);
   *     client.session.setSession(status.session_token!, status.user_did);
   *   } else if (status.status === "expired" || status.status === "rejected") {
   *     clearInterval(poll);
   *   }
   * }, 2000);
   * ```
   */
  async getStatus(
    sessionId: string,
    tempToken: string,
  ): Promise<LoginSessionStatus> {
    return this.fetch<LoginSessionStatus>(`/auth/session/${sessionId}/status`, {
      method: "GET",
      credentials: "include",
      bearerToken: tempToken,
    } as FetchOptions);
  }

  /**
   * Step 2 (return visits) — Push notification tới mobile thay vì hiện QR.
   *
   * Yêu cầu: user đã từng login + linked_device_token đã save (qua
   * `client.session.setLinkedDevice()` trước đó). Flow:
   *
   * 1. Caller gọi `initSession()` để có session_id mới
   * 2. Gọi `pushLinkedDevice(session_id)` — backend gửi push tới mobile
   * 3. Mobile nhận push, mở app, biometric → ký challenge
   * 4. SDK SSE nhận event approved như flow QR thường
   *
   * **⚠ Production**: backend hiện dùng `PushServiceStub` (log only, chưa wire
   * FCM/APNs). Caller nên có fallback hiển thị QR nếu push timeout 5-10s.
   *
   * @example
   * ```ts
   * const init = await client.auth.initSession();
   * const stream = client.auth.openStream(init.session_id, init.temp_token, handlers);
   * await stream.connect();
   *
   * if (client.session.hasLinkedDevice()) {
   *   await client.auth.pushLinkedDevice(init.session_id);
   *   showWaiting('Check your phone for notification...');
   *   setTimeout(() => showQrFallback(client.auth.buildQrPayload(init)), 8000);
   * } else {
   *   showQr(client.auth.buildQrPayload(init));
   * }
   * ```
   */
  async pushLinkedDevice(sessionId: string): Promise<void> {
    const device = this._getLinkedDevice();
    if (!device) {
      throw new Error("No linked device — call setLinkedDevice() first or show QR");
    }
    await this.fetch<void>("/auth/session/push", {
      method: "POST",
      body: JSON.stringify({
        session_id: sessionId,
        linked_device_token: device.token,
      }),
    } as FetchOptions);
  }

  /**
   * Step 3 — Đổi **thẻ phiên** lấy **thẻ app** cho một app đích.
   *
   * ## Vì sao phải đổi, thay vì đưa thẳng thẻ phiên
   *
   * `session_token` là thẻ TOÀN QUYỀN của người dùng, sống 24 giờ
   * (`PHOENIXKEY_SESSION_TTL_SECONDS`, mặc định 86400): nó mở mọi endpoint của
   * người đó — đọc ví, tạo yêu cầu ký, thu hồi thiết bị. Đưa nó cho một app
   * đối tác là trao trọn tài khoản trong một ngày, không thu lại được.
   *
   * `app_token` do lượt đổi này cấp bị ràng vào **đúng một `aud`** (ServiceDID
   * của app đích) và sống ngắn (15 phút mặc định). App nhận được nó không dùng
   * nó ở nơi khác được, và nó tự chết rất nhanh.
   *
   * ## Thẻ app là thẻ mang-là-dùng (bearer), chưa ràng vào khoá
   *
   * `app_token` hiện **không** có ràng buộc sở-hữu-khoá kiểu DPoP: ai cầm được
   * chuỗi thẻ thì dùng được thẻ, nguyên vẹn tới `exp`. Hệ quả cho bên tích hợp:
   * đừng ghi thẻ vào log/URL/analytics, giữ trong bộ nhớ chứ đừng bỏ vào
   * `localStorage`, và đổi thẻ mới khi cần thay vì kéo dài một thẻ.
   *
   * ## Thẻ phiên đi trong THÂN yêu cầu
   *
   * Không bao giờ trong chuỗi truy vấn: tham số URL nằm lại trong lịch sử
   * trình duyệt, header `Referer` gửi sang trang khác, và log truy cập của mọi
   * proxy trên đường. Bài kiểm `test/tokenExchange.test.ts` chốt điều này.
   *
   * ## Hạn dùng đọc từ máy chủ, không viết cứng
   *
   * `expiresAt`/`expiresIn` lấy từ trường `expires_in` nếu máy chủ gửi, ngược
   * lại từ claim `exp` mà chính máy chủ đã ký trong thẻ. Viết cứng 900 giây thì
   * ngày máy chủ đổi TTL, bên tích hợp hết hạn sai lúc mà không có gì báo.
   *
   * ## Lỗi phân biệt được (đều là `PhoenixKeyError`)
   *
   * - `code: "unauthorized"` (401) — thẻ phiên sai kiểu, quá cũ sau khôi phục
   *   tài khoản, hoặc khoá lập phiên đã bị thu hồi → cho người dùng đăng nhập lại.
   * - `code: "signature_invalid"` (403) — thẻ hỏng hoặc đã hết hạn chữ ký.
   * - `code: "redirect_uri_mismatch"` (400) — `redirectUri` không nằm trong
   *   `serviceEndpoint[]` của DID Document thuộc `aud`. Đây là lỗi CẤU HÌNH của
   *   app đích, không phải lỗi người dùng — đăng nhập lại không cứu được.
   * - `code: "service_did_not_found"` (404) — `aud` chưa công bố endpoint nào.
   * - `code: "rate_limited"` (429) — vượt hạn mức lượt đổi trên mỗi thẻ phiên.
   * - `code: "enum_invalid_value"` (400) — `aud` sai khuôn `did:phoenix:…`,
   *   `nonce` quá 64 ký tự, hoặc thiếu trường bắt buộc.
   *
   * @example
   * ```ts
   * const { appToken, expiresIn } = await client.auth.exchange({
   *   sessionToken: client.session.getSessionToken()!,
   *   aud: "did:phoenix:<b32-13>:<hex-64>",   // ServiceDID của app đích
   *   redirectUri: "https://partner.example/callback",
   * });
   * // Gửi appToken sang app đích; nó tự verify qua JWKS bằng `AppTokenVerifier`.
   * scheduleRefresh(expiresIn);   // KHÔNG dùng hằng số 900 ở đây
   * ```
   */
  async exchange(params: TokenExchangeParams): Promise<TokenExchangeResult> {
    const body: Record<string, string> = {
      session_token: params.sessionToken,
      aud: params.aud,
      redirect_uri: params.redirectUri,
    };
    if (params.nonce !== undefined) body.nonce = params.nonce;

    const res = await this.fetch<TokenExchangeResponse>("/auth/token/exchange", {
      method: "POST",
      // Thẻ phiên nằm ở ĐÂY — trong thân yêu cầu. Đường dẫn ở trên không mang
      // tham số truy vấn nào, và không được phép mang.
      body: JSON.stringify(body),
    } as FetchOptions);

    if (!res?.app_token) {
      throw new PhoenixKeyError({
        status: 200,
        code: "malformed_token",
        message: "Token exchange response has no app_token",
      });
    }

    const now = Math.floor(Date.now() / 1000);
    // Ưu tiên trường tường minh của máy chủ; nếu không có thì lấy `exp` mà máy
    // chủ đã ký trong chính thẻ. Không có nhánh nào trả về hằng số.
    const expiresAt =
      typeof res.expires_in === "number"
        ? now + res.expires_in
        : readJwtTimes(res.app_token).exp;

    if (expiresAt === undefined) {
      throw new PhoenixKeyError({
        status: 200,
        code: "malformed_token",
        message:
          "Cannot determine app_token lifetime — response has no expires_in and the token has no exp claim",
      });
    }

    return {
      appToken: res.app_token,
      userDid: res.user_did,
      expiresAt,
      expiresIn: expiresAt - now,
    };
  }
}

/** Không tìm thấy phiên · trang chưa có ServiceDID · hết lượt nhập mã · mã hết hạn. */
const SESSION_OVER_CODES: ReadonlySet<number | undefined> = new Set([1301, 1318, 1453, 1454]);

function deliveryUnsupported(cause: PhoenixKeyError): PhoenixKeyError {
  return new PhoenixKeyError({
    status: cause.status,
    rawCode: cause.rawCode,
    code: "session_delivery_unsupported",
    message: "This server does not know the `delivery` option; call initSession() without it",
    details: cause.details,
  });
}

function sameDeviceUnsupported(cause?: PhoenixKeyError): PhoenixKeyError {
  return new PhoenixKeyError({
    status: cause?.status ?? 200,
    rawCode: cause?.rawCode,
    code: "same_device_unsupported",
    message: "This server does not support same-device sign-in; show the QR code instead",
    details: cause?.details,
  });
}

/**
 * Đọc claim `exp` và `iat` (epoch giây) từ phần payload của một JWT.
 *
 * **Đây KHÔNG phải phép kiểm tra thẻ.** Không có chữ ký nào được xác minh ở
 * đây; hàm này chỉ để bên đổi thẻ biết thẻ mình vừa nhận sống được bao lâu mà
 * hẹn giờ đổi lại. Bên NHẬN thẻ phải verify thật qua `AppTokenVerifier`
 * (`@phoenixkeydid/phoenixkey-sdk/verifier`) — nó kiểm chữ ký Ed25519 theo
 * JWKS, hạn dùng, và `aud`.
 *
 * Mốc nào không đọc được thì vắng: thẻ không tách được ba phần, payload không
 * phải JSON, hoặc claim không phải kiểu số — bên gọi tự quyết, hàm này không ném.
 */
function readJwtTimes(token: string): { exp?: number; iat?: number } {
  const parts = token.split(".");
  if (parts.length !== 3) return {};
  try {
    const b64 = parts[1].replaceAll("-", "+").replaceAll("_", "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    let jsonText: string;
    if (typeof atob === "function") {
      const bin = atob(padded);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      jsonText = new TextDecoder().decode(bytes);
    } else {
      const NodeBuffer = (
        globalThis as { Buffer?: { from(s: string, enc: string): { toString(enc: string): string } } }
      ).Buffer;
      if (!NodeBuffer) return {};
      jsonText = NodeBuffer.from(padded, "base64").toString("utf8");
    }
    const payload = JSON.parse(jsonText) as { exp?: unknown; iat?: unknown };
    const time = (v: unknown) => (typeof v === "number" ? v : undefined);
    return { exp: time(payload.exp), iat: time(payload.iat) };
  } catch {
    return {};
  }
}
