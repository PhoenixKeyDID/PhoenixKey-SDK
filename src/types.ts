/**
 * PhoenixKey SDK — Shared Types
 *
 * Derived from the PhoenixKey backend contract (INTEGRATION.md) +
 * API.md from PhoenixKey-Database. All field names follow snake_case to
 * match backend Jackson convention.
 */

import type { CardanoNetwork } from "./internal/offchainNetwork";

// ─── Client Config ────────────────────────────────────────────────────────────

export type PhoenixKeyConfig = {
  /**
   * Your app's identifier — sent in `intent.app_id` for sign requests.
   * Should be unique within the Aladin ecosystem (vd: "orilife-web-v1").
   */
  appId: string;

  /**
   * Display name shown to users in mobile (Aladin app) approval screen.
   * Vd: "OriLife", "AladinWork".
   */
  appName: string;

  /**
   * Domain bound to authentication challenge (anti cross-domain replay).
   * Mobile sẽ hiển thị domain này khi yêu cầu user approve — phải khớp
   * với domain thực tế web đang chạy. Vd: "orilife.com", "phoenixkey.me".
   */
  domain: string;

  /** @default "https://api.phoenixkey.me" */
  apiBaseUrl?: string;

  /**
   * Phải cùng máy chủ và cùng tiền tố đường với `apiBaseUrl`: cookie ràng phiên
   * đặt ở `init` chỉ gửi về đúng nơi đó, đặt khác đi thì `openStream()` nhận 403
   * mã 1416.
   *
   * @default same as apiBaseUrl
   */
  sseBaseUrl?: string;

  /**
   * Cardano network `apiBaseUrl` serves. Device enrollment signatures carry it,
   * so a value that does not match the server gets them refused.
   * @default "preprod"
   */
  environment?: CardanoNetwork;

  /**
   * @optional Reserved for Phase 4 client registration.
   * Currently ignored — backend chưa implement API key auth.
   */
  apiKey?: string;
};

// ─── Auth ─────────────────────────────────────────────────────────────────────

/**
 * Returned by POST /auth/session/init.
 *
 * - `temp_token`: short-lived JWT (5 phút) cho SSE stream + status fallback
 * - `session_id`: UUIDv7 — đặt vào QR payload + dùng cho status polling
 * - `challenge`: 32-byte hex random — mobile ký `challenge:domain:timestamp`
 * - `expires_at`: epoch seconds — QR validity window
 */
export type LoginSessionInit = {
  session_id: string;
  challenge: string;
  expires_at: number;
  temp_token: string;
  /** Miền máy chủ chứng thực từ `Origin`; `null` khi phiên không ràng miền. Phiên `same_device` luôn có. */
  domain?: string | null;
  /** Cách giao thẻ, chỉ có khi lời gọi `init` đã gửi `delivery`. */
  delivery?: SessionDelivery;
};

/**
 * Cách giao thẻ của một phiên đăng nhập.
 *
 * - `"qr"`: thẻ ra ở `stream`/`status` (mặc định).
 * - `"same_device"`: thẻ chỉ ra ở `AuthModule.completeSession`, đổi bằng mã 6 chữ số ứng dụng hiện.
 */
export type SessionDelivery = "qr" | "same_device";

/** Kết quả của `POST /auth/session/{id}/complete`. */
export type SessionCompletion =
  | {
      session_id: string;
      status: "approved";
      user_did: string;
      /** Có ở trang của PhoenixKey. Trang ngoài nhận `app_token` thay cho nó. */
      session_token?: string;
      linked_device_token?: string;
      /** Có ở trang ngoài đã có ServiceDID. */
      app_token?: string;
    }
  /** Thẻ đã giao ở một lượt gọi khác: người dùng phải bắt đầu lại nếu trang không giữ được thẻ. */
  | { session_id: string; status: "consumed" };

/**
 * Returned by GET /auth/session/{id}/status + emitted via SSE event "approved".
 *
 * Khi status = "approved": kèm session_token, linked_device_token, user_did,
 * signature, signed_timestamp (cho 3rd-party verify locally — Phase 3 verifier).
 */
export type LoginSessionStatus = {
  session_id: string;
  /**
   * `awaiting_completion`: phiên `same_device` đã được duyệt, đang chờ mã; không kèm thẻ.
   * `consumed`: thẻ đã giao một lần rồi; không kèm thẻ.
   */
  status:
    | "pending"
    | "approved"
    | "rejected"
    | "expired"
    | "awaiting_completion"
    | "consumed";
  /** Long-lived session token (24h). Có khi status="approved". */
  session_token?: string;
  /** 30-day token cho push-to-device flow lần sau. */
  linked_device_token?: string;
  /** User's DID: `did:phoenix:<genesis>:<hash>` (see method.md §2). */
  user_did?: string;
  /** Thẻ app 15 phút, thay cho `session_token` khi trang là trang ngoài. */
  app_token?: string;
};

/**
 * QR payload (INTEGRATION.md, QR login section).
 *
 * Web SDK build payload này từ `LoginSessionInit` + config.domain, encode
 * base64url, render thành QR image. Mobile (Aladin app) scan → base64url
 * decode → JSON.parse → fields:
 *
 * - `v`: schema version, hiện = 1
 * - `sid`: session_id từ /init
 * - `ch`: challenge từ /init
 * - `dom`: domain (orilife.com, phoenixkey.me, ...) — hiển thị cho user thấy
 * - `exp`: expires_at từ /init
 */
export type QrPayload = {
  v: 1;
  sid: string;
  ch: string;
  dom: string;
  exp: number;
};

// ─── SSO — đổi thẻ phiên lấy thẻ app ──────────────────────────────────────────

/**
 * Đầu vào của `AuthModule.exchange()` (POST /auth/token/exchange).
 *
 * `aud` là **ServiceDID** của app đích (`did:phoenix:…`), không phải tên miền.
 * `redirectUri` phải khớp CHÍNH XÁC một phần tử trong `serviceEndpoint[]` của
 * DID Document thuộc `aud` — máy chủ so khớp nguyên chuỗi, không chuẩn hoá,
 * nên thừa/thiếu dấu `/` cuối là trượt.
 */
export type TokenExchangeParams = {
  /** Thẻ phiên 24 giờ đang giữ. Đi trong THÂN yêu cầu POST, không bao giờ trong URL. */
  sessionToken: string;
  /** ServiceDID của app đích — thành claim `aud` của thẻ app. */
  aud: string;
  /** URL gọi lại; phải nằm trong `serviceEndpoint[]` của DID Document của `aud`. */
  redirectUri: string;
  /** Nonce tuỳ chọn (≤ 64 ký tự) — máy chủ chép nguyên vào claim `nonce`. */
  nonce?: string;
};

/**
 * Thân phản hồi thô của POST /auth/token/exchange (snake_case như mọi endpoint
 * khác — xem §"Quy ước đặt tên trên dây" trong INTEGRATION.md).
 *
 * `expires_in` là **tuỳ chọn**: bản máy chủ hiện tại KHÔNG gửi trường này
 * (`dto/sso/TokenExchangeResponse.java` chỉ có hai trường). Khai sẵn ở đây để
 * ngày máy chủ thêm thì SDK đọc được ngay mà không phải đổi kiểu — xem cách
 * `exchange()` suy ra hạn dùng ở `auth.ts`.
 */
export type TokenExchangeResponse = {
  app_token: string;
  user_did: string;
  /** Số giây còn hiệu lực, nếu máy chủ gửi. */
  expires_in?: number;
};

/**
 * Kết quả `AuthModule.exchange()` — đã đổi sang camelCase cho bên gọi.
 *
 * `expiresAt`/`expiresIn` KHÔNG viết cứng ở SDK: chúng đọc từ chính phản hồi
 * của máy chủ (trường `expires_in` nếu có, ngược lại claim `exp` mà máy chủ đã
 * ký trong thẻ). Máy chủ đổi TTL thì hai số này đổi theo, không cần phát hành
 * lại SDK.
 */
export type TokenExchangeResult = {
  /** Thẻ app — JWT Ed25519, ràng vào đúng một `aud`. */
  appToken: string;
  /** DID của người dùng, máy chủ trả lại cho tiện. */
  userDid: string;
  /** Thời điểm hết hạn, epoch **giây** — lấy từ claim `exp` do máy chủ ký. */
  expiresAt: number;
  /**
   * Số giây còn lại tính tại lúc gọi. Có thể ≤ 0 nếu đồng hồ máy gọi chạy
   * nhanh hơn máy chủ — đó là tin, không phải lỗi cần giấu.
   */
  expiresIn: number;
};

// ─── Sign Request ─────────────────────────────────────────────────────────────

/**
 * PhoenixKey Signing Standard intent (spec §7.3 + API.md §3).
 *
 * Hiển thị trên mobile cho user xem trước khi ký — chống "blind signing".
 * Canonical form: keys sorted alphabetically, no whitespace.
 *
 * @example
 * ```ts
 * {
 *   type: "TRANSFER",
 *   body: { amount: "100 LAMP", to: "addr1q..." },
 *   domain: "orilife.com",
 *   app_id: "orilife-web-v1",
 *   nonce: "...",  // 32-byte hex random, dùng 1 lần
 *   timestamp: 1714201200,  // epoch seconds
 *   display_text: "Transfer 100 LAMP to shop"
 * }
 * ```
 */
export type SignIntent = {
  /** Intent type: TRANSFER | SEED_EXPORT | KEY_ROTATE | AUTH_PROOF | CUSTOM */
  type: string;
  /** Payload chi tiết — type-specific shape, dynamic. */
  body?: Record<string, unknown> | null;
  domain: string;
  app_id?: string;
  /** 32-byte hex random — replay protection. */
  nonce: string;
  /** Epoch seconds. Server validate ±60s skew khi mobile approve. */
  timestamp: number;
  /** Human-readable summary cho mobile UI. Anti blind-signing. */
  display_text: string;
};

/** Returned by POST /sign/request. */
export type SignRequestCreate = {
  request_id: string;
  expires_at: number;
};

/** Returned by GET /sign/request/{id} (mobile fetch + web polling). */
export type SignRequestPayload = {
  request_id: string;
  user_did: string;
  session_id: string;
  intent: SignIntent;
  status: "pending" | "approved" | "cancelled" | "expired";
  expires_at: number;
};

/** SSE event "signed" payload — emit từ backend khi mobile approve. */
export type SignedEventData = {
  status: "approved";
  request_id: string;
  signature: string;
  public_key_hex: string;
};

/** SSE event "cancelled" payload. */
export type CancelledEventData = {
  status: "cancelled";
  request_id: string;
};

// ─── Identity ─────────────────────────────────────────────────────────────────

export type IdentityRegisterRequest = {
  public_key_hex: string;
  key_origin: "SECURE_ENCLAVE" | "IMPORTED_BIP39" | "DERIVED_CHILD";
  key_role: "owner" | "manager" | "viewer";
  added_by_signature: string;
};

export type IdentityRegisterResponse = {
  user_id: string;
  user_did: string;
  tx_hash: string;
};

/**
 * Owner key mới nhất của một DID theo `created_at` — **kể cả khi đã thu hồi**.
 *
 * Máy chủ cố ý trả 200 cho khoá đã thu hồi để bên tin cậy phân biệt được
 * "khoá đã bị thu hồi" với "DID chưa từng tồn tại" (404). Nghĩa là **200
 * KHÔNG có nghĩa là khoá dùng được** — phải đọc `status`.
 */
export type IdentityPubkey = {
  public_key_hex: string;
  key_role: string;
  /** UUID của đúng khoá này — đổi khi chủ DID xoay khoá. */
  key_id?: string | null;
  /** `"active"` hoặc `"revoked"`. Chỉ `"active"` mới được dùng để verify. */
  status?: string | null;
  created_at?: string | null;
  /** Thời điểm thu hồi; `null` khi còn hiệu lực. */
  revoked_at?: string | null;
};

export type IdentityStatus = {
  status: "ACTIVE" | "RECOVERING" | "MIGRATED";
  current_controller_pkh: string;
  sequence: number;
  recovery_deadline?: string | null;
};

export type IdentityHealth = {
  seed_exported: boolean;
  exported_at: string | null;
  active_key_count: number;
  guardian_count: number;
};

/**
 * Kết quả tra username → DID (GET /identity/by-username/{username}).
 *
 * `username` trả về là dạng đã chuẩn hoá của backend, có thể khác chuỗi đã gửi
 * đi (hạ chữ thường, cắt khoảng trắng) — hiển thị thì dùng giá trị này.
 */
export type UsernameResolve = {
  username: string;
  user_did: string;
};

/**
 * W3C DID Core Document — ngoại lệ camelCase (W3C spec compliance).
 * Trả về từ GET /identity/{did}/document — đọc từ Cardano inline datum.
 */
export type W3CDIDDocument = {
  "@context": string[];
  id: string;
  controller: string;
  /**
   * Vắng mặt khi DID không có khoá riêng (OrgDID, DID con tạo không kèm khoá), hoặc khi mọi
   * khoá của nó đã bị thu hồi, ví dụ ngay sau khôi phục. `authentication` và
   * `capabilityInvocation` cũng có thể vắng khi đó. Không có khoá thì từ chối chữ ký. Khoá bị
   * thu hồi thì có thể tra lại sau; OrgDID không bao giờ có khoá riêng, quyền ký nằm ở
   * `controller` (tổ chức một chủ) hoặc ở `capabilityInvocation` (tổ chức ký theo ngưỡng).
   * Vắng không có nghĩa là DID đã vô hiệu: xem `isDeactivated` ở `./resolver`.
   */
  verificationMethod?: Array<{
    id: string;
    type: string;
    controller: string;
    /**
     * Khoá công khai theo W3C DID Core: multibase `z` + base58btc của
     * (multicodec varint ‖ byte khoá). Máy chủ KHÔNG xuất `publicKeyHex`
     * (`W3CVerificationMethod` ở PhoenixKey-Database chỉ có trường này).
     */
    publicKeyMultibase: string;
  }>;
  authentication?: string[];
  /**
   * Mảng rỗng nghĩa là không có khoá nào để kiểm chứng chỉ do DID này cấp. Máy chủ bản cũ,
   * trước PhoenixKey-Database#1271, bỏ hẳn trường này ở tài liệu không khoá; vắng thì hiểu
   * như mảng rỗng.
   */
  assertionMethod?: string[];
  /**
   * Thường là id khoá trong `verificationMethod`. Với OrgDID ký theo ngưỡng, đây là DID của
   * các thành viên, không phải id khoá: tra tài liệu của từng thành viên để lấy khoá, và chỉ
   * chấp nhận khi đủ {@link authorityThreshold} thành viên khác nhau đã ký.
   */
  capabilityInvocation?: string[];
  /**
   * Số thành viên tối thiểu phải cùng ký, chỉ có ở OrgDID ký theo ngưỡng. Một chữ ký đúng
   * không đủ khi số này lớn hơn 1. `capabilityInvocation` mang DID mà thiếu trường này thì từ
   * chối, đừng coi như ngưỡng bằng 1.
   */
  authorityThreshold?: number;
  created?: string;
  updated?: string | null;
};

// ─── Device / Key Role (multi-device sessions) ─────────────────────────────────

/**
 * Vai của một khoá thiết bị đã lập phiên — ánh xạ 1-1 với backend
 * `KeyRole` (owner | manager | viewer), thứ bậc `viewer < manager < owner`.
 *
 * Nay được mang trong `app_token` (claim `key_role`, xem {@link keyRoleFromClaim}
 * + verifier `verifyAppToken` ở `./verifier`) và trong mỗi
 * {@link DeviceView.key_role} trả về từ `GET /keys/devices`.
 */
export type KeyRole = "viewer" | "manager" | "owner";

const KEY_ROLE_RANK: Record<KeyRole, number> = { viewer: 0, manager: 1, owner: 2 };

/**
 * Đọc vai từ một claim/giá trị thô — **fail-safe**, khớp đúng backend
 * `KeyRole.fromClaim(String)`: `null`/rỗng/chuỗi lạ → `"viewer"`. Không bao
 * giờ ném, không bao giờ trả `"owner"` cho đầu vào không nằm trong ba giá trị
 * hợp lệ (so khớp không phân biệt hoa/thường, có trim khoảng trắng).
 *
 * Dùng hàm này bất cứ khi nào đọc `key_role` — từ `app_token` đã verify chữ
 * ký, hoặc từ `DeviceView.key_role` — thay vì so sánh chuỗi tay: một phiên cũ
 * (đúc trước khi backend có claim vai) sẽ mang `key_role` rỗng/thiếu, và
 * fail-safe ở đây đảm bảo nó tuột về quyền THẤP NHẤT, không phải quyền chủ.
 *
 * @example
 * ```ts
 * const role = keyRoleFromClaim(claims.key_role);
 * if (!keyRoleAtLeast(role, "manager")) {
 *   throw new Error("This device session cannot sign transactions");
 * }
 * ```
 */
export function keyRoleFromClaim(raw: string | null | undefined): KeyRole {
  if (typeof raw !== "string") return "viewer";
  const v = raw.trim().toLowerCase();
  if (v === "owner" || v === "manager" || v === "viewer") return v;
  return "viewer";
}

/**
 * So thứ bậc: `role` có đạt tối thiểu `min` không (`viewer < manager < owner`)?
 * Dùng để gác quyền bằng một dòng, vd `keyRoleAtLeast(role, "manager")`.
 */
export function keyRoleAtLeast(role: KeyRole, min: KeyRole): boolean {
  return KEY_ROLE_RANK[role] >= KEY_ROLE_RANK[min];
}

/**
 * Một thiết bị/khoá của chính chủ DID, như trả về từ `GET /keys/devices`.
 *
 * `key_role` là giá trị THÔ từ backend — luôn đọc qua {@link keyRoleFromClaim}
 * thay vì so sánh chuỗi trực tiếp, cùng lý do fail-safe ở trên.
 * `device_name` là `null` nếu người dùng chưa từng đặt tên.
 * `current` đánh dấu đúng thiết bị đang gọi request (so khớp `key_id` claim
 * trong session token đang dùng) — không tự thu hồi nhầm máy đang dùng.
 */
export type DeviceView = {
  key_id: string;
  device_name: string | null;
  key_role: string;
  status: "active" | "revoked";
  created_at: string;
  last_used_at: string | null;
  current: boolean;
};

/** Returned by GET /keys/devices. `devices` rỗng — không bao giờ null. */
export type DeviceListResponse = {
  devices: DeviceView[];
};

// ─── Activity Logs ────────────────────────────────────────────────────────────

export type ActivityLogItem = {
  id: string;
  user_id: string | null;
  action: string;
  metadata: Record<string, unknown> | null;
  created_at: string;
};

export type ActivityLogPage = {
  logs: ActivityLogItem[];
  next_cursor: string | null;
};

export type ActivityLogQuery = {
  /** 1-100, default 20 */
  limit?: number;
  /** UUID id của item cuối trang trước */
  cursor?: string;
  /** action name (vd "sign_request_approved") */
  filter?: string;
  /** "7d" | "30d" | "all" — default "all" */
  range?: "7d" | "30d" | "all";
};

// ─── Misc ─────────────────────────────────────────────────────────────────────

export type FeeEstimate = {
  type: string;
  magic: number;
  unit: "MAGIC";
};

export type LampNetNode = {
  code: string;
  city: string;
  lat: number;
  lng: number;
  status: "active" | "degraded" | "offline";
};

export type LampNetNodes = {
  nodes: LampNetNode[];
  total: number;
};

export type SupportSession = {
  session_id: string;
  proofchat_url: string;
  note?: string;
};

// ─── SSE ──────────────────────────────────────────────────────────────────────

export type SseEvent<T = unknown> = {
  /** Event name. Defaults to "message" if server sends plain data. */
  type: string;
  data: T;
  id?: string;
};

export type SseHandlers<T = unknown> = {
  onMessage: (evt: SseEvent<T>) => void;
  /** Fired on every reconnect — caller should poll status to catch missed events. */
  onReconnect?: () => void;
  onRetry?: (attempt: number, delayMs: number) => void;
  /**
   * Fired at most once, when the stream ends for good. A stream that keeps retrying never fires it.
   * - No argument: your code called `close()`.
   * - `error`: the server refused the stream (4xx except 429) and the SDK will not retry.
   *   Show it, otherwise the page keeps displaying a QR nobody can use.
   */
  onClose?: (error?: PhoenixKeyError) => void;
};

// ─── Session Storage ──────────────────────────────────────────────────────────

export type SessionMeta = {
  /** Unix milliseconds */
  expiresAt: number;
  userDid?: string;
};

export type LinkedDevice = {
  token: string;
  /** Unix milliseconds */
  expiresAt: number;
};

// ─── Errors ───────────────────────────────────────────────────────────────────

/**
 * Thrown by all SDK methods on non-2xx or network failure.
 *
 * @example
 * ```ts
 * try {
 *   await client.auth.initSession();
 * } catch (err) {
 *   if (err instanceof PhoenixKeyError && err.code === "session_expired") {
 *     // handle session expired
 *   }
 * }
 * ```
 */
export class PhoenixKeyError extends Error {
  /**
   * HTTP status code. `0` = KHÔNG có phản hồi HTTP nào — sự cố mạng, bị abort,
   * hoặc SDK từ chối gửi (vd một luồng đã bỏ: `code: "flow_retired"`).
   */
  status: number;
  /** Error code (mapped string từ backend integer code). */
  code: string;
  /** Backend integer code (1301, 1302, ...) — debug only, prefer `code`. */
  rawCode?: number;
  /** i18n-friendly key e.g. "errors.unauthorized" */
  userMessageKey: string;
  details?: unknown;

  constructor(init: {
    status: number;
    code?: string;
    rawCode?: number;
    message: string;
    userMessageKey?: string;
    details?: unknown;
  }) {
    super(init.message);
    this.name = "PhoenixKeyError";
    this.status = init.status;
    this.code = init.code ?? "unknown";
    this.rawCode = init.rawCode;
    this.userMessageKey = init.userMessageKey ?? defaultUserMessageKey(init.status);
    this.details = init.details;
  }
}

function defaultUserMessageKey(status: number): string {
  if (status === 0) return "errors.network";
  if (status === 401 || status === 403) return "errors.unauthorized";
  if (status === 404) return "errors.not_found";
  if (status === 408 || status === 504) return "errors.timeout";
  if (status === 429) return "errors.rate_limited";
  if (status >= 500) return "errors.server";
  return "errors.generic";
}
