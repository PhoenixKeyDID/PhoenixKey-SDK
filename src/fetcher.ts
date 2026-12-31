/**
 * PhoenixKey SDK — Internal Fetch Wrapper
 *
 * Handles backend conventions:
 * - Unwraps `DataResponse { code, message, result }` envelope
 * - Maps integer error codes (1301, 1302, ...) → string codes ("session_expired", ...)
 * - Throws `PhoenixKeyError` on non-2xx, code != 1000, or network failure
 * - Applies a request timeout (default 20s) and maps an abort/timeout to a
 *   `PhoenixKeyError` with code "timeout" (status 0)
 */

import { PhoenixKeyError } from "./types";

/** Default per-request timeout in milliseconds. */
export const DEFAULT_TIMEOUT_MS = 20_000;

export type FetchOptions = RequestInit & {
  /** Override base URL for this request. */
  baseUrl?: string;
  /** Attach Authorization: Bearer <token>. */
  bearerToken?: string;
  /** Parse response as JSON (default: true). Set false for SSE. */
  json?: boolean;
  /**
   * Per-request timeout in milliseconds. Default {@link DEFAULT_TIMEOUT_MS}
   * (20s). Pass `0` to disable. Ignored if a `signal` is supplied by the caller
   * (the caller then owns abort/timeout).
   */
  timeoutMs?: number;
};

/**
 * Backend integer error code → string code mapping.
 * Source: PhoenixKey-Database `exception/ErrorCode.java`.
 */
export const ERROR_CODE_MAP: Record<number, string> = {
  1301: "session_not_found",
  1302: "session_expired",
  1303: "session_already_approved",
  1304: "unauthorized",
  // Chỉ gặp ở `/identifiers/*` khi `Accept` không khớp hai media type resolver
  // phục vụ. Thân lúc đó là bọc `{code,message,result}` chuẩn, KHÔNG phải
  // phong bì DID Resolution ba phần — xem `ResolverModule.resolve`.
  1305: "not_acceptable",
  1308: "session_role_claim_missing",
  // Trang ngoài chưa có ServiceDID nên không cấp được `app_token`.
  1318: "service_did_missing",
  // 133x — đổi thẻ phiên lấy thẻ app (POST /auth/token/exchange)
  1330: "service_did_not_found",
  1331: "redirect_uri_mismatch",
  1332: "rate_limited",
  // 134x — đúc OrgDID / AssetDID có chữ ký chủ sở hữu
  1340: "owner_did_not_found",
  1341: "owner_signature_invalid",
  1343: "org_founders_invalid",
  1344: "org_threshold_invalid",
  1345: "org_authority_not_upgradable",
  1348: "org_grant_unsupported",
  1349: "org_grant_invalid",
  // 137x — pool (đọc qua Blockfrost) + vòng đời Grant uỷ quyền LAMP
  1370: "pool_not_found",
  1372: "grant_not_found",
  1373: "grant_already_consumed",
  1374: "grant_already_revoked",
  1375: "grant_expired",
  1376: "grant_consumer_signature_invalid",
  1377: "grant_consumer_key_not_configured",
  1401: "sign_request_not_found",
  1402: "sign_request_expired",
  1403: "signature_invalid",
  // Phiên do trình duyệt mở: thiếu cookie / cookie của trình duyệt khác.
  1416: "session_browser_binding_missing",
  1417: "session_browser_binding_mismatch",
  // Máy chủ chưa biết `delivery` cũng trả số này cho `init`; `AuthModule.initSession` đổi tên ca đó.
  1418: "sign_intent_invalid",
  // 145x — đăng nhập khi trang và ứng dụng ở cùng một máy (`delivery: "same_device"`)
  1450: "session_delivery_invalid",
  1451: "completion_not_available",
  1452: "completion_code_invalid",
  1453: "completion_attempts_exceeded",
  1454: "completion_code_expired",
  2001: "user_not_found",
  2002: "user_did_not_found",
  2003: "user_did_already_exists",
  1306: "key_role_forbidden",
  3001: "key_already_authorized",
  3002: "key_not_found",
  3003: "key_signature_invalid",
  3004: "key_already_revoked",
  3005: "key_status_invalid",
  3006: "nonce_already_used",
  3008: "last_owner_key",
  // Mốc nước opSeq dùng CHUNG giữa `/keys/*` và `/guardians/*` — một chuỗi
  // thao tác duy nhất cho mỗi DID (`GET /identity/{did}/op-seq`).
  3009: "op_seq_replay",
  3010: "op_seq_too_far_ahead",
  3012: "device_name_invalid",
  4001: "guardian_not_found",
  4002: "guardian_already_exists",
  // ĐO 2026-09-08 đối chiếu `ErrorCode.java`: 4003 là GUARDIAN_SELF_NOT_ALLOWED
  // (400 — tự đặt mình làm người bảo hộ), KHÔNG phải lỗi chữ ký. Chữ ký
  // guardian sai trả 1403 SIGNATURE_INVALID như mọi luồng ký khác. Bảng này
  // trước đây còn khai 4004/4005 mà enum máy chủ không có số nào —
  // đã gỡ, giữ lại thì người đọc tưởng có nhánh lỗi để bắt.
  4003: "guardian_self_not_allowed",
  5001: "taad_state_not_found",
  5002: "taad_state_stale",
  5003: "taad_reorg_detected",
  5004: "taad_in_recovery_mode",
  5005: "taad_sequence_mismatch",
  5101: "cardano_tx_failed",
  5102: "cardano_resolve_failed",
  // Ghép thiết bị không màn hình (`/device/enrollment-offers`, `/device/lookup`).
  // 5320 gộp ba lý do: mã lời ghép không tồn tại, chữ ký thiết bị sai, hoặc giờ ký lệch giờ máy chủ quá 120 giây.
  5320: "device_offer_invalid",
  5321: "device_offer_expired",
  5322: "device_revoked",
  5331: "device_key_type_mismatch",
  5332: "device_key_type_required",
  5333: "device_enrollment_claim_required",
  5334: "device_offer_already_claimed",
  5335: "device_offer_not_claimed",
  5347: "device_lookup_proof_invalid",
  9501: "not_yet_implemented",
  9800: "enum_invalid_value",
  9998: "system_unknown_error",
  9999: "internal_error",
};

/**
 * Backend response envelope shape.
 * Success: `{ code: 1000, message, result: <T> }` — fetcher returns `result`.
 * Error: non-2xx HTTP với body `{ code: <int>, message }` — fetcher throws.
 */
type DataResponse<T> = {
  code: number;
  message: string;
  result?: T;
};

export function createFetcher(defaultBaseUrl: string) {
  return async function sdkFetch<T = unknown>(
    path: string,
    opts: FetchOptions = {},
  ): Promise<T> {
    const { baseUrl, bearerToken, json = true, headers, timeoutMs, signal, ...rest } = opts;

    const base = (baseUrl ?? defaultBaseUrl).replace(/\/+$/, "");
    const normalizedPath = path.startsWith("/") ? path : `/${path}`;
    const url = /^https?:\/\//.test(path) ? path : `${base}${normalizedPath}`;

    const finalHeaders: Record<string, string> = {
      Accept: "application/json",
      ...(rest.body && !(rest.body instanceof FormData)
        ? { "Content-Type": "application/json" }
        : {}),
      ...((headers as Record<string, string>) ?? {}),
    };

    if (bearerToken) {
      finalHeaders.Authorization = `Bearer ${bearerToken}`;
    }

    // Timeout: caller-supplied `signal` wins (caller owns abort). Otherwise
    // arm an AbortSignal.timeout unless explicitly disabled with timeoutMs = 0.
    const effectiveTimeout = timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const reqSignal =
      signal ?? (effectiveTimeout > 0 ? AbortSignal.timeout(effectiveTimeout) : undefined);
    const timedOut = !signal && effectiveTimeout > 0;

    let res: Response;
    try {
      res = await fetch(url, { ...rest, headers: finalHeaders, signal: reqSignal });
    } catch (err) {
      // AbortSignal.timeout aborts with a TimeoutError; a caller-aborted signal
      // surfaces as an AbortError. Map our own timeout to a clear code.
      const isAbort = err instanceof DOMException && err.name === "TimeoutError";
      if (isAbort && timedOut) {
        throw new PhoenixKeyError({
          status: 0,
          code: "timeout",
          message: `Request timed out after ${effectiveTimeout}ms`,
          userMessageKey: "errors.timeout",
        });
      }
      throw new PhoenixKeyError({
        status: 0,
        code: "network_error",
        message: err instanceof Error ? err.message : String(err),
      });
    }

    // Non-2xx → parse error body if JSON, throw PhoenixKeyError
    if (!res.ok) {
      throw await errorFromResponse(res);
    }

    if (!json || res.status === 204) return undefined as T;

    let body: DataResponse<T>;
    try {
      body = (await res.json()) as DataResponse<T>;
    } catch (err) {
      throw new PhoenixKeyError({
        status: res.status,
        code: "invalid_json",
        message: "Response was not valid JSON",
      });
    }

    // Unwrap DataResponse envelope. Backend luôn dùng pattern này — không
    // có endpoint nào trả raw shape (verified với API.md cross-check).
    if (body && typeof body === "object" && "code" in body) {
      if (body.code !== 1000) {
        throw new PhoenixKeyError({
          status: res.status,
          rawCode: body.code,
          code: ERROR_CODE_MAP[body.code] ?? `code_${body.code}`,
          message: usableMessage(body.message) ?? "Unknown error",
          details: body,
        });
      }
      return (body.result ?? (undefined as unknown)) as T;
    }

    // Fallback: raw response (shouldn't happen với current backend, nhưng
    // safe defensive — chấp nhận bất kỳ JSON shape nào).
    return body as unknown as T;
  };
}

/** The server's message, or undefined when it is not text or is blank. */
function usableMessage(message: unknown): string | undefined {
  return typeof message === "string" && message.trim() !== "" ? message : undefined;
}

/**
 * Builds the error for a non-2xx response, reading the server's `{code, message}` body when it is JSON.
 *
 * With `bodyTimeoutMs`, a body that has not finished by then is given up on and the error carries the
 * status alone. The caller must then abort the request, because the body is still being read.
 */
export async function errorFromResponse(
  res: Response,
  bodyTimeoutMs?: number,
): Promise<PhoenixKeyError> {
  let rawCode: number | undefined;
  let serverMessage: string | undefined;
  let details: unknown;
  try {
    const reading = res.json() as Promise<DataResponse<unknown>>;
    const body = await (bodyTimeoutMs === undefined ? reading : within(reading, bodyTimeoutMs));
    rawCode = typeof body?.code === "number" ? body.code : undefined;
    serverMessage = usableMessage(body?.message);
    details = body;
  } catch {
    /* body not JSON, or not finished in time */
  }
  return new PhoenixKeyError({
    status: res.status,
    rawCode,
    code:
      rawCode !== undefined && ERROR_CODE_MAP[rawCode]
        ? ERROR_CODE_MAP[rawCode]
        : `http_${res.status}`,
    // `statusText` is always empty over HTTP/2, so it cannot be the fallback.
    message: serverMessage ?? `HTTP ${res.status}`,
    details,
  });
}

async function within<T>(work: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`not finished after ${ms}ms`)), ms);
  });
  try {
    return await Promise.race([work, expired]);
  } finally {
    clearTimeout(timer);
  }
}
