/**
 * PhoenixKey SDK — đăng nhập khi trang web và ứng dụng ở CÙNG một điện thoại.
 *
 * Phiên `delivery: "same_device"` không giao thẻ qua `status`/`stream`. Sau khi người dùng duyệt, ứng dụng
 * hiện mã 6 chữ số và mở `https://<miền>/login/complete#sid=<id>&code=<mã>`; thẻ chỉ ra ở
 * `POST /auth/session/{id}/complete` cho trình duyệt giữ cả cookie ràng phiên, `temp_token` lẫn mã.
 *
 * Trang hoàn tất thường mở ở một thẻ trình duyệt MỚI, nên `temp_token` cất ở `localStorage` (chung giữa các
 * thẻ), không phải `sessionStorage`.
 *
 * Hạn của phiên do máy chủ phán. Đồng hồ điện thoại lệch vài phút là chuyện thường, nên SDK không tự kết
 * luận "hết hạn" từ `expires_at`; nó chỉ dọn mục bỏ quên theo thời điểm cất, đo bằng cùng một đồng hồ.
 */

import { PhoenixKeyError } from "./types";

const PENDING_PREFIX = "phoenix_same_device";
const STALE_AFTER_MS = 24 * 60 * 60 * 1000;
const FUTURE_SLACK_MS = 5 * 60 * 1000;

/** Mã hoàn tất: đúng 6 chữ số, giữ số 0 đầu. */
export const COMPLETION_CODE_PATTERN = /^[0-9]{6}$/;

/** `sid` và `code` ứng dụng đưa về trang hoàn tất. */
export type SameDeviceCompletion = { sid: string; code: string };

/** Thẻ tạm của một phiên đang chờ mã, cất ở trình duyệt đã mở phiên. */
export type PendingSameDevice = {
  tempToken: string;
  /** Chuỗi trang tự đặt lúc bắt đầu (vd `location.search`), trả lại nguyên vẹn lúc hoàn tất. */
  context: string;
  storedAt: number;
};

function store(): Storage {
  if (typeof window === "undefined" || typeof localStorage === "undefined") {
    throw new PhoenixKeyError({
      status: 0,
      code: "same_device_browser_only",
      message: "Same-device sign-in needs a browser with localStorage",
    });
  }
  return localStorage;
}

function prefix(appId?: string): string {
  return `${PENDING_PREFIX}:${appId || "default"}:`;
}

export function rememberPending(
  sessionId: string,
  entry: Omit<PendingSameDevice, "storedAt">,
  appId?: string,
): void {
  const s = store();
  const own: string[] = [];
  for (let i = 0; i < s.length; i++) {
    const key = s.key(i);
    if (key?.startsWith(prefix(appId))) own.push(key.slice(prefix(appId).length));
  }
  // `readPending` xoá mục cũ hoặc hỏng.
  for (const id of own) readPending(id, appId);
  s.setItem(prefix(appId) + sessionId, JSON.stringify({ ...entry, storedAt: Date.now() }));
}

export function readPending(sessionId: string, appId?: string): PendingSameDevice | null {
  const s = store();
  const key = prefix(appId) + sessionId;
  const raw = s.getItem(key);
  if (raw === null) return null;
  let entry: Partial<PendingSameDevice> | null = null;
  try {
    entry = JSON.parse(raw) as Partial<PendingSameDevice> | null;
  } catch {
    /* mục hỏng: xoá ở dưới */
  }
  const age = typeof entry?.storedAt === "number" ? Date.now() - entry.storedAt : NaN;
  // Phép so viết dạng "nằm trong khoảng" để NaN rơi vào nhánh xoá.
  const fresh = age <= STALE_AFTER_MS && age >= -FUTURE_SLACK_MS;
  if (!entry || typeof entry.tempToken !== "string" || typeof entry.context !== "string" || !fresh) {
    s.removeItem(key);
    return null;
  }
  return entry as PendingSameDevice;
}

export function forgetPending(sessionId: string, appId?: string): void {
  store().removeItem(prefix(appId) + sessionId);
}

/**
 * Link mở ứng dụng trên cùng điện thoại: `<scheme>://web-login?qr=<nội dung mã QR>`.
 *
 * Chỉ gọi cho phiên máy chủ đã xác nhận là `same_device`. Phiên thường giao thẻ cho trình duyệt đã mở phiên mà không hỏi mã, nên
 * một link mở ứng dụng cho phiên thường là đường lừa người khác duyệt hộ; ứng dụng cũng từ chối link đó.
 */
export function buildAppLoginLink(qrPayload: string, scheme: string): string {
  if (!/^[A-Za-z][A-Za-z0-9+.-]*$/.test(scheme)) {
    throw new Error(`buildAppLoginLink: invalid scheme ${JSON.stringify(scheme)}`);
  }
  return `${scheme}://web-login?qr=${encodeURIComponent(qrPayload)}`;
}

/**
 * Đọc `#sid=…&code=…` ở trang hoàn tất và gỡ nó khỏi thanh địa chỉ NGAY, kể cả khi sai khuôn, để mã không
 * nằm lại trong lịch sử trình duyệt. Trả `null` khi không có mã dùng được: hiện ô cho người dùng nhập tay.
 */
export function takeSameDeviceCompletion(): SameDeviceCompletion | null {
  if (typeof window === "undefined") return null;
  const { hash, pathname, search } = window.location;
  if (!hash) return null;
  window.history.replaceState(null, "", pathname + search);
  const params = new URLSearchParams(hash.slice(1));
  const sid = params.get("sid");
  const code = params.get("code");
  if (!sid || !code || !COMPLETION_CODE_PATTERN.test(code)) return null;
  return { sid, code };
}
